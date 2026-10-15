//go:build linux || darwin || freebsd

package mpquic

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// sourceSelection: this platform can choose a datagram's source address
// per packet (FreeBSD only for IPv6; see common.MPQUICMultiAddrSupported).
const sourceSelection = true

// batchReader is the fork's batchConn: recvmmsg on Linux, one recvmsg per
// call elsewhere. The fork wraps a conn without ReadBatch in
// ipv4.NewPacketConn, which reads the file descriptor directly and would
// bypass the socket's counters, so the socket provides its own.
type batchReader interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

func newBatchReader(c *net.UDPConn) batchReader { return ipv4.NewPacketConn(c) }

// ReadBatch reads like the fork's own reader and counts each datagram
// against the local address the kernel reported for it. A listener takes
// path tags (pathtag.go) out of the batch, so the fork never sees them, and
// reads again when the batch held nothing else: the fork reads zero
// messages without an error as a packet.
func (s *socket) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	for {
		n, err := s.reader.ReadBatch(ms, flags)
		kept := 0
		for i := 0; i < n; i++ {
			m := &ms[i]
			s.countRxOOB(m.OOB[:m.NN], m.Addr, m.N)
			if len(m.Buffers) > 0 && s.takeTag(m.Buffers[0][:min(m.N, len(m.Buffers[0]))], m.Addr) {
				continue
			}
			if kept != i {
				moveMessage(&ms[kept], m)
			}
			kept++
		}
		if kept > 0 || n == 0 || err != nil {
			return kept, err
		}
	}
}

// moveMessage copies a received message's contents into an earlier slot of
// the batch. The contents are copied, not the slices: the fork keeps each
// slot's buffer in a parallel array and recycles it by index.
func moveMessage(dst, src *ipv4.Message) {
	n := 0
	for i, b := range src.Buffers {
		if i >= len(dst.Buffers) {
			break
		}
		n += copy(dst.Buffers[i], b[:min(max(src.N-n, 0), len(b))])
	}
	dst.N = n
	dst.NN = copy(dst.OOB, src.OOB[:src.NN])
	dst.Addr = src.Addr
	dst.Flags = src.Flags
}

// enablePacketInfo asks the kernel for each datagram's destination address
// with the options the fork enables on a wildcard socket, so the fork's own
// control-message parser finds what it expects.
func enablePacketInfo(c *net.UDPConn, v4 bool) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		switch {
		case v4:
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, recvDstOpt, 1)

		default:
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
	}); err != nil {
		return err
	}
	return serr
}

// oobSource returns the source address the control messages in oob ask for
// (the fork's per-path packet info), if any, and the GSO segment size.
func oobSource(oob []byte) (netip.Addr, int) {
	var src netip.Addr
	seg := 0
	for len(oob) > 0 {
		h, body, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			break
		}
		switch {
		case h.Level == unix.IPPROTO_IP && int(h.Type) == sendSrcType:
			src = parseV4Source(body)
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(body) >= 16:
			src = netip.AddrFrom16(*(*[16]byte)(body[:16])).Unmap()
		case isGSOCmsg(h) && len(body) >= 2:
			seg = int(binary.NativeEndian.Uint16(body))
		}
		oob = rest
	}
	if src.IsValid() && src.IsUnspecified() {
		src = netip.Addr{}
	}
	return src, seg
}

// oobDest returns the destination address the kernel reported for a
// received datagram.
func oobDest(oob []byte) netip.Addr {
	for len(oob) > 0 {
		h, body, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			break
		}
		switch {
		case h.Level == unix.IPPROTO_IP && int(h.Type) == recvDstType:
			if a := parseV4Dest(body); a.IsValid() {
				return a
			}
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(body) >= 16:
			return netip.AddrFrom16(*(*[16]byte)(body[:16])).Unmap()
		}
		oob = rest
	}
	return netip.Addr{}
}

// appendSource appends a control message that sends from src.
func appendSource(oob []byte, src netip.Addr) []byte {
	if src.Is4() {
		return appendCmsg(oob, unix.IPPROTO_IP, sendSrcType, marshalV4Source(src))
	}
	data := make([]byte, 20) // struct in6_pktinfo: addr[16], ifindex u32
	a := src.As16()
	copy(data, a[:])
	return appendCmsg(oob, unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, data)
}

func appendCmsg(b []byte, level, typ int, data []byte) []byte {
	start := len(b)
	b = append(b, make([]byte, unix.CmsgSpace(len(data)))...)
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[start]))
	h.Level = int32(level)
	h.Type = int32(typ)
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[start+unix.CmsgLen(0):], data)
	return b
}

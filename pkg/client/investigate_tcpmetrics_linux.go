//go:build linux

package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// The kernel's per-destination TCP metrics cache (what `ip tcp_metrics
// show <addr>` prints) holds the TFO cookie the server granted, the MSS it
// was granted with, and how many SYNs carrying data were lost on the way
// (fo_syn_drops), which is the kernel's own TFO blackhole evidence. It is
// read with one generic-netlink GET, which needs no privilege. x/sys/unix
// has no constants for the tcp_metrics family, so they are spelled out
// from linux/tcp_metrics.h.
const (
	tcpMetricsGenlName = "tcp_metrics"

	tcpMetricsCmdGet = 1

	tcpMetricsAttrAddrIPv4      = 1
	tcpMetricsAttrAddrIPv6      = 2
	tcpMetricsAttrAge           = 3
	tcpMetricsAttrFopenMSS      = 7
	tcpMetricsAttrFopenSynDrops = 8
	tcpMetricsAttrFopenSynDrTS  = 9
	tcpMetricsAttrFopenCookie   = 10
	tcpMetricsAttrSaddrIPv4     = 11
	tcpMetricsAttrSaddrIPv6     = 12
)

// readTCPMetrics returns the kernel's TCP metrics entry for dst as seen
// from src (nil src: the first entry for dst; the cache keeps one per
// source address). Found is false when the kernel has none.
func readTCPMetrics(dst, src net.IP) (*tcpMetricsInfo, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink bind: %w", err)
	}

	famReq := genlRequest(unix.GENL_ID_CTRL, unix.CTRL_CMD_GETFAMILY, 1,
		nlAttr(unix.CTRL_ATTR_FAMILY_NAME, append([]byte(tcpMetricsGenlName), 0)))
	attrs, err := genlExchange(fd, famReq, 1)
	if err != nil {
		return nil, fmt.Errorf("resolving the %s netlink family: %w", tcpMetricsGenlName, err)
	}
	idAttr, ok := attrs[unix.CTRL_ATTR_FAMILY_ID]
	if !ok || len(idAttr) < 2 {
		return nil, errors.New("the kernel did not report the tcp_metrics family id")
	}
	family := binary.NativeEndian.Uint16(idAttr)

	var reqAttrs [][]byte
	switch ip4 := dst.To4(); {
	case ip4 != nil:
		reqAttrs = append(reqAttrs, nlAttr(tcpMetricsAttrAddrIPv4, ip4))
		if s4 := src.To4(); s4 != nil {
			reqAttrs = append(reqAttrs, nlAttr(tcpMetricsAttrSaddrIPv4, s4))
		}

	default:
		reqAttrs = append(reqAttrs, nlAttr(tcpMetricsAttrAddrIPv6, dst.To16()))
		if src != nil && src.To4() == nil {
			reqAttrs = append(reqAttrs, nlAttr(tcpMetricsAttrSaddrIPv6, src.To16()))
		}
	}
	attrs, err = genlExchange(fd, genlRequest(family, tcpMetricsCmdGet, 2, reqAttrs...), 2)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return &tcpMetricsInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	info := &tcpMetricsInfo{Found: true}
	if v, ok := attrs[tcpMetricsAttrAge]; ok && len(v) >= 8 {
		info.Age = time.Duration(binary.NativeEndian.Uint64(v)) * time.Millisecond
	}
	if v, ok := attrs[tcpMetricsAttrFopenMSS]; ok && len(v) >= 2 {
		info.FastOpenMSS = int(binary.NativeEndian.Uint16(v))
	}
	if v, ok := attrs[tcpMetricsAttrFopenSynDrops]; ok && len(v) >= 2 {
		info.SYNDrops = int(binary.NativeEndian.Uint16(v))
	}
	if v, ok := attrs[tcpMetricsAttrFopenSynDrTS]; ok && len(v) >= 8 {
		info.LastSYNDropAge = time.Duration(binary.NativeEndian.Uint64(v)) * time.Millisecond
	}
	if v, ok := attrs[tcpMetricsAttrFopenCookie]; ok {
		info.CookieLen = len(v)
	}
	switch v, ok := attrs[tcpMetricsAttrSaddrIPv4]; {
	case ok && len(v) == 4:
		info.Source = net.IP(v).String()

	default:
		if v, ok := attrs[tcpMetricsAttrSaddrIPv6]; ok && len(v) == 16 {
			info.Source = net.IP(v).String()
		}
	}
	return info, nil
}

// nlAttr encodes one netlink attribute, padded to 4 bytes.
func nlAttr(typ uint16, data []byte) []byte {
	l := unix.SizeofNlAttr + len(data)
	b := make([]byte, (l+unix.NLA_ALIGNTO-1)&^(unix.NLA_ALIGNTO-1))
	binary.NativeEndian.PutUint16(b[0:2], uint16(l))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	copy(b[unix.SizeofNlAttr:], data)
	return b
}

// genlRequest builds a generic-netlink request: nlmsghdr, genlmsghdr
// (command, version 1) and the attributes.
func genlRequest(family uint16, cmd uint8, seq uint32, attrs ...[]byte) []byte {
	body := []byte{cmd, 1, 0, 0}
	for _, a := range attrs {
		body = append(body, a...)
	}
	l := unix.SizeofNlMsghdr + len(body)
	b := make([]byte, unix.SizeofNlMsghdr, l)
	binary.NativeEndian.PutUint32(b[0:4], uint32(l))
	binary.NativeEndian.PutUint16(b[4:6], family)
	binary.NativeEndian.PutUint16(b[6:8], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(b[8:12], seq)
	return append(b, body...)
}

// genlExchange sends req and returns the attributes of the reply with
// sequence number seq, or the kernel's error.
func genlExchange(fd int, req []byte, seq uint32) (map[uint16][]byte, error) {
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink receive: %w", err)
		}
		for b := buf[:n]; len(b) >= unix.SizeofNlMsghdr; {
			l := int(binary.NativeEndian.Uint32(b[0:4]))
			if l < unix.SizeofNlMsghdr || l > len(b) {
				return nil, errors.New("malformed netlink message")
			}
			typ := binary.NativeEndian.Uint16(b[4:6])
			mseq := binary.NativeEndian.Uint32(b[8:12])
			data := b[unix.SizeofNlMsghdr:l]
			b = b[min((l+unix.NLMSG_ALIGNTO-1)&^(unix.NLMSG_ALIGNTO-1), len(b)):]
			if mseq != seq {
				continue
			}
			if typ == unix.NLMSG_ERROR {
				if len(data) < 4 {
					return nil, errors.New("short netlink error")
				}
				if code := int32(binary.NativeEndian.Uint32(data[0:4])); code != 0 {
					return nil, unix.Errno(-code)
				}
				continue
			}
			if len(data) < 4 {
				return nil, errors.New("short generic netlink reply")
			}
			return parseNlAttrs(data[4:]), nil
		}
	}
}

// parseNlAttrs decodes a flat attribute list (nested ones stay raw).
func parseNlAttrs(b []byte) map[uint16][]byte {
	out := make(map[uint16][]byte)
	for len(b) >= unix.SizeofNlAttr {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		typ := binary.NativeEndian.Uint16(b[2:4]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER)
		if l < unix.SizeofNlAttr || l > len(b) {
			break
		}
		out[typ] = b[unix.SizeofNlAttr:l]
		adv := (l + unix.NLA_ALIGNTO - 1) &^ (unix.NLA_ALIGNTO - 1)
		if adv > len(b) {
			break
		}
		b = b[adv:]
	}
	return out
}

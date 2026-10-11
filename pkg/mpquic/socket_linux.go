//go:build linux

package mpquic

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// Linux reports and selects IPv4 addresses with IP_PKTINFO (struct
// in_pktinfo: ifindex, spec_dst, addr). On send, spec_dst is the source.
const (
	recvDstOpt  = unix.IP_PKTINFO
	recvDstType = unix.IP_PKTINFO
	sendSrcType = unix.IP_PKTINFO
)

func parseV4Dest(body []byte) netip.Addr {
	if len(body) < 12 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(body[8:12]))
}

func parseV4Source(body []byte) netip.Addr {
	if len(body) < 12 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(body[4:8]))
}

func marshalV4Source(src netip.Addr) []byte {
	b := make([]byte, 12)
	a := src.As4()
	copy(b[4:8], a[:])
	return b
}

func isGSOCmsg(h unix.Cmsghdr) bool {
	return h.Level == unix.SOL_UDP && h.Type == unix.UDP_SEGMENT
}

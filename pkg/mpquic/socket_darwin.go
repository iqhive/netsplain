//go:build darwin

package mpquic

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// macOS uses the Linux in_pktinfo layout; receiving is enabled with
// IP_RECVPKTINFO and the control message type is IP_PKTINFO.
const (
	recvDstOpt  = unix.IP_RECVPKTINFO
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

func isGSOCmsg(unix.Cmsghdr) bool { return false }

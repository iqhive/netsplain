//go:build freebsd

package mpquic

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// FreeBSD reports the IPv4 destination with IP_RECVDSTADDR and selects the
// source with IP_SENDSRCADDR (the same value), each carrying a bare
// in_addr. The fork expresses a path's IPv4 source with x/net's
// ipv4.ControlMessage{Src}.Marshal, which emits nothing on FreeBSD, so the
// per-path IPv4 source never reaches the socket: common.
// MPQUICMultiAddrSupported refuses several IPv4 addresses there. IPv6 uses
// IPV6_PKTINFO, which x/net marshals on FreeBSD.
const (
	recvDstOpt  = unix.IP_RECVDSTADDR
	recvDstType = unix.IP_RECVDSTADDR
	sendSrcType = unix.IP_SENDSRCADDR
)

func parseV4Dest(body []byte) netip.Addr {
	if len(body) < 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(body[0:4]))
}

func parseV4Source(body []byte) netip.Addr { return parseV4Dest(body) }

func marshalV4Source(src netip.Addr) []byte {
	a := src.As4()
	return a[:]
}

func isGSOCmsg(unix.Cmsghdr) bool { return false }

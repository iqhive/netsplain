//go:build linux

package common

import (
	"net"

	"golang.org/x/sys/unix"
)

// TCPMaxSeg reports the connection's TCP_MAXSEG (0 when unknown), so a
// sender can size its writes to whole segments.
func TCPMaxSeg(conn net.Conn) int {
	tc := TCPConnOf(conn)
	if tc == nil {
		return 0
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0
	}
	var mss int
	_ = raw.Control(func(fd uintptr) {
		if v, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG); err == nil && v > 0 {
			mss = v
		}
	})
	return mss
}

// TCPTotalRetrans reports the kernel's total retransmission count for the
// connection (TCP_INFO tcpi_total_retrans; 0 when unavailable). It goes
// through x/sys/unix rather than a raw getsockopt syscall, which did not
// build on linux/386.
func TCPTotalRetrans(conn net.Conn) uint32 {
	tc := TCPConnOf(conn)
	if tc == nil {
		return 0
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0
	}
	var info *unix.TCPInfo
	if err := raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || info == nil {
		return 0
	}
	return info.Total_retrans
}

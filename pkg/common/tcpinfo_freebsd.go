//go:build freebsd

package common

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// readTCPKernelStats reads TCP_INFO through the connection's raw socket.
func readTCPKernelStats(tc *net.TCPConn) (*TCPKernelStats, bool) {
	b, err := freebsdTCPInfo(tc)
	if err != nil {
		return nil, false
	}
	st, err := tcpKernelStatsFromFreeBSDTCPInfo(b, binary.NativeEndian)
	return st, err == nil
}

// freebsdTCPInfo returns the struct tcp_info bytes the running kernel
// wrote. x/sys has neither the struct nor a getsockopt that returns the
// length, which depends on the release.
func freebsdTCPInfo(tc *net.TCPConn) ([]byte, error) {
	raw, err := tc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var buf [freebsdTCPInfoBufSize]byte
	n := uint32(len(buf))
	var errno unix.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_INFO,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil {
		return nil, err
	}
	if errno != 0 {
		return nil, errno
	}
	return buf[:n], nil
}

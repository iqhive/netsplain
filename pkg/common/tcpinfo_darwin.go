//go:build darwin

package common

import (
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// readTCPKernelStats reads TCP_CONNECTION_INFO through the connection's
// raw socket. The kernel writes its struct over x/sys's byte for byte, so
// the TCP Fast Open bits, padding in the Go struct, are read from the same
// memory.
func readTCPKernelStats(tc *net.TCPConn) (*TCPKernelStats, bool) {
	raw, err := tc.SyscallConn()
	if err != nil {
		return nil, false
	}
	var info *unix.TCPConnectionInfo
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		info, gerr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	}); err != nil || gerr != nil {
		return nil, false
	}
	st, err := tcpKernelStatsFromDarwinTCPInfo(unsafe.Slice((*byte)(unsafe.Pointer(info)), unsafe.Sizeof(*info)))
	return st, err == nil
}

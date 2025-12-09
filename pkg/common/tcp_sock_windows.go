//go:build windows

package common

import (
	"net"
	"syscall"
)

// tcpSendBufferBytes reads SO_SNDBUF for tc via getsockopt.
func tcpSendBufferBytes(tc *net.TCPConn) (int, bool) {
	sc, err := tc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var size int
	var sockErr error
	if ctlErr := sc.Control(func(fd uintptr) {
		size, sockErr = syscall.GetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	}); ctlErr != nil || sockErr != nil {
		return 0, false
	}
	return size, true
}

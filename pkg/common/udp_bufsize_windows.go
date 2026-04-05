//go:build windows

package common

import (
	"net"
	"syscall"
)

// UDPReceiveBufferBytes reads SO_RCVBUF for conn via getsockopt.
func UDPReceiveBufferBytes(conn *net.UDPConn) (int, bool) {
	sc, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var size int
	var sockErr error
	if ctlErr := sc.Control(func(fd uintptr) {
		size, sockErr = syscall.GetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); ctlErr != nil || sockErr != nil {
		return 0, false
	}
	return size, true
}

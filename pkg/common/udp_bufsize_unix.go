//go:build !windows

package common

import (
	"net"
	"runtime"
	"syscall"
)

// UDPReceiveBufferBytes reads SO_RCVBUF for conn via getsockopt. Linux
// reports back double what it granted (it reserves the other half for
// bookkeeping), so half of that is returned.
func UDPReceiveBufferBytes(conn *net.UDPConn) (int, bool) {
	sc, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var size int
	var sockErr error
	if ctlErr := sc.Control(func(fd uintptr) {
		size, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); ctlErr != nil || sockErr != nil {
		return 0, false
	}
	if runtime.GOOS == "linux" {
		size /= 2
	}
	return size, true
}

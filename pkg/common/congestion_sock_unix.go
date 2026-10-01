//go:build linux || freebsd

package common

import (
	"net"

	"golang.org/x/sys/unix"
)

// socketCongestion reads TCP_CONGESTION (Linux 2.6.13+, FreeBSD 9+): the
// algorithm the kernel attached to this socket, after any per-route
// congctl, BPF or setsockopt override, which the host default cannot see.
// Both kernels copy a NUL-terminated name of at most 16 bytes, which
// GetsockoptString trims. It costs about a microsecond.
func socketCongestion(tc *net.TCPConn) (string, bool) {
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", false
	}
	var name string
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		name, gerr = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	}); err != nil || gerr != nil || name == "" {
		return "", false
	}
	return name, true
}

//go:build darwin || freebsd

package server

import (
	"net"

	"golang.org/x/sys/unix"
)

// enableTCPFastOpenListener sets the platform's TCP_FASTOPEN option.
// Darwin and FreeBSD use a boolean value rather than a queue length.
func enableTCPFastOpenListener(listener net.Listener) error {
	tcpListener, ok := listener.(*net.TCPListener)
	if !ok {
		return errNotTCPListener
	}
	rawConn, err := tcpListener.SyscallConn()
	if err != nil {
		return err
	}
	var syscallErr error
	err = rawConn.Control(func(fd uintptr) {
		syscallErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN, 1)
	})
	if err != nil {
		return err
	}
	return syscallErr
}

func isTCPFastOpenSupported() bool {
	return true
}

// tcpFastOpenAccepted has no portable kernel query on these platforms; the
// caller falls back to its timing heuristic.
func tcpFastOpenAccepted(conn net.Conn) (used bool, known bool) {
	return false, false
}

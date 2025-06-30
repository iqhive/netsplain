//go:build unix

package server

import (
	"net"
	"syscall"
)

const (
	TCP_FASTOPEN = 23
)

func enableTCPFastOpenListener(listener net.Listener) error {
	tcpListener, ok := listener.(*net.TCPListener)
	if !ok {
		return nil
	}

	rawConn, err := tcpListener.SyscallConn()
	if err != nil {
		return err
	}

	var syscallErr error
	err = rawConn.Control(func(fd uintptr) {
		syscallErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, TCP_FASTOPEN, 128)
	})

	if err != nil {
		return err
	}
	return syscallErr
}

func isTCPFastOpenSupported() bool {
	return true
}

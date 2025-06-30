//go:build linux

package client

import (
	"net"
	"syscall"
)

const (
	TCP_FASTOPEN         = 23
	TCP_FASTOPEN_CONNECT = 30
)

func enableTCPFastOpen(conn net.Conn) error {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return err
	}

	var syscallErr error
	err = rawConn.Control(func(fd uintptr) {
		syscallErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)
	})

	if err != nil {
		return err
	}
	return syscallErr
}

func getTCPInfo(conn net.Conn) (map[string]interface{}, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, nil
	}

	info := make(map[string]interface{})
	if addr := tcpConn.LocalAddr(); addr != nil {
		info["local_addr"] = addr.String()
	}
	if addr := tcpConn.RemoteAddr(); addr != nil {
		info["remote_addr"] = addr.String()
	}
	info["fast_open_supported"] = true

	return info, nil
}

func isTCPFastOpenSupported() bool {
	return true
}

func setupTCPFastOpenDialer(dialer *net.Dialer) *net.Dialer {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	dialer.Control = func(network, address string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)
		})
		return err
	}
	return dialer
}

//go:build linux

package client

import (
	"crypto/tls"
	"net"
	"syscall"
	"unsafe"
)

const (
	TCP_FASTOPEN         = 23
	TCP_FASTOPEN_CONNECT = 30
)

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
		controlErr := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)
		})
		if controlErr != nil {
			return controlErr
		}
		return err
	}
	return dialer
}

func getTCPRetransmitStats(conn net.Conn) *TCPRetransmitStats {
	var tcpConn *net.TCPConn
	switch c := conn.(type) {
	case *net.TCPConn:
		tcpConn = c
	case *tls.Conn:
		// Measure the underlying TCP connection of TLS sessions too.
		tcpConn, _ = c.NetConn().(*net.TCPConn)
	}
	if tcpConn == nil {
		return nil
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return nil
	}

	var stats *TCPRetransmitStats
	err = rawConn.Control(func(fd uintptr) {
		var tcpInfo syscall.TCPInfo
		size := uint32(unsafe.Sizeof(tcpInfo))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO, uintptr(unsafe.Pointer(&tcpInfo)), uintptr(unsafe.Pointer(&size)), 0)
		if errno != 0 {
			return
		}

		stats = &TCPRetransmitStats{
			TotalRetransmissions: tcpInfo.Total_retrans,
			Method:               "tcp_info_linux",
		}
	})

	if err != nil {
		return nil
	}

	return stats
}

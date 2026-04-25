//go:build windows

package client

import (
	"net"
	"syscall"
)

var (
	iphlpapi                      = syscall.NewLazyDLL("iphlpapi.dll")
	procGetPerTcpConnectionEStats = iphlpapi.NewProc("GetPerTcpConnectionEStats")
)

func getTCPRetransmitStats(conn net.Conn) *TCPRetransmitStats {
	if err := procGetPerTcpConnectionEStats.Find(); err != nil {
		return nil
	}

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return nil
	}

	var stats *TCPRetransmitStats
	err = rawConn.Control(func(fd uintptr) {
		_ = fd
		stats = nil
	})

	if err != nil {
		return nil
	}

	return stats
}

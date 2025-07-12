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
		stats = &TCPRetransmitStats{
			Method: "windows_api_unavailable",
		}
	})

	if err != nil {
		return nil
	}

	return stats
}

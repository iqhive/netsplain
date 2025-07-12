//go:build !linux && !windows

package client

import (
	"net"
)

func getTCPRetransmitStats(conn net.Conn) *TCPRetransmitStats {
	return &TCPRetransmitStats{
		Method: "platform_unsupported",
	}
}

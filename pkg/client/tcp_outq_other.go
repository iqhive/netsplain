//go:build !linux

package client

import "net"

// tcpSendQueueBytes is unknown on this platform.
func tcpSendQueueBytes(conn net.Conn) int64 {
	return 0
}

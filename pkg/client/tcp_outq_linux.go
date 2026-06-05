//go:build linux

package client

import (
	"net"

	"golang.org/x/sys/unix"
)

// tcpSendQueueBytes returns the bytes still sitting in the connection's
// kernel send queue (unsent plus sent-but-unacknowledged, SIOCOUTQ), or 0
// when it cannot be determined.
func tcpSendQueueBytes(conn net.Conn) int64 {
	tcpConn := tcpConnOf(conn)
	if tcpConn == nil {
		return 0
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return 0
	}
	var queued int
	if err := rawConn.Control(func(fd uintptr) {
		queued, _ = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ)
	}); err != nil {
		return 0
	}
	return int64(queued)
}

//go:build !linux && !windows

package client

import (
	"net"
)

func isTCPFastOpenSupported() bool {
	return false
}

func setupTCPFastOpenDialer(dialer *net.Dialer) *net.Dialer {
	if dialer == nil {
		return &net.Dialer{}
	}
	return dialer
}

// tcpFastOpenUsed cannot be determined on this platform; callers keep the
// server-side timing detection.
func tcpFastOpenUsed(conn net.Conn) (used bool, known bool) {
	return false, false
}

// tcpPathMTU is unknown on this platform.
func tcpPathMTU(conn net.Conn) int {
	return 0
}

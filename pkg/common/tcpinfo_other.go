//go:build !linux && !windows && !darwin && !freebsd

package common

import "net"

// readTCPKernelStats is unavailable on this platform: there is no TCP_INFO
// with the fields the diagnostics need, so callers report "unknown".
func readTCPKernelStats(tc *net.TCPConn) (*TCPKernelStats, bool) {
	return nil, false
}

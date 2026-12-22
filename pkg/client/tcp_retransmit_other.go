//go:build !linux && !windows && !darwin && !freebsd

package client

import "net"

// getTCPRetransmitStats returns nil on unsupported platforms so the caller
// reports "unavailable" instead of fabricated zero-valued measurements.
func getTCPRetransmitStats(conn net.Conn) *TCPRetransmitStats {
	return nil
}

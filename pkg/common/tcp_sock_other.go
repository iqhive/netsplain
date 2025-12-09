//go:build !linux

package common

import "net"

// TCPMaxSeg is unknown on this platform.
func TCPMaxSeg(conn net.Conn) int { return 0 }

// TCPTotalRetrans is unavailable on this platform (no TCP_INFO).
func TCPTotalRetrans(conn net.Conn) uint32 { return 0 }

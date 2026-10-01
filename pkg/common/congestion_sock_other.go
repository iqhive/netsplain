//go:build !linux && !freebsd

package common

import "net"

// socketCongestion has no per-socket query here: XNU exposes no
// TCP_CONGESTION (its private TCP_INFO carries only an L4S bit), and
// Windows has no documented option (ws2ipdef.h's TCP_CONGESTION_ALGORITHM
// is undocumented), so callers fall back to the host default.
func socketCongestion(*net.TCPConn) (string, bool) {
	return "", false
}

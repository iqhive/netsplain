//go:build !linux

package client

import (
	"errors"
	"net"
)

// readTCPMetrics is unavailable: the per-destination TCP metrics cache is
// read over Linux generic netlink.
func readTCPMetrics(dst, src net.IP) (*tcpMetricsInfo, error) {
	return nil, errors.New("needs Linux (generic netlink tcp_metrics)")
}

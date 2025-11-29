//go:build !linux

package client

import "net"

func tcpEffectiveMSS(c *Client, conn net.Conn) int {
	mtu, err := c.getRouteAwareMTU(c.serverAddr)
	if err != nil || mtu <= 0 {
		return 0
	}
	if isIPv6Host(c.serverAddr) {
		return mtu - 52
	}
	return mtu - 40
}

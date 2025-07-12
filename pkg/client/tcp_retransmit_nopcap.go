//go:build !linux

package client

import "net"

func (c *Client) tryPacketCapture(conn net.Conn) *TCPRetransmitStats {
	return nil
}

package client

import (
	"crypto/tls"
	"net"
)

// tcpSocket is an adapter for setting TCP socket buffers through TLS.
func tcpSocket(c net.Conn) *net.TCPConn {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	return c.(*net.TCPConn)
}

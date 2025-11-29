//go:build linux

package client

import (
	"net"
	"syscall"
)

func tcpEffectiveMSS(c *Client, conn net.Conn) int {
	var tcp *net.TCPConn
	switch t := conn.(type) {
	case *net.TCPConn:
		tcp = t
	case interface{ NetConn() net.Conn }:
		if nc, ok := t.NetConn().(*net.TCPConn); ok {
			tcp = nc
		}
	}
	if tcp != nil {
		var mss int
		raw, _ := tcp.SyscallConn()
		if raw != nil {
			_ = raw.Control(func(fd uintptr) {
				val, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG)
				if err == nil && val > 0 {
					mss = val
				}
			})
		}
		if mss > 0 {
			return mss
		}
	}
	mtu, err := c.getRouteAwareMTU(c.serverAddr)
	if err != nil || mtu <= 0 {
		return 0
	}
	if isIPv6Host(c.serverAddr) {
		return mtu - 52
	}
	return mtu - 40
}

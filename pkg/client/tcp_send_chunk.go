package client

import (
	"net"
)

func alignBytesToMSS(sz int, mss int) int {
	if mss <= 0 || sz <= 0 {
		return sz
	}
	if sz < mss {
		return mss
	}
	return (sz / mss) * mss
}

func isIPv6Host(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

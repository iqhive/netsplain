package mpquic

import (
	"net"
	"testing"
)

// hasLoopbackAlias reports whether 127.0.0.2 can be bound (all of
// 127.0.0.0/8 is local on Linux; not necessarily elsewhere).
func hasLoopbackAlias() bool {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func needLoopbackAlias(t *testing.T) {
	t.Helper()
	if !hasLoopbackAlias() {
		t.Skip("127.0.0.2 cannot be bound on this host")
	}
}

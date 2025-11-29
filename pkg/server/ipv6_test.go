package server

import (
	"net"
	"testing"
)

func TestServerIPv6Support(t *testing.T) {
	conn, err := net.Dial("udp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 not available on this system, skipping test")
	}
	conn.Close()

	server := NewServer("[::1]", 0, 0, 0, 0, false, false, "", "")
	err = server.Start()
	if err != nil {
		t.Fatalf("Failed to start server on IPv6 address: %v", err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	addr := server.tcpListener.Addr().String()
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		t.Fatalf("Failed to resolve TCP address: %v", err)
	}

	if tcpAddr.IP.To4() != nil {
		t.Errorf("Expected IPv6 address, got IPv4: %s", tcpAddr.IP.String())
	}
}

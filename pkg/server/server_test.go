package server

import (
	"net"
	"testing"
)

func TestServerStartStop(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("Failed to stop server: %v", err)
	}
}

func TestServerDoubleStart(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer func() {
		if err := s.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()
	if err := s.Start(); err == nil {
		t.Error("Expected error on double start")
	}
}

func TestServerStopWithoutStart(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop should not error if server not running: %v", err)
	}
}

// TestUDPNetworkName verifies the network derivation used for the per-packet
// TOS cmsg parsing: an IPv4-bound UDP socket reports "udp4", an IPv6-bound
// one reports "udp6".
func TestUDPNetworkName(t *testing.T) {
	cases := []struct {
		name    string
		network string
		addr    *net.UDPAddr
		want    string
	}{
		{name: "IPv4 socket reports udp4", network: "udp4", addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, want: "udp4"},
		{name: "IPv6 socket reports udp6", network: "udp6", addr: &net.UDPAddr{IP: net.ParseIP("::1")}, want: "udp6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.ListenUDP(tc.network, tc.addr)
			if err != nil {
				t.Skipf("cannot bind %s test socket: %v", tc.network, err)
			}
			defer conn.Close()

			s := &Server{udpConn: conn}
			if got := s.udpNetworkName(); got != tc.want {
				t.Errorf("udpNetworkName() = %q, want %q", got, tc.want)
			}
		})
	}
}

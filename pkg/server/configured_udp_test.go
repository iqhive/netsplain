package server

import (
	"net"
	"testing"
)

func TestConfiguredUDPPort(t *testing.T) {
	reserve, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("open loopback UDP socket: %v", err)
	}
	port := reserve.LocalAddr().(*net.UDPAddr).Port
	reserve.Close()
	s := NewServer("127.0.0.1", 0, 0, port, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start measurement server: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Stop(); err != nil {
			t.Errorf("stop server: %v", err)
		}
	})
	if got := s.udpConn.LocalAddr().(*net.UDPAddr).Port; got != port {
		t.Fatalf("UDP bound %d, requested %d", got, port)
	}
}

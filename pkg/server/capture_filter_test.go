package server

import (
	"fmt"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// The automatic capture filter must include every active listener on its
// bound port, including TLS and MP-QUIC.
func TestServerCaptureFilterCoversRunningListeners(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	s.SetMPQUIC(&common.MPQUICOptions{Port: 0})
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	if !s.TLSListening() || !s.MPQUICListening() {
		t.Fatalf("TLS listening %v, MP-QUIC listening %v; want both", s.TLSListening(), s.MPQUICListening())
	}

	want := fmt.Sprintf("(tcp port %d or tcp port %d or udp port %d or udp port %d or udp port %d) and (host 127.0.0.1)",
		s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), s.GetMPQUICPort())
	if got := s.captureFilter(nil); got != want {
		t.Errorf("captureFilter(nil) = %q\n want %q", got, want)
	}

	want = fmt.Sprintf("(tcp port %d) and (host 127.0.0.1)", s.GetTCPPort())
	if got := s.captureFilter([]common.TestType{common.TCPTest}); got != want {
		t.Errorf("captureFilter(tcp) = %q, want %q", got, want)
	}
}

// Without the TLS and MP-QUIC listeners their ports are left out, even
// though a TLS port is configured.
func TestServerCaptureFilterWithoutOptionalListeners(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })

	want := fmt.Sprintf("(tcp port %d or udp port %d or udp port %d) and (host 127.0.0.1)",
		s.GetTCPPort(), s.GetUDPPort(), s.GetQUICPort())
	if got := s.captureFilter(nil); got != want {
		t.Errorf("captureFilter(nil) = %q\n want %q", got, want)
	}
}

// Clients arrive at the listen address, so that is what a capture follows.
func TestCaptureFollowsTheListenAddress(t *testing.T) {
	for address, want := range map[string]string{
		"localhost": "localhost", "192.0.2.7": "192.0.2.7", "0.0.0.0": "0.0.0.0", "": "::",
	} {
		s := NewServer(address, 5201, 5203, 5201, 5202, false, false, "", "")
		if got := s.captureConfig(nil); got.Listen != want || got.Peer != "" {
			t.Errorf("server on %q: Listen %q, want %q; Peer %q", address, got.Listen, want, got.Peer)
		}
	}
}

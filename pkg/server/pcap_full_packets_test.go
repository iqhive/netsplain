package server

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/pcap"
)

// A server records headers only unless SetPCAPFullPackets(true) asks for
// whole packets, including one started without the CLI (REST API, library).
func TestServerCaptureHeadersOnlyByDefault(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if s.pcapSnapLen != pcap.HeaderSnapLen {
		t.Fatalf("default capture snaplen = %d, want headers only (%d)", s.pcapSnapLen, pcap.HeaderSnapLen)
	}
	s.SetPCAPFullPackets(true)
	if s.pcapSnapLen != pcap.FullSnapLen {
		t.Fatalf("--pcap-full-packets snaplen = %d, want %d", s.pcapSnapLen, pcap.FullSnapLen)
	}
	s.SetPCAPFullPackets(false)
	if s.pcapSnapLen != pcap.HeaderSnapLen {
		t.Fatalf("--pcap-full-packets=false snaplen = %d, want %d", s.pcapSnapLen, pcap.HeaderSnapLen)
	}
}

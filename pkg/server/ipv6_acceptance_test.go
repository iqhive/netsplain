package server

import (
	"net"
	"testing"

	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
)

func TestIPv6Measurement(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()
	s := NewServer("::1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start measurement server: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Stop(); err != nil {
			t.Errorf("stop server: %v", err)
		}
	})
	port := s.tcpListener.Addr().(*net.TCPAddr).Port
	c := client.NewClient("::1", port, 0, 0, 0, 53, "127.0.0.1", false, false, true, false, false, nil)
	r, err := c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1, BufferSize: 128})
	if err != nil {
		t.Fatalf("measure TCP throughput: %v", err)
	}
	if r.BytesReceived <= 0 {
		t.Fatal("no IPv6 bytes received")
	}
}

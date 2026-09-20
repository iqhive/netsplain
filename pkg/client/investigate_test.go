package client

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/server"
)

// requireLoopbackFastOpen skips unless this kernel both sends and accepts
// TCP Fast Open (net.ipv4.tcp_fastopen has 0x1 and 0x2).
func requireLoopbackFastOpen(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_fastopen")
	if err != nil {
		t.Skipf("cannot read tcp_fastopen: %v", err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || v&0x3 != 0x3 {
		t.Skipf("net.ipv4.tcp_fastopen=%q lacks 0x1|0x2", strings.TrimSpace(string(b)))
	}
}

// startInvestigationServer runs an in-process server on loopback with
// ephemeral ports (TLS listener on, to cover the TLS arms).
func startInvestigationServer(t *testing.T) *server.Server {
	t.Helper()
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("starting server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

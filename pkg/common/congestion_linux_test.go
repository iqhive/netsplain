//go:build linux

package common

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The host default must be the namespace's sysctl, read as a default (a
// socket may still be overridden), with the loaded algorithms listed.
func TestReadCongestionHostInfoLinux(t *testing.T) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		t.Skipf("sysctl not readable: %v", err)
	}
	want := strings.TrimSpace(string(b))
	h := ReadCongestionHostInfo()
	if h.Platform != "linux" || h.Default != want || h.Source != CCSourceSystemDefault {
		t.Fatalf("host info %+v, want default %q from the sysctl", h, want)
	}
	if !slices.Contains(h.Available, want) {
		t.Errorf("available %v lacks the default %q", h.Available, want)
	}
	if h.Detail != "net.ipv4.tcp_congestion_control" {
		t.Errorf("detail %q does not name the sysctl", h.Detail)
	}
}

// LocalTCPCongestion falls back to the host default when the socket cannot
// be read (no TCP socket behind the conn), marking it as a default.
func TestLocalTCPCongestionFallsBackToHost(t *testing.T) {
	cc := LocalTCPCongestion(nil, CCSideServer)
	h := ReadCongestionHostInfo()
	if cc == nil || cc.Side != CCSideServer || cc.Algorithm != h.Default || cc.Source != h.Source {
		t.Fatalf("fallback %+v, host %+v", cc, h)
	}
	if h.Default != "" && cc.Cell() != h.Default+"? (server)" {
		t.Errorf("cell %q does not mark the default", cc.Cell())
	}
}

// A probe reply re-reads the host settings each time (as it does the Fast
// Open sysctls), so the read must stay in the microseconds.
func BenchmarkReadCongestionHostInfo(b *testing.B) {
	for b.Loop() {
		_ = ReadCongestionHostInfo()
	}
}

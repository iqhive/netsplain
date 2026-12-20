package bpfmetrics

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestCommonReason(t *testing.T) {
	tests := []struct {
		name   string
		probes []common.BPFProbe
		want   string
	}{
		{"one attached", []common.BPFProbe{{Name: "a", Reason: "x"}, {Name: "b", Attached: true}}, ""},
		{"same reason", []common.BPFProbe{{Name: "a", Reason: "x"}, {Name: "b", Reason: "x"}}, "x"},
		{"different reasons", []common.BPFProbe{{Name: "a", Reason: "x"}, {Name: "b", Reason: "y"}}, "no collector could attach (a: x)"},
	}
	for _, tt := range tests {
		if got := commonReason(tt.probes); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Where nothing can be collected, the report says so and holds no figures.
// On Linux an address that names no host stops it before the kernel is
// asked for anything.
func TestUnavailable(t *testing.T) {
	cfg := Config{Label: "IPv4", Server: netip.IPv4Unspecified()}
	want := "not one host's"
	if runtime.GOOS != "linux" {
		cfg.Server = netip.MustParseAddr("192.0.2.1")
		want = "Linux only, and this is " + runtime.GOOS
	}
	c := Start(cfg)
	if !strings.Contains(c.Unavailable(), want) {
		t.Errorf("reason %q, want %q", c.Unavailable(), want)
	}
	m := c.Stop()
	if m.Available || m.UnavailableReason != c.Unavailable() || m.Address != cfg.Server.String() || m.TCPSmoothedRTT != nil ||
		m.Retransmits != nil || m.QueueDelay != nil || m.Drops != nil || m.XDPIngress != nil || m.DurationSeconds != 0 {
		t.Errorf("got %+v", m)
	}
}

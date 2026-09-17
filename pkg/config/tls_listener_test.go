package config

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// The TLS listener is on by default through its own key (use-tls keeps its
// client meaning and its persisted false), and --investigate is off.
func TestTLSListenerAndInvestigateDefaults(t *testing.T) {
	cfg, err := NewConfig()
	if err != nil {
		t.Fatalf("NewConfig error: %v", err)
	}
	if !cfg.TLSListener() {
		t.Error("tls-listener should default to true")
	}
	if cfg.UseTLS() {
		t.Error("use-tls should still default to false")
	}
	if !cfg.ServerTLSListener() {
		t.Error("ServerTLSListener() should be true by default")
	}
	if cfg.Investigate() || cfg.RequestInvestigate() {
		t.Error("investigate should default to false")
	}
}

func boolFn(v bool) func() bool { return func() bool { return v } }

func TestServerTLSListener(t *testing.T) {
	cases := []struct {
		name             string
		listener, useTLS func() bool
		want             bool
	}{
		{"defaults", boolFn(true), boolFn(false), true},
		{"listener off", boolFn(false), boolFn(false), false},

		{"use-tls overrides listener off", boolFn(false), boolFn(true), true},
		{"both on", boolFn(true), boolFn(true), true},

		{"nil accessors", nil, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{TLSListener: tc.listener, UseTLS: tc.useTLS}
			if got := c.ServerTLSListener(); got != tc.want {
				t.Errorf("ServerTLSListener() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The config feeds the request mapping: auto investigations by default,
// every mode with --investigate.
func TestConfigInvestigateMapping(t *testing.T) {
	for _, tc := range []struct {
		investigate bool
		want        common.InvestigateMode
	}{
		{false, common.InvestigateAuto},
		{true, common.InvestigateAll},
	} {
		c := &Config{Investigate: boolFn(tc.investigate)}
		if got := c.RequestInvestigate(); got != tc.investigate {
			t.Errorf("RequestInvestigate() = %v, want %v", got, tc.investigate)
		}
		tr := common.ConfigToTestRequest("127.0.0.1", 1, 2, 3, 4, 53, "8.8.8.8", false, false, false, false, true, c)
		if tr.Investigate != tc.want {
			t.Errorf("investigate=%v: TestRequest.Investigate = %q, want %q", tc.investigate, tr.Investigate, tc.want)
		}
	}
	if (&Config{}).RequestInvestigate() {
		t.Error("a zero-value Config must not request investigations")
	}
}

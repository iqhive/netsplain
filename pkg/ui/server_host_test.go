package ui

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/config"
)

// Remote requests must split a configured host:port into separate host and
// port values.
func TestServerHost(t *testing.T) {
	cases := map[string]string{
		"localhost:5201":     "localhost",
		"192.0.2.1:5201":     "192.0.2.1",
		"[2001:db8::1]:5201": "2001:db8::1",
		"[2001:db8::1]":      "2001:db8::1",
		"2001:db8::1":        "2001:db8::1",
		"example.com":        "example.com",
	}
	for in, want := range cases {
		if got := serverHost(in); got != want {
			t.Errorf("serverHost(%q) = %q, want %q", in, got, want)
		}
	}
	cfg := &config.Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	target, err := remoteTargetFor(cfg, "localhost:5201")
	if err != nil {
		t.Fatal(err)
	}
	if got := bufferbloatAPIParams(cfg, target)["server_addr"]; got != "localhost" {
		t.Errorf("bufferbloat params server_addr = %v, want localhost", got)
	}
}

// Remote TCP requests must forward --use-tcp-fast-open=false through
// no_fast_open.
func TestTCPAPIParamsFastOpen(t *testing.T) {
	cfg := &config.Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	target := remoteTarget{host: "localhost", tcpPort: 5201, udpPort: 5201}
	if got := tcpAPIParams(cfg, target)["no-fast-open"]; got != false {
		t.Errorf("default no-fast-open = %v, want false", got)
	}
	cfg.UseTCPFastOpen = func() bool { return false }
	params := tcpAPIParams(cfg, target)
	if got := params["no-fast-open"]; got != true {
		t.Errorf("--use-tcp-fast-open=false sends no-fast-open = %v, want true", got)
	}
	if params["server-addr"] != "localhost" {
		t.Errorf("server-addr %v", params["server-addr"])
	}
}

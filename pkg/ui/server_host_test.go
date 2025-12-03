package ui

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/config"
)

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
	cfg.Init(cfg)
	if got := bufferbloatAPIParams(cfg, serverHost("localhost:5201"))["server_addr"]; got != "localhost" {
		t.Errorf("bufferbloat params server_addr = %v, want localhost", got)
	}
}

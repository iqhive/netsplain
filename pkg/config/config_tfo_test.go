package config

import "testing"

func TestUseTCPFastOpenDefaultTrue(t *testing.T) {
	cfg, err := NewConfig()
	if err != nil {
		t.Fatalf("NewConfig error: %v", err)
	}
	if !cfg.UseTCPFastOpen() {
		t.Fatalf("UseTCPFastOpen default should be true")
	}
}

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("enter test directory: %v", err)
	}
	defer os.Chdir(old)
	if err := os.WriteFile(filepath.Join(dir, "netsplain.json"), []byte(`{"duration":3,"parallel":8,"tcp":false,"target":"localhost"}`), 0600); err != nil {
		t.Fatalf("write configuration fixture: %v", err)
	}
	c := &Config{}
	if err := c.load([]string{"--duration=5", "--udp"}); err != nil {
		t.Fatalf("load test configuration: %v", err)
	}
	if c.Parallel != 8 || c.TCPTest || c.Duration != 5 || c.ClientTarget != "localhost" || !c.UDPTest || c.ServerPort != 5201 {
		t.Fatal("defaults or overrides lost")
	}
	if err := (&Config{}).load([]string{"--duration=bad"}); err == nil {
		t.Fatal("invalid integer accepted")
	}
	if err := os.WriteFile("netsplain.json", []byte(`{`), 0600); err != nil {
		t.Fatalf("write configuration fixture: %v", err)
	}
	if err := (&Config{}).load(nil); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

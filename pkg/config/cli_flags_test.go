package config

import (
	"os"
	"os/exec"
	"testing"
)

// Run the ordinary CLI configuration loader with a fresh process-wide flag set.
func TestServerFlagBeforeDuration(t *testing.T) {
	if os.Getenv("NETSPLAIN_TEST_CONFIG_FLAGS") == "1" {
		os.Args = []string{"netsplain", "--server", "--duration", "2"}
		cfg, err := NewConfig()
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.ServerMode() || cfg.Duration() != 2 || cfg.TCPPort() != 5201 {
			t.Fatalf("server=%v duration=%d tcp port=%d", cfg.ServerMode(), cfg.Duration(), cfg.TCPPort())
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestServerFlagBeforeDuration$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "NETSPLAIN_TEST_CONFIG_FLAGS=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("load CLI flags: %v\n%s", err, out)
	}
}

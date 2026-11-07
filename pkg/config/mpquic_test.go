package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestMPQUICDefaults(t *testing.T) {
	cfg := newInitConfig(t, nil)
	if cfg.MPQUICEnabled() {
		t.Fatal("MP-QUIC must be off by default")
	}
	o := cfg.RequestMPQUIC()
	if o.Port != common.DefaultMPQUICPort || o.Scheduler != common.MPQUICSchedulerRoundRobin || o.MaxPaths != common.DefaultMPQUICMaxPaths || o.LocalAddrs != nil {
		t.Fatalf("defaults: %+v", o)
	}
	var _ common.MPQUICConfig = cfg
}

func TestMPQUICValidation(t *testing.T) {
	ok := newInitConfig(t, map[string]interface{}{"mp-quic": true, "mp-quic-local-addrs": "127.0.0.1, 127.0.0.2"})
	switch multiErr := common.MPQUICMultiAddrSupported(runtime.GOOS, true); {
	case multiErr != nil:

		if err := ok.Validate(); err == nil || !strings.Contains(err.Error(), multiErr.Error()) {
			t.Fatalf("two local addresses on %s: got %v, want %v", runtime.GOOS, err, multiErr)
		}

	default:
		if err := ok.Validate(); err != nil {
			t.Fatalf("valid MP-QUIC config rejected: %v", err)
		}
		if got := ok.RequestMPQUIC().LocalAddrs; len(got) != 2 || got[1] != "127.0.0.2" {
			t.Fatalf("local addrs: %v", got)
		}
	}

	if err := newInitConfig(t, map[string]interface{}{"mp-quic-scheduler": "bogus"}).Validate(); err != nil {
		t.Fatalf("MP-QUIC flags must not be checked while --mp-quic is off: %v", err)
	}
	for _, tc := range []struct {
		overrides map[string]interface{}
		want      string
	}{
		{map[string]interface{}{"mp-quic-port": 5202}, "quic-port"},
		{map[string]interface{}{"mp-quic-port": 5201}, "udp-port"},
		{map[string]interface{}{"mp-quic-port": 0}, "mp-quic-port"},
		{map[string]interface{}{"mp-quic-scheduler": "fastest"}, "mp-quic-scheduler"},
		{map[string]interface{}{"mp-quic-max-paths": 0}, "mp-quic-max-paths"},
		{map[string]interface{}{"mp-quic-max-paths": 17}, "mp-quic-max-paths"},
		{map[string]interface{}{"mp-quic-local-addrs": "10.0.0.1,10.0.0.1"}, "mp-quic-local-addrs"},
		{map[string]interface{}{"mp-quic-local-addrs": "not-an-ip"}, "mp-quic-local-addrs"},
	} {
		tc.overrides["mp-quic"] = true
		err := newInitConfig(t, tc.overrides).Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want an error naming %s", tc.overrides, err, tc.want)
		}
	}

	srv := newInitConfig(t, map[string]interface{}{"server": true, "mp-quic": true, "mp-quic-local-addrs": "not-an-ip"})
	if err := srv.Validate(); err != nil {
		t.Fatalf("server must not validate client-only local addresses: %v", err)
	}
}

// withConfigFileAndArgs runs fn with the working directory switched to a
// temporary one holding netsplain.json (when body is not empty) and os.Args
// replaced by args, both restored afterwards: NewConfig reads ./netsplain.json
// and parses os.Args.
func withConfigFileAndArgs(t *testing.T, body string, args []string, fn func()) {
	t.Helper()
	dir := t.TempDir()
	if body != "" {
		if err := os.WriteFile(filepath.Join(dir, "netsplain.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	oldArgs := os.Args
	os.Args = append([]string{"netsplain"}, args...)
	defer func() {
		os.Args = oldArgs
		_ = os.Chdir(oldWd)
	}()
	fn()
}

// MP-QUIC can be switched on from netsplain.json alone, under the flag
// names, and command-line flags override the file.
func TestMPQUICFromConfigFile(t *testing.T) {
	addrs, wantAddrs := "127.0.0.1,127.0.0.2", []string{"127.0.0.1", "127.0.0.2"}
	if common.MPQUICMultiAddrSupported(runtime.GOOS, true) != nil {
		addrs, wantAddrs = "127.0.0.1", []string{"127.0.0.1"}
	}
	file := `{"mp-quic": true, "mp-quic-local-addrs": "` + addrs + `", "mp-quic-scheduler": "min-rtt"}`

	withConfigFileAndArgs(t, file, nil, func() {
		cfg, err := NewConfig()
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if !cfg.MPQUICEnabled() {
			t.Fatal(`{"mp-quic": true} in netsplain.json must enable MP-QUIC`)
		}
		o := cfg.RequestMPQUIC()
		if o.Scheduler != common.MPQUICSchedulerMinRTT || !slices.Equal(o.LocalAddrs, wantAddrs) {
			t.Errorf("file settings not applied: %+v", o)
		}
		if o.Port != common.DefaultMPQUICPort || o.MaxPaths != common.DefaultMPQUICMaxPaths {
			t.Errorf("keys absent from the file must keep their defaults: %+v", o)
		}

		req := common.ConfigToTestRequest("127.0.0.1", 0, 0, 0, 0, 0, "", false, false, false, false, false, cfg)
		if req.MPQUIC.Scheduler != common.MPQUICSchedulerMinRTT || !slices.Equal(req.MPQUIC.LocalAddrs, wantAddrs) {
			t.Errorf("request: %+v", req.MPQUIC)
		}
	})

	withConfigFileAndArgs(t, file, []string{"--mp-quic-scheduler", "low-latency", "--mp-quic-port", "6203", "--mp-quic-local-addrs", "10.0.0.1"}, func() {
		cfg, err := NewConfig()
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		o := cfg.RequestMPQUIC()
		if !cfg.MPQUICEnabled() || o.Scheduler != common.MPQUICSchedulerLowLatency || o.Port != 6203 || len(o.LocalAddrs) != 1 || o.LocalAddrs[0] != "10.0.0.1" {
			t.Errorf("flags must override the file: enabled=%v %+v", cfg.MPQUICEnabled(), o)
		}
	})

	withConfigFileAndArgs(t, file, []string{"--mp-quic=false"}, func() {
		cfg, err := NewConfig()
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if cfg.MPQUICEnabled() {
			t.Error("--mp-quic=false must override the file's true")
		}
	})

	withConfigFileAndArgs(t, `{"mp-quic": true, "mp-quic-max-paths": 17}`, nil, func() {
		if _, err := NewConfig(); err == nil || !strings.Contains(err.Error(), "mp-quic-max-paths") {
			t.Errorf("max-paths 17 from the file: got %v", err)
		}
	})

	withConfigFileAndArgs(t, "", nil, func() {
		cfg, err := NewConfig()
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if cfg.MPQUICEnabled() {
			t.Error("MP-QUIC must be off by default")
		}
	})
}

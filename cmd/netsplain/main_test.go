package main

import (
	"os"
	"testing"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/config"
)

func TestPrintBanner(t *testing.T) {
	oldStdout := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w

	printBanner()

	w.Close()
	os.Stdout = oldStdout

}

func TestConfigPayloadSizeKeysAreDashed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Init(cfg)

	if err := cfg.Set("small-payload-size", 1460); err != nil {
		t.Fatalf("Set(small-payload-size) failed: %v", err)
	}
	if got := cfg.SmallPayloadSize(); got != 1460 {
		t.Errorf("SmallPayloadSize() = %d, want 1460 (dashed-case key not applied)", got)
	}

	if err := cfg.Set("medium-payload-size", 64512); err != nil {
		t.Fatalf("Set(medium-payload-size) failed: %v", err)
	}
	if got := cfg.MediumPayloadSize(); got != 64512 {
		t.Errorf("MediumPayloadSize() = %d, want 64512 (dashed-case key not applied)", got)
	}

	if err := cfg.Set("large-payload-size", 1044480); err != nil {
		t.Fatalf("Set(large-payload-size) failed: %v", err)
	}
	if got := cfg.LargePayloadSize(); got != 1044480 {
		t.Errorf("LargePayloadSize() = %d, want 1044480 (dashed-case key not applied)", got)
	}

	switch err := cfg.Set("small_payload_size", 999); {
	case err != nil:
		t.Logf("Set with snake_case key rejected as expected: %v", err)

	default:
		if got := cfg.SmallPayloadSize(); got != 1460 {
			t.Errorf("snake_case Set changed SmallPayloadSize() to %d; expected it to remain 1460", got)
		}
	}
}

func TestResolveLogLevel(t *testing.T) {
	cases := []struct {
		name    string
		level   string
		verbose bool
		want    iqlog.Level
		wantOK  bool
	}{
		{name: "should fall back to info when level is empty and verbose is false", level: "", verbose: false, want: iqlog.LevelInfo, wantOK: true},
		{name: "should fall back to debug when level is empty and verbose is true", level: "", verbose: true, want: iqlog.LevelDebug, wantOK: true},
		{name: "should return debug for explicit debug", level: "debug", verbose: false, want: iqlog.LevelDebug, wantOK: true},
		{name: "should return info for explicit info", level: "info", verbose: false, want: iqlog.LevelInfo, wantOK: true},
		{name: "should return warn for explicit warn", level: "warn", verbose: false, want: iqlog.LevelWarn, wantOK: true},
		{name: "should return error for explicit error", level: "error", verbose: false, want: iqlog.LevelError, wantOK: true},
		{name: "should return warn for warning", level: "warning", verbose: false, want: iqlog.LevelWarn, wantOK: true},
		{name: "should return debug for DEBUG regardless of case", level: "DEBUG", verbose: false, want: iqlog.LevelDebug, wantOK: true},
		{name: "should trim surrounding whitespace", level: "  debug  ", verbose: false, want: iqlog.LevelDebug, wantOK: true},
		{name: "should fall back to info with ok=false for unknown level", level: "bogus", verbose: true, want: iqlog.LevelInfo, wantOK: false},

		{name: "should prefer explicit info over verbose=true", level: "info", verbose: true, want: iqlog.LevelInfo, wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := resolveLogLevel(tc.level, tc.verbose)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("resolveLogLevel(%q, %v) = (%v, %v), want (%v, %v)", tc.level, tc.verbose, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestResolveLogFormat(t *testing.T) {
	cases := []struct {
		name     string
		format   string
		wantJSON bool
		wantOK   bool
	}{
		{name: "should return console for console", format: "console", wantJSON: false, wantOK: true},
		{name: "should return json for json", format: "json", wantJSON: true, wantOK: true},
		{name: "should return console for empty format", format: "", wantJSON: false, wantOK: true},
		{name: "should return json for JSON regardless of case", format: "JSON", wantJSON: true, wantOK: true},
		{name: "should fall back to console with ok=false for unknown format", format: "xml", wantJSON: false, wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := resolveLogFormat(tc.format)
			if got != tc.wantJSON || ok != tc.wantOK {
				t.Errorf("resolveLogFormat(%q) = (%v, %v), want (%v, %v)", tc.format, got, ok, tc.wantJSON, tc.wantOK)
			}
		})
	}
}

// initLogging must apply the resolved level to the global logger and must
// not panic on unknown level or format values (both fall back to safe
// defaults with a warning).
func TestInitLogging(t *testing.T) {
	cfg := &config.Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	t.Run("should apply explicit error level globally", func(t *testing.T) {
		if err := cfg.Set("log-level", "error"); err != nil {
			t.Fatalf("Set(log-level) failed: %v", err)
		}
		initLogging(cfg)
		if !iqlog.GlobalLogger.Enabled(iqlog.LevelError) {
			t.Errorf("error level should be enabled after initLogging with log-level=error")
		}
		if iqlog.GlobalLogger.Enabled(iqlog.LevelInfo) {
			t.Errorf("info level should be suppressed when log level is error")
		}
	})

	t.Run("should enable debug when level is empty and verbose is true", func(t *testing.T) {
		if err := cfg.Set("log-level", ""); err != nil {
			t.Fatalf("Set(log-level) failed: %v", err)
		}
		if err := cfg.Set("verbose", true); err != nil {
			t.Fatalf("Set(verbose) failed: %v", err)
		}
		initLogging(cfg)
		if !iqlog.GlobalLogger.Enabled(iqlog.LevelDebug) {
			t.Errorf("debug level should be enabled when verbose is set and log-level is empty")
		}
	})

	t.Run("should not panic on unknown level and format", func(t *testing.T) {
		if err := cfg.Set("log-level", "bogus"); err != nil {
			t.Fatalf("Set(log-level) failed: %v", err)
		}
		if err := cfg.Set("log-format", "xml"); err != nil {
			t.Fatalf("Set(log-format) failed: %v", err)
		}
		initLogging(cfg)
		if !iqlog.GlobalLogger.Enabled(iqlog.LevelInfo) {
			t.Errorf("info level should be enabled after unknown level falls back")
		}
	})
}

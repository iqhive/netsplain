package main

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
)

func TestPrintBanner(t *testing.T) {
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()

	drained := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, r)
		close(drained)
	}()
	os.Stdout = w

	printBanner()

	os.Stdout = oldStdout
	w.Close()
	<-drained

}

// runClient must use dashed-case config keys matching the cfggo tags so the
// payload-size accessors see the assigned values. cfggo.Set accepts unknown
// keys without applying them to these accessors.
func TestConfigPayloadSizeKeysAreDashed(t *testing.T) {
	cfg := &config.Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatal(err)
	}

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
		if !iqlog.Enabled(iqlog.LevelError) {
			t.Errorf("error level should be enabled after initLogging with log-level=error")
		}
		if iqlog.Enabled(iqlog.LevelInfo) {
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
		if !iqlog.Enabled(iqlog.LevelDebug) {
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
		if !iqlog.Enabled(iqlog.LevelInfo) {
			t.Errorf("info level should be enabled after unknown level falls back")
		}
	})
}

// newTestConfig returns an initialised config with the given keys set.
func newTestConfig(t *testing.T, set map[string]interface{}) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	for k, v := range set {
		if err := cfg.Set(k, v); err != nil {
			t.Fatalf("Set(%s) failed: %v", k, err)
		}
	}
	return cfg
}

func hasTest(tests []common.TestType, want common.TestType) bool {
	for _, tt := range tests {
		if tt == want {
			return true
		}
	}
	return false
}

// The default test set includes the TLS Fast Open test even without
// --use-tls (servers listen for TLS by default), marked implicit so a
// server without a TLS listener skips it instead of failing it. --use-tls
// or an explicit --tls-fastopen keeps it a hard failure, and an explicit
// selection replaces the default set.
func TestSelectClientTests(t *testing.T) {
	tests, implicit := selectClientTests(newTestConfig(t, nil))
	if !hasTest(tests, common.TLSFastOpenTest) || !hasTest(tests, common.TCPFastOpenTest) || !implicit {
		t.Fatalf("default set %v (implicit TLS %v): want TCP and TLS Fast Open, TLS implicit", tests, implicit)
	}

	tests, implicit = selectClientTests(newTestConfig(t, map[string]interface{}{"use-tls": true}))
	if !hasTest(tests, common.TLSFastOpenTest) || implicit {
		t.Fatalf("default set with --use-tls %v (implicit %v): want TLS Fast Open, not implicit", tests, implicit)
	}

	tests, implicit = selectClientTests(newTestConfig(t, map[string]interface{}{"tcp": true}))
	if len(tests) != 1 || tests[0] != common.TCPTest || implicit {
		t.Fatalf("--tcp selected %v (implicit %v), want only the TCP test", tests, implicit)
	}

	tests, implicit = selectClientTests(newTestConfig(t, map[string]interface{}{"tls-fastopen": true}))
	if len(tests) != 1 || tests[0] != common.TLSFastOpenTest || implicit {
		t.Fatalf("--tls-fastopen selected %v (implicit %v), want the explicit TLS Fast Open test", tests, implicit)
	}
}

// A dedicated Fast Open test that fell back to plain TCP (no stream tried
// TFO) keeps its plain type; one that tried TFO is labelled as Fast Open.
func TestLabelFastOpenResultFallback(t *testing.T) {
	fallback := common.TestResult{Type: common.TCPTest}
	labelFastOpenResult(&fallback, common.TCPFastOpenTest)
	if fallback.Type != common.TCPTest {
		t.Fatalf("fallback relabelled as %q", fallback.Type)
	}
	tried := common.TestResult{Type: common.TCPTest, FastOpenAttempted: true, FastOpenStreams: 1}
	labelFastOpenResult(&tried, common.TLSFastOpenTest)
	if tried.Type != common.TLSFastOpenTest {
		t.Fatalf("Fast Open result typed %q", tried.Type)
	}
}

func TestInvestigationReason(t *testing.T) {
	problems := []common.DetectedProblem{
		{Kind: common.FastOpenProblemClientDisabled},
		{Kind: common.FastOpenProblemStall, Investigate: true},
		{Kind: common.FastOpenProblemStall, Investigate: true},
		{Kind: common.FastOpenProblemSYNDataDropped, Investigate: true},
	}
	if got := investigationReason(common.InvestigateAuto, problems); got != "stall-after-handshake, syn-data-dropped" {
		t.Fatalf("auto reason %q", got)
	}
	if got := investigationReason(common.InvestigateAll, nil); got != "--investigate" {
		t.Fatalf("forced reason %q", got)
	}
	if investigateMode(newTestConfig(t, nil)) != common.InvestigateAuto {
		t.Fatalf("default investigate mode is not auto")
	}
	if investigateMode(newTestConfig(t, map[string]interface{}{"investigate": true})) != common.InvestigateAll {
		t.Fatalf("--investigate does not select all modes")
	}
}

// A TCP/TLS result with stalled TCP Fast Open streams is flagged right
// after its test; one without stalls prints nothing.
func TestNoteFastOpenStall(t *testing.T) {
	capture := func(r common.TestResult) string {
		old := os.Stdout
		rp, wp, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = wp
		noteFastOpenStall(&r)
		_ = wp.Close()
		os.Stdout = old
		buf := make([]byte, 4096)
		n, _ := rp.Read(buf)
		return string(buf[:n])
	}
	if out := capture(common.TestResult{FastOpenStreams: 4, FastOpenUsedStreams: 4}); out != "" {
		t.Fatalf("healthy run printed %q", out)
	}
	if out := capture(common.TestResult{FastOpenStreams: 4, FastOpenUsedStreams: 4, FastOpenStalledStreams: 1}); out != "  ! TCP Fast Open: 1 of 4 streams stalled after the handshake\n" {
		t.Fatalf("stalled run printed %q", out)
	}
}

// The summary's test duration is the time the tests took. What follows an
// address's tests, such as its investigations and the analysis of its
// capture, is not part of it even when another address's tests come after.
func TestTestDurationLeavesOutTheGaps(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(s), 0) }
	var w stopwatch
	w.start(at(0))
	w.stop(at(10))
	// 8 s of PCAP analysis, 12 s of investigations.
	w.start(at(30))
	w.stop(at(45))
	if w.total != 25*time.Second {
		t.Errorf("10 s and 15 s of tests with 20 s in between: %v, want 25s", w.total)
	}
}

func TestClientExitStatus(t *testing.T) {
	for _, tt := range []struct {
		name            string
		interrupted     bool
		results, failed int
		outputLost      bool
		want            int
	}{
		{"every test produced a result", false, 3, 0, false, 0},
		{"some failed", false, 2, 1, false, 2},
		{"no result", false, 0, 3, false, 1},
		{"results not exported", false, 3, 0, true, 1},
		{"some failed and results not exported", false, 2, 1, true, 1},
		{"interrupted", true, 2, 1, false, 130},
		{"interrupted before any result", true, 0, 1, false, 130},
	} {
		if got := clientExitStatus(tt.interrupted, tt.results, tt.failed, tt.outputLost); got != tt.want {
			t.Errorf("%s: exit status %d, want %d", tt.name, got, tt.want)
		}
	}
}

// --mp-quic is an enable flag, not a selector: alone it adds MP-QUIC to the
// default set, with --quic it adds it to QUIC, and with --all-tests=false
// and nothing else selected it runs on its own. It is never in the default
// set by itself, and the implicit TLS Fast Open semantics are unchanged.
func TestSelectClientTestsMPQUIC(t *testing.T) {
	defaults, _ := selectClientTests(newTestConfig(t, nil))
	if hasTest(defaults, common.MPQUICTest) {
		t.Fatalf("MP-QUIC must not be in the default set: %v", defaults)
	}

	tests, implicit := selectClientTests(newTestConfig(t, map[string]interface{}{"mp-quic": true}))
	if len(tests) != len(defaults)+1 || tests[len(tests)-1] != common.MPQUICTest || !implicit {
		t.Fatalf("--mp-quic: %v (implicit TLS %v), want the default set %v plus MP-QUIC, TLS implicit", tests, implicit, defaults)
	}

	tests, implicit = selectClientTests(newTestConfig(t, map[string]interface{}{"mp-quic": true, "quic": true}))
	if len(tests) != 2 || tests[0] != common.QUICTest || tests[1] != common.MPQUICTest || implicit {
		t.Fatalf("--quic --mp-quic: %v (implicit %v), want QUIC then MP-QUIC", tests, implicit)
	}

	tests, _ = selectClientTests(newTestConfig(t, map[string]interface{}{"mp-quic": true, "all-tests": false}))
	if len(tests) != 1 || tests[0] != common.MPQUICTest {
		t.Fatalf("--mp-quic --all-tests=false: %v, want MP-QUIC only", tests)
	}
}

// The server's MP-QUIC wiring: off (nil, no start-up line) by default;
// with --mp-quic the configured port, scheduler and path limit without the
// client-only local addresses, and one line saying whether it listens.
func TestServerMPQUICWiring(t *testing.T) {
	cfg := newTestConfig(t, nil)
	if o := serverMPQUICOptions(cfg); o != nil {
		t.Fatalf("MP-QUIC must be off by default: %+v", o)
	}
	if line := mpquicListenerLine(nil, false, 0); line != "" {
		t.Fatalf("default server must print nothing about MP-QUIC, got %q", line)
	}

	cfg = newTestConfig(t, map[string]interface{}{"server": true, "mp-quic": true, "mp-quic-port": 35299, "mp-quic-scheduler": "min-rtt", "mp-quic-max-paths": 6, "mp-quic-local-addrs": "127.0.0.1,127.0.0.2"})
	o := serverMPQUICOptions(cfg)
	if o == nil || o.Port != 35299 || o.Scheduler != common.MPQUICSchedulerMinRTT || o.MaxPaths != 6 || o.LocalAddrs != nil {
		t.Fatalf("server options: %+v", o)
	}
	if got, want := mpquicListenerLine(o, true, 35299), "MP-QUIC listener: on UDP port 35299 (ALPN netsplain-mpquic-v1, scheduler min-rtt, max 6 paths)"; got != want {
		t.Errorf("listening line %q, want %q", got, want)
	}
	if got := mpquicListenerLine(o, false, 0); got != "MP-QUIC listener: off (see warning above)" {
		t.Errorf("failed listener line %q", got)
	}
}

// The port in --client reaches the UDP tests also when --tcp-port already
// names it.
func TestApplyClientPort(t *testing.T) {
	for _, tt := range []struct {
		overrides map[string]interface{}
		tcp, udp  int
	}{
		{map[string]interface{}{"client": "192.0.2.1:6000"}, 6000, 6000},
		{map[string]interface{}{"client": "192.0.2.1:6000", "tcp-port": 6000}, 6000, 6000},
		{map[string]interface{}{"client": "192.0.2.1:6000", "udp-port": 6000}, 6000, 6000},
		{map[string]interface{}{"client": "192.0.2.1:6000", "tcp-port": 7000}, 7000, 6000},
		{map[string]interface{}{"client": "192.0.2.1"}, 5201, 5201},
	} {
		cfg := newTestConfig(t, tt.overrides)
		if err := applyClientPort(cfg); err != nil {
			t.Errorf("%v: %v", tt.overrides, err)
		}
		if cfg.TCPPort() != tt.tcp || cfg.UDPPort() != tt.udp {
			t.Errorf("%v: TCP port %d, UDP port %d; want %d, %d", tt.overrides, cfg.TCPPort(), cfg.UDPPort(), tt.tcp, tt.udp)
		}
	}
	if err := applyClientPort(newTestConfig(t, map[string]interface{}{"client": "192.0.2.1:70000"})); err == nil {
		t.Error("port 70000 accepted")
	}
}

// The client's banner names the MP-QUIC port only when --mp-quic is set.
func TestClientPortsLabel(t *testing.T) {
	if got := clientPortsLabel(newTestConfig(t, nil)); got != "ports 5201/5202/5201/5202" {
		t.Errorf("default banner ports %q", got)
	}
	if got := clientPortsLabel(newTestConfig(t, map[string]interface{}{"mp-quic": true})); got != "ports 5201/5202/5201/5202, MP-QUIC 5203" {
		t.Errorf("--mp-quic banner ports %q", got)
	}
}

// The MP-QUIC completion line names the paths and scheduler, and the
// degradation notes of both legs once each.
func TestMPQUICCompletion(t *testing.T) {
	r := &common.TestResult{MPQUIC: &common.MPQUICInfo{Negotiated: true, Scheduler: "round-robin", Paths: make([]common.MPQUICPath, 2)}}
	if d, n := mpquicCompletion(r); d != "2 paths, round-robin" || n != "" {
		t.Errorf("two paths: %q %q", d, n)
	}
	note := "one local address: single path (give --mp-quic-local-addrs two or more addresses of the server's family for multipath)"
	r = &common.TestResult{
		MPQUIC:   &common.MPQUICInfo{Negotiated: true, Scheduler: "round-robin", Paths: make([]common.MPQUICPath, 1), Note: note},
		Download: &common.TestResult{MPQUIC: &common.MPQUICInfo{Note: note}},
	}
	if d, n := mpquicCompletion(r); d != "1 path, round-robin" || n != note {
		t.Errorf("one path: %q %q", d, n)
	}
	r.Download.MPQUIC.Note = "path 127.0.0.2:4000 carried no traffic"
	if _, n := mpquicCompletion(r); n != note+"; path 127.0.0.2:4000 carried no traffic" {
		t.Errorf("both legs' notes: %q", n)
	}
	r = &common.TestResult{MPQUIC: &common.MPQUICInfo{Negotiated: false, Scheduler: "round-robin", Paths: make([]common.MPQUICPath, 1), Note: "server did not negotiate multipath: ran single-path"}}
	if d, _ := mpquicCompletion(r); d != "single path, round-robin" {
		t.Errorf("not negotiated: %q", d)
	}
	if d, _ := mpquicCompletion(&common.TestResult{}); d != "no path report" {
		t.Errorf("no report: %q", d)
	}
}

// The per-address build line and the server version the summary records.
func TestDescribeVersions(t *testing.T) {
	cases := []struct {
		name       string
		probe      *common.FastOpenProbe
		line, kept string
	}{
		{"stamped server", &common.FastOpenProbe{Reachable: true, Server: &common.ServerInfo{Version: "v0.0.0-example.1", OS: "linux"}},
			"client v0.0.0-example.2; server v0.0.0-example.1 (linux)", "v0.0.0-example.1"},
		{"older development server", &common.FastOpenProbe{Reachable: true, Server: &common.ServerInfo{OS: "windows"}},
			"client v0.0.0-example.2; server dev (windows)", "dev"},
		{"legacy server", &common.FastOpenProbe{Reachable: true, LegacyServer: true},
			"client v0.0.0-example.2; server unknown (older netsplain server)", "unknown"},
		{"probe failed", &common.FastOpenProbe{Error: "connection refused"}, "client v0.0.0-example.2; server not probed", ""},
		{"not probed", nil, "client v0.0.0-example.2; server not probed", ""},
	}
	for _, c := range cases {
		line, kept := describeVersions("v0.0.0-example.2", c.probe)
		if line != c.line || kept != c.kept {
			t.Errorf("%s:\n got %q, %q\nwant %q, %q", c.name, line, kept, c.line, c.kept)
		}
	}
}

// The banner's version line keeps the box's width whatever the version.
func TestBannerCentre(t *testing.T) {
	for _, v := range []string{"v0.0.0-example.1", "dev", "v0.0.0-20250101010203-1a2b3c4d5e6f+dirty", strings.Repeat("x", 80)} {
		got := bannerCentre(v, bannerWidth)
		if n := len([]rune(got)); n != bannerWidth {
			t.Errorf("%q: %d columns, want %d", v, n, bannerWidth)
		}
		if len(v) < bannerWidth-2 && strings.TrimSpace(got) != v {
			t.Errorf("%q: got %q", v, got)
		}
	}
}

// The congestion-control readiness line: this host's default and the
// server's from the probe, or why the server's is unknown.
func TestDescribeCongestionReadiness(t *testing.T) {
	local := common.CongestionHostInfo{Platform: "linux", Default: "cubic", Source: common.CCSourceSystemDefault, Available: []string{"reno", "cubic"}}
	server := &common.CongestionHostInfo{Platform: "linux", Default: "bbr", Source: common.CCSourceSystemDefault, Available: []string{"reno", "cubic", "bbr"}}
	cases := []struct {
		name  string
		probe *common.FastOpenProbe
		want  string
	}{
		{"new server", &common.FastOpenProbe{Reachable: true, Server: &common.ServerInfo{Congestion: server}},
			"client cubic (host default; available reno cubic); server bbr (host default; available reno cubic bbr)"},
		{"legacy", &common.FastOpenProbe{Reachable: true, LegacyServer: true}, "client cubic (host default; available reno cubic); server unknown (older netsplain server)"},
		{"no congestion info", &common.FastOpenProbe{Reachable: true, Server: &common.ServerInfo{}}, "client cubic (host default; available reno cubic); server unknown (it predates congestion reporting)"},
		{"probe failed", &common.FastOpenProbe{Error: "connection refused"}, "client cubic (host default; available reno cubic); server unknown (probe failed)"},
		{"not probed", nil, "client cubic (host default; available reno cubic); server not probed"},
	}
	for _, c := range cases {
		if got := describeCongestionReadiness(local, c.probe); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	windows := common.CongestionHostInfo{Platform: "windows", Default: "cubic", Source: common.CCSourceInferred, Detail: "Windows build 19045 default"}
	if got := hostCongestionLabel(windows); got != "cubic? (inferred: Windows build 19045 default)" {
		t.Errorf("windows: %q", got)
	}
	if got := hostCongestionLabel(common.CongestionHostInfo{Platform: "plan9", Source: common.CCSourceUnknown}); got != "unknown" {
		t.Errorf("unknown platform: %q", got)
	}
}

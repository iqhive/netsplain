package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/server"
)

// mpquicConfig is a config with what the selection screen and the local
// and remote runs read, MP-QUIC on the given port.
func mpquicConfig(mpquicPort int, enabled bool, localAddrs string) *config.Config {
	return &config.Config{
		Client:           func() string { return "" },
		TCPPort:          func() int { return 0 },
		TLSPort:          func() int { return 0 },
		UDPPort:          func() int { return 0 },
		QUICPort:         func() int { return 0 },
		DNSServerPort:    func() int { return 53 },
		DNSServerIP:      func() string { return "" },
		Verbose:          func() bool { return false },
		UseTLS:           func() bool { return false },
		UseIPv6:          func() bool { return false },
		TLSVerifyCert:    func() bool { return false },
		TLSSessionResume: func() bool { return true },
		Duration:         func() int { return 1 },
		OneWay:           func() bool { return false },
		MPQUIC:           func() bool { return enabled },
		MPQUICPort:       func() int { return mpquicPort },
		MPQUICLocalAddrs: func() string { return localAddrs },
		MPQUICScheduler:  func() string { return common.MPQUICSchedulerMinRTT },
		MPQUICMaxPaths:   func() int { return 3 },
	}
}

// MP-QUIC follows Bufferbloat in the selection screen and counts as one
// test group per address. "Run Selected Tests" follows all test rows.
func TestTestSelectionMPQUICRow(t *testing.T) {
	m := bareModel()
	m.currentScreen = testSelectionScreen
	for i := 0; i < 10; i++ {
		m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyDown})
	}
	if m.cursor != runSelectedRow || runSelectedRow != 7 {
		t.Fatalf("cursor stops at %d, want the Run row %d", m.cursor, runSelectedRow)
	}
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyUp})
	if m.cursor != testMPQUIC {
		t.Fatalf("cursor %d, want the MP-QUIC row", m.cursor)
	}
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeySpace, Runes: []rune(" ")})
	if _, ok := m.selected[testMPQUIC]; !ok {
		t.Fatal("space did not tick MP-QUIC")
	}
	view := m.View()
	for _, want := range []string{"[x] MP-QUIC Test", "Run Selected Tests", "MP-QUIC: Large size", "--mp-quic"} {
		if !strings.Contains(view, want) {
			t.Errorf("view missing %q:\n%s", want, view)
		}
	}
	if strings.Index(view, "Bufferbloat Test") > strings.Index(view, "MP-QUIC Test") {
		t.Errorf("MP-QUIC must follow Bufferbloat:\n%s", view)
	}
	if got := countSelectedGroups(map[int]struct{}{testTCP: {}, testMPQUIC: {}, runSelectedRow: {}}); got != 2 {
		t.Errorf("countSelectedGroups = %d, want 2 (the Run row is not a test)", got)
	}

	m.cursor = runSelectedRow
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeySpace, Runes: []rune(" ")})
	if _, ok := m.selected[runSelectedRow]; ok {
		t.Error("the Run row became a selection")
	}
}

// --mp-quic ticks the MP-QUIC row from the start, as it adds the test to a
// CLI run; without it nothing is preselected.
func TestNewModelPreselectsMPQUIC(t *testing.T) {
	switch m := NewModel(mpquicConfig(0, true, "")); {
	case len(m.selected) != 1:
		t.Errorf("--mp-quic: selected %v, want MP-QUIC only", m.selected)

	default:
		if _, ok := m.selected[testMPQUIC]; !ok {
			t.Errorf("--mp-quic: selected %v, want MP-QUIC", m.selected)
		}
	}
	if m := NewModel(mpquicConfig(0, false, "")); len(m.selected) != 0 {
		t.Errorf("without --mp-quic: selected %v, want none", m.selected)
	}
}

// The selection hint names the settings the run will use; in remote mode
// the local addresses (this machine's) are not passed to the API host.
func TestMPQUICSelectionHint(t *testing.T) {
	cfg := mpquicConfig(5303, true, "192.0.2.1,192.0.2.2")
	local := mpquicSelectionHint(cfg, localMode)
	for _, want := range []string{"UDP port 5303", "min-rtt scheduler", "max 3 paths", "local addresses 192.0.2.1, 192.0.2.2", "--mp-quic"} {
		if !strings.Contains(local, want) {
			t.Errorf("local hint missing %q: %s", want, local)
		}
	}
	remote := mpquicSelectionHint(cfg, remoteMode)
	if strings.Contains(remote, "192.0.2.1") || !strings.Contains(remote, "API host uses its own source address") {
		t.Errorf("remote hint: %s", remote)
	}
	if h := mpquicSelectionHint(mpquicConfig(0, false, ""), localMode); !strings.Contains(h, "UDP port 5203") || !strings.Contains(h, "one path") {
		t.Errorf("default hint: %s", h)
	}
}

// Remote mode posts the MP-QUIC settings to /api/test/mp_quic (snake_case
// keys, no local addresses) and shows the result with its paths.
func TestRemoteMPQUIC(t *testing.T) {
	var mu sync.Mutex
	var body map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/test/mp_quic", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(common.TestResult{
			Type: common.MPQUICTest, Size: common.LargeTest, MeanThroughput: 500, MinThroughput: 400, MaxThroughput: 600,
			MPQUIC: &common.MPQUICInfo{Negotiated: true, Scheduler: common.MPQUICSchedulerMinRTT, MaxPaths: 3, Paths: []common.MPQUICPath{
				{ID: 0, Local: "198.51.100.7:40000", Remote: "192.0.2.10:5303", Mbps: 500, SharePct: 100, PacketsSent: 10, BytesSent: 10_000, PacketsReceived: 10, PeerMatched: true, CwndBytes: 65536, PeakCwndBytes: 131072},
			}},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := NewModel(mpquicConfig(5303, true, "192.0.2.1,192.0.2.2"))
	m.mode = remoteMode
	m.apiEndpoint = srv.URL
	m.serverAddr = "192.0.2.10:5201"
	ch := make(chan tea.Msg, 16)
	go m.runRemoteTests(ch)
	var done testCompleteMsg
	var total int
	for msg := range ch {
		if p, ok := msg.(testProgressMsg); ok {
			total = p.totalTests
			continue
		}
		done = msg.(testCompleteMsg)
		break
	}
	if total != 1 || len(done.errors) > 0 || len(done.results) != 1 {
		t.Fatalf("total %d, errors %v, results %d", total, done.errors, len(done.results))
	}
	mu.Lock()
	defer mu.Unlock()
	want := map[string]any{"server_addr": "192.0.2.10", "server_mp_quic_port": 5303.0, "scheduler": "min-rtt", "max_paths": 3.0, "size": "large", "one_way": false}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("request %s = %v, want %v (body %v)", k, body[k], v, body)
		}
	}
	if _, ok := body["local_addrs"]; ok {
		t.Errorf("this machine's local addresses were sent to the API host: %v", body)
	}

	m.testResults = done.results
	out := m.formatGroupedResults()
	for _, want := range []string{"MP-QUIC Results:", "Large Up: paths 1/1", "path 0 198.51.100.7:40000 → 192.0.2.10:5303", "cwnd 64.00 KB / 128.00 KB"} {
		if !strings.Contains(out, want) {
			t.Errorf("results missing %q:\n%s", want, out)
		}
	}
}

// Local mode runs MP-QUIC against a real loopback server: live progress
// under the MP-QUIC heading on both legs, one completed group, and a
// result with its per-path report.
func TestLocalMPQUICRun(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a loopback throughput test")
	}
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	s.SetMPQUIC(&common.MPQUICOptions{Port: 0})
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	if s.GetMPQUICPort() == 0 {
		t.Fatal("MP-QUIC listener did not start")
	}
	cfg := mpquicConfig(s.GetMPQUICPort(), true, "")
	tcpPort := s.GetTCPPort()
	cfg.TCPPort = func() int { return tcpPort }
	cfg.MPQUICScheduler = func() string { return common.MPQUICSchedulerRoundRobin }

	m := NewModel(cfg)
	m.serverAddr = "127.0.0.1"
	ch := make(chan tea.Msg, 1024)
	go m.runLocalTestsWithProgress(ch)

	headings := map[string]bool{}
	var done testCompleteMsg
	timeout := time.After(60 * time.Second)
wait:
	for {
		select {
		case msg := <-ch:
			switch v := msg.(type) {
			case testProgressMsg:
				headings[v.testName] = true
				if v.totalTests != 1 {
					t.Errorf("totalTests %d, want 1", v.totalTests)
				}
			case testCompleteMsg:
				done = v
				break wait
			}
		case <-timeout:
			t.Fatal("local MP-QUIC run did not finish")
		}
	}
	if len(done.errors) > 0 || len(done.results) != 1 {
		t.Fatalf("errors %v, results %d", done.errors, len(done.results))
	}
	for _, h := range []string{"MP-QUIC large (IPv4) upload", "MP-QUIC large (IPv4) download"} {
		if !headings[h] {
			t.Errorf("no progress under %q; got %v", h, headings)
		}
	}
	r := done.results[0]
	if r.Type != common.MPQUICTest || r.MPQUIC == nil || len(r.MPQUIC.Paths) == 0 || r.Download == nil {
		t.Fatalf("result %+v", r)
	}
	if r.MPQUIC.Scheduler != common.MPQUICSchedulerRoundRobin {
		t.Errorf("scheduler %q: cfg not used", r.MPQUIC.Scheduler)
	}
	m.testResults = done.results
	out := m.formatGroupedResults()
	if !strings.Contains(out, "MP-QUIC Results:") || !strings.Contains(out, "Large Up: paths") || !strings.Contains(out, "Large Down: paths") {
		t.Errorf("results view:\n%s", out)
	}
}

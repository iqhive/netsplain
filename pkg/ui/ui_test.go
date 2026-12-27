package ui

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
)

func TestRunInteractiveUI(t *testing.T) {
	cfg, err := config.NewConfig()
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	model := NewModel(cfg)

	if model.currentScreen != connectionModeScreen {
		t.Errorf("Expected initial screen to be connectionModeScreen when no client is configured, got %v", model.currentScreen)
	}

	if model.skippedMainMenu {
		t.Error("Expected skippedMainMenu to be false when no client is configured")
	}

	if model.cfg == nil {
		t.Error("Model config should not be nil")
	}
}

func TestModelInit(t *testing.T) {
	cfg, err := config.NewConfig()
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	model := NewModel(cfg)
	cmd := model.Init()

	_ = cmd
}

func TestNewModelWithPreConfiguredClient(t *testing.T) {
	cfg, err := config.NewConfig()
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	model1 := NewModel(cfg)
	if model1.currentScreen != connectionModeScreen {
		t.Errorf("Expected connectionModeScreen when no client configured, got %v", model1.currentScreen)
	}
	if model1.skippedMainMenu {
		t.Error("Expected skippedMainMenu to be false when no client configured")
	}

}

// bareModel builds a model from a config that supplies only the accessor the
// constructor and the tested screens need, so no config file or network is
// touched.
func bareModel() model {
	return NewModel(&config.Config{Client: func() string { return "" }})
}

func runesKey(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

// press sends msg through Update and returns the concrete model.
func press(t *testing.T, m model, msg tea.Msg) (model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	got, ok := next.(model)
	if !ok {
		t.Fatalf("Update returned %T, want model", next)
	}
	return got, cmd
}

// isQuit reports whether cmd is the tea.Quit command.
func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

// Text-entry screens must accept q in hostnames, URLs and API keys; only
// ctrl+c quits.
func TestTextEntryScreensAcceptQ(t *testing.T) {
	cases := []struct {
		name            string
		screen          screen
		inputMode       string
		inputBuffer     string
		key             tea.KeyMsg
		wantQuit        bool
		wantScreen      screen
		wantServerAddr  string
		wantInputBuffer string
	}{
		{
			name:           "server config: q is appended",
			screen:         serverConfigScreen,
			key:            runesKey("q"),
			wantScreen:     serverConfigScreen,
			wantServerAddr: "localhost:5201q",
		},
		{
			name:            "remote config endpoint: q is appended",
			screen:          remoteConfigScreen,
			inputMode:       "endpoint",
			inputBuffer:     "http://",
			key:             runesKey("q"),
			wantScreen:      remoteConfigScreen,
			wantServerAddr:  "localhost:5201",
			wantInputBuffer: "http://q",
		},
		{
			name:            "remote config key: q is appended",
			screen:          remoteConfigScreen,
			inputMode:       "key",
			key:             runesKey("q"),
			wantScreen:      remoteConfigScreen,
			wantServerAddr:  "localhost:5201",
			wantInputBuffer: "q",
		},
		{
			name:           "server config: ctrl+c still quits",
			screen:         serverConfigScreen,
			key:            tea.KeyMsg{Type: tea.KeyCtrlC},
			wantQuit:       true,
			wantScreen:     serverConfigScreen,
			wantServerAddr: "localhost:5201",
		},
		{
			name:           "remote config: ctrl+c still quits",
			screen:         remoteConfigScreen,
			inputMode:      "endpoint",
			key:            tea.KeyMsg{Type: tea.KeyCtrlC},
			wantQuit:       true,
			wantScreen:     remoteConfigScreen,
			wantServerAddr: "localhost:5201",
		},
		{
			name:           "server config: esc goes back without quitting",
			screen:         serverConfigScreen,
			key:            tea.KeyMsg{Type: tea.KeyEsc},
			wantScreen:     mainMenuScreen,
			wantServerAddr: "localhost:5201",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			m.currentScreen = tc.screen
			m.inputMode = tc.inputMode
			m.inputBuffer = tc.inputBuffer

			got, cmd := press(t, m, tc.key)

			if isQuit(cmd) != tc.wantQuit {
				t.Errorf("quit = %v, want %v", isQuit(cmd), tc.wantQuit)
			}
			if got.currentScreen != tc.wantScreen {
				t.Errorf("screen = %v, want %v", got.currentScreen, tc.wantScreen)
			}
			if got.serverAddr != tc.wantServerAddr {
				t.Errorf("serverAddr = %q, want %q", got.serverAddr, tc.wantServerAddr)
			}
			if got.inputBuffer != tc.wantInputBuffer {
				t.Errorf("inputBuffer = %q, want %q", got.inputBuffer, tc.wantInputBuffer)
			}
		})
	}
}

func latencyRow(label string, min, avg, max float64) string {
	return fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f\n", label, min, avg, max)
}

// Latency tables must include DNS results even though they have no Size.
func TestFormatLatencyTableRendersUnsizedResults(t *testing.T) {
	cases := []struct {
		name     string
		testType common.TestType
		results  []common.TestResult
		wantRows []string // expected in this order
		notWant  []string
	}{
		{
			name:     "dns result with min/mean/max",
			testType: common.DNSTest,
			results: []common.TestResult{
				{Type: common.DNSTest, MinLatency: 1.5, MeanLatency: 2.5, MaxLatency: 4},
			},
			wantRows: []string{latencyRow("DNS", 1.5, 2.5, 4)},
		},
		{
			name:     "dns result with mean only uses mean for min and max",
			testType: common.DNSTest,
			results: []common.TestResult{
				{Type: common.DNSTest, MeanLatency: 3.25},
			},
			wantRows: []string{latencyRow("DNS", 3.25, 3.25, 3.25)},
		},
		{
			name:     "two dns runs (IPv4 and IPv6) are merged",
			testType: common.DNSTest,
			results: []common.TestResult{
				{Type: common.DNSTest, MinLatency: 2, MeanLatency: 4, MaxLatency: 6},
				{Type: common.DNSTest, MinLatency: 1, MeanLatency: 2, MaxLatency: 9},
			},
			wantRows: []string{latencyRow("DNS", 1, 3, 9)},
		},
		{
			name:     "sized rows are kept and precede the unsized row",
			testType: common.DNSTest,
			results: []common.TestResult{
				{Type: common.DNSTest, MinLatency: 1, MeanLatency: 2, MaxLatency: 3},
				{Type: common.DNSTest, Size: common.SmallTest, MinLatency: 5, MeanLatency: 6, MaxLatency: 7},
			},
			wantRows: []string{latencyRow("Small", 5, 6, 7), latencyRow("DNS", 1, 2, 3)},
		},
		{
			name:     "unsized non-dns result is labelled All",
			testType: common.HTTPTest,
			results: []common.TestResult{
				{Type: common.HTTPTest, MinLatency: 1, MeanLatency: 2, MaxLatency: 3},
			},
			wantRows: []string{latencyRow("All", 1, 2, 3)},
		},
		{
			name:     "result with no latency data renders no row",
			testType: common.DNSTest,
			results:  []common.TestResult{{Type: common.DNSTest}},
			notWant:  []string{"DNS "},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			table := m.formatLatencyTable(tc.testType, tc.results)

			last := -1
			for _, row := range tc.wantRows {
				idx := strings.Index(table, row)
				if idx < 0 {
					t.Fatalf("table missing row %q:\n%s", row, table)
				}
				if idx < last {
					t.Errorf("row %q out of order:\n%s", row, table)
				}
				last = idx
			}
			for _, s := range tc.notWant {
				if strings.Contains(table, s) {
					t.Errorf("table unexpectedly contains %q:\n%s", s, table)
				}
			}
		})
	}
}

func throughputRow(label string, min, avg, max float64, loss string) string {
	return fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f %-15s\n", label, min, avg, max, loss)
}

// udpThroughputRow is throughputRow plus the three bucket columns a UDP
// table appends after the loss column.
func udpThroughputRow(label string, min, avg, max float64, loss string, lost, ooo, corrupt int64) string {
	return fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f %-15s %-15d %-15d %-15d\n",
		label, min, avg, max, loss, lost, ooo, corrupt)
}

// Throughput tables must include interval min/max, UDP loss and results
// from every address family.
func TestFormatThroughputTablePacketLossAndAllResults(t *testing.T) {
	cases := []struct {
		name     string
		testType common.TestType
		results  []common.TestResult
		wantRow  string
	}{
		{
			name:     "udp with interval data shows packet loss and buckets",
			testType: common.UDPTest,
			results: []common.TestResult{
				{Type: common.UDPTest, Size: common.SmallTest, MinThroughput: 10, MeanThroughput: 20, MaxThroughput: 30, PacketLoss: 1.5, PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 2},
			},
			wantRow: udpThroughputRow("Small", 10, 20, 30, "1.50", 3, 1, 2),
		},
		{
			name:     "udp IPv4 and IPv6 runs both contribute",
			testType: common.UDPTest,
			results: []common.TestResult{
				{Type: common.UDPTest, Size: common.SmallTest, MinThroughput: 10, MeanThroughput: 20, MaxThroughput: 30, PacketLoss: 1, PacketsLost: 1, PayloadCorrupted: 1},
				{Type: common.UDPTest, Size: common.SmallTest, MinThroughput: 5, MeanThroughput: 15, MaxThroughput: 40, PacketLoss: 3, PacketsLost: 2, PacketsReordered: 1},
			},
			wantRow: udpThroughputRow("Small", 5, 17.5, 40, "2.00", 3, 1, 1),
		},
		{
			name:     "udp zero loss still prints a number and zero buckets",
			testType: common.UDPTest,
			results: []common.TestResult{
				{Type: common.UDPTest, Size: common.LargeTest, MinThroughput: 1, MeanThroughput: 2, MaxThroughput: 3},
			},
			wantRow: udpThroughputRow("Large", 1, 2, 3, "0.00", 0, 0, 0),
		},
		{
			name:     "tcp shows N/A for loss",
			testType: common.TCPTest,
			results: []common.TestResult{
				{Type: common.TCPTest, Size: common.MediumTest, MinThroughput: 10, MeanThroughput: 20, MaxThroughput: 30},
			},
			wantRow: throughputRow("Medium", 10, 20, 30, "N/A"),
		},
		{
			name:     "result without interval data uses its mean",
			testType: common.TCPTest,
			results: []common.TestResult{
				{Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 20},
			},
			wantRow: throughputRow("Small", 20, 20, 20, "N/A"),
		},
		{
			name:     "unsized result gets an All row",
			testType: common.UDPTest,
			results: []common.TestResult{
				{Type: common.UDPTest, MinThroughput: 1, MeanThroughput: 2, MaxThroughput: 3, PacketLoss: 0.5, PacketsReordered: 4},
			},
			wantRow: udpThroughputRow("All", 1, 2, 3, "0.50", 0, 4, 0),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			table := m.formatThroughputTable(tc.testType, tc.results)
			if !strings.Contains(table, tc.wantRow) {
				t.Errorf("table missing row %q:\n%s", tc.wantRow, table)
			}
			if tc.testType == common.UDPTest && !strings.Contains(table, "Lost (pkts)") {
				t.Errorf("udp table header does not expose the buckets:\n%s", table)
			}
			if tc.testType == common.TCPTest && strings.Contains(table, "Lost (pkts)") {
				t.Errorf("tcp table must not grow bucket columns:\n%s", table)
			}
		})
	}
}

// Grouped result sections must have deterministic ordering across
// re-renders.
func TestFormatGroupedResultsOrderIsDeterministic(t *testing.T) {
	custom := common.TestType("zzz")
	m := bareModel()

	m.testResults = []common.TestResult{
		{Type: common.BufferbloatTest, BaselineLatencyMs: 10, LoadedLatencyMs: 20},
		{Type: custom, MeanThroughput: 1},
		{Type: common.DNSTest, MinLatency: 1, MeanLatency: 2, MaxLatency: 3},
		{Type: common.UDPTest, Size: common.SmallTest, MeanThroughput: 5},
		{Type: common.QoSTest},
		{Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 5},
		{Type: common.MTUTest, MTU: 1500},
		{Type: common.QUICTest, Size: common.SmallTest, MeanThroughput: 5},
		{Type: common.HTTPTest, MeanLatency: 4},
		{Type: common.TLSFastOpenTest, Size: common.SmallTest, MeanThroughput: 5},
		{Type: common.TCPFastOpenTest, Size: common.SmallTest, MeanThroughput: 5},
	}

	first := m.formatGroupedResults()
	for i := 0; i < 25; i++ {
		if again := m.formatGroupedResults(); again != first {
			t.Fatalf("render %d differs from first render:\n--- first ---\n%s\n--- again ---\n%s", i, first, again)
		}
	}

	wantOrder := []string{
		"TCP Results:",
		"TCP_FASTOPEN Results:",
		"TLS_FASTOPEN Results:",
		"UDP Results:",
		"QUIC Results:",
		"MTU Results:",
		"DNS Results:",
		"HTTP Results:",
		"QOS Results:",
		"BUFFERBLOAT Results:",
		"ZZZ Results:",
	}
	last := -1
	for _, heading := range wantOrder {
		idx := strings.Index(first, heading)
		if idx < 0 {
			t.Fatalf("missing section %q:\n%s", heading, first)
		}
		if idx < last {
			t.Errorf("section %q rendered out of order:\n%s", heading, first)
		}
		last = idx
	}
}

// Per-test errors must be displayed even when all tests fail.
func TestResultsScreenShowsErrors(t *testing.T) {
	cases := []struct {
		name       string
		msg        testCompleteMsg
		wantScreen screen
		wantText   []string
		notWant    []string
	}{
		{
			name:       "errors and no results",
			msg:        testCompleteMsg{errors: []string{"TCP small (IPv4): dial tcp: connection refused", "DNS (IPv4): timeout"}},
			wantScreen: resultsScreen,
			wantText:   []string{"No test results available", "Errors:", "TCP small (IPv4): dial tcp: connection refused", "DNS (IPv4): timeout"},
		},
		{
			name: "errors alongside results",
			msg: testCompleteMsg{
				results: []common.TestResult{{Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 9}},
				errors:  []string{"UDP small (IPv4): boom"},
			},
			wantScreen: resultsScreen,
			wantText:   []string{"TCP Results:", "Errors:", "UDP small (IPv4): boom"},
			notWant:    []string{"No test results available"},
		},
		{
			name:       "no errors means no heading",
			msg:        testCompleteMsg{results: []common.TestResult{{Type: common.MTUTest, MTU: 1500}}},
			wantScreen: resultsScreen,
			wantText:   []string{"MTU Results:"},
			notWant:    []string{"Errors:"},
		},
		{
			name:       "fatal err still returns to the main menu",
			msg:        testCompleteMsg{err: errors.New("resolve failed")},
			wantScreen: mainMenuScreen,
			wantText:   []string{"Test failed: resolve failed"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			m.currentScreen = testRunningScreen
			m.running = true
			m.cursor = 4

			got, _ := press(t, m, tc.msg)
			if got.currentScreen != tc.wantScreen {
				t.Fatalf("screen = %v, want %v", got.currentScreen, tc.wantScreen)
			}
			if got.running {
				t.Error("running should be false after completion")
			}
			if tc.wantScreen == mainMenuScreen && got.cursor != 0 {
				t.Errorf("cursor = %d, want 0 on main menu", got.cursor)
			}

			view := got.View()
			for _, want := range tc.wantText {
				if !strings.Contains(view, want) {
					t.Errorf("view missing %q:\n%s", want, view)
				}
			}
			for _, nw := range tc.notWant {
				if strings.Contains(view, nw) {
					t.Errorf("view unexpectedly contains %q:\n%s", nw, view)
				}
			}
		})
	}

	t.Run("leaving results clears errors", func(t *testing.T) {
		m := bareModel()
		m.currentScreen = testRunningScreen
		got, _ := press(t, m, testCompleteMsg{errors: []string{"x: y"}})
		got, _ = press(t, got, tea.KeyMsg{Type: tea.KeyEsc})
		if got.testErrors != nil {
			t.Errorf("testErrors = %v, want nil after leaving results", got.testErrors)
		}
	})
}

// Returning to a menu must reset the cursor within that menu's row range.
func TestCursorResetsWhenReturningToMenu(t *testing.T) {
	cases := []struct {
		name            string
		screen          screen
		skippedMainMenu bool
		inputMode       string
		cursor          int
		key             tea.KeyMsg
		wantScreen      screen
	}{
		{name: "results esc", screen: resultsScreen, cursor: 5, key: tea.KeyMsg{Type: tea.KeyEsc}, wantScreen: mainMenuScreen},
		{name: "results enter", screen: resultsScreen, cursor: 6, key: tea.KeyMsg{Type: tea.KeyEnter}, wantScreen: mainMenuScreen},
		{name: "test selection esc to main menu", screen: testSelectionScreen, cursor: 6, key: tea.KeyMsg{Type: tea.KeyEsc}, wantScreen: mainMenuScreen},
		{name: "test selection esc to connection mode", screen: testSelectionScreen, skippedMainMenu: true, cursor: 6, key: tea.KeyMsg{Type: tea.KeyEsc}, wantScreen: connectionModeScreen},
		{name: "server config esc", screen: serverConfigScreen, cursor: 3, key: tea.KeyMsg{Type: tea.KeyEsc}, wantScreen: mainMenuScreen},
		{name: "server config enter", screen: serverConfigScreen, cursor: 3, key: tea.KeyMsg{Type: tea.KeyEnter}, wantScreen: mainMenuScreen},
		{name: "remote config esc", screen: remoteConfigScreen, inputMode: "endpoint", cursor: 3, key: tea.KeyMsg{Type: tea.KeyEsc}, wantScreen: connectionModeScreen},
		{name: "remote config target enter", screen: remoteConfigScreen, inputMode: "target", cursor: 3, key: tea.KeyMsg{Type: tea.KeyEnter}, wantScreen: mainMenuScreen},
		{name: "main menu esc", screen: mainMenuScreen, cursor: 2, key: tea.KeyMsg{Type: tea.KeyEsc}, wantScreen: connectionModeScreen},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			m.currentScreen = tc.screen
			m.skippedMainMenu = tc.skippedMainMenu
			m.inputMode = tc.inputMode
			m.cursor = tc.cursor

			got, cmd := press(t, m, tc.key)
			if isQuit(cmd) {
				t.Fatal("unexpected quit")
			}
			if got.currentScreen != tc.wantScreen {
				t.Fatalf("screen = %v, want %v", got.currentScreen, tc.wantScreen)
			}
			if got.cursor != 0 {
				t.Errorf("cursor = %d, want 0", got.cursor)
			}

			if view := got.View(); !strings.Contains(view, "\n> ") {
				t.Errorf("menu view highlights no row:\n%s", view)
			}
		})
	}
}

// Configure Remote Settings must activate the input mode so Enter accepts
// the settings.
func TestMainMenuConfigureEntersTextEntry(t *testing.T) {
	cases := []struct {
		name            string
		mode            connectionMode
		wantScreen      screen
		wantInputMode   string
		wantInputBuffer string
	}{
		{name: "remote mode primes endpoint entry", mode: remoteMode, wantScreen: remoteConfigScreen, wantInputMode: "endpoint", wantInputBuffer: "http://api.example:5200"},
		{name: "local mode opens server config", mode: localMode, wantScreen: serverConfigScreen},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			m.currentScreen = mainMenuScreen
			m.mode = tc.mode
			m.apiEndpoint = "http://api.example:5200"
			m.cursor = 0

			got, _ := press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
			if got.currentScreen != tc.wantScreen {
				t.Fatalf("screen = %v, want %v", got.currentScreen, tc.wantScreen)
			}
			if got.inputMode != tc.wantInputMode {
				t.Errorf("inputMode = %q, want %q", got.inputMode, tc.wantInputMode)
			}
			if got.inputBuffer != tc.wantInputBuffer {
				t.Errorf("inputBuffer = %q, want %q", got.inputBuffer, tc.wantInputBuffer)
			}
		})
	}

	t.Run("remote entry then accepts typing and Enter", func(t *testing.T) {
		m := bareModel()
		m.currentScreen = mainMenuScreen
		m.mode = remoteMode
		m.apiEndpoint = "http://q"

		got, _ := press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
		got, _ = press(t, got, runesKey("q"))
		if got.inputBuffer != "http://qq" {
			t.Fatalf("inputBuffer = %q, want %q", got.inputBuffer, "http://qq")
		}
		got, _ = press(t, got, tea.KeyMsg{Type: tea.KeyEnter})
		if got.apiEndpoint != "http://qq" || got.inputMode != "key" {
			t.Errorf("after Enter: apiEndpoint = %q, inputMode = %q; want %q, %q", got.apiEndpoint, got.inputMode, "http://qq", "key")
		}
	})
}

// Bufferbloat views must show loaded latency for uplink-only runs.
func TestBufferbloatLoadedLatencyFallback(t *testing.T) {
	cases := []struct {
		name   string
		result common.TestResult
		want   float64
	}{
		{
			name:   "combined field preferred",
			result: common.TestResult{Type: common.BufferbloatTest, BaselineLatencyMs: 10, LoadedLatencyMs: 50, DownlinkLoadedLatencyMs: 40, LoadedUplinkLatencyMs: 30},
			want:   50,
		},
		{
			name:   "downlink fallback",
			result: common.TestResult{Type: common.BufferbloatTest, BaselineLatencyMs: 10, DownlinkLoadedLatencyMs: 40, LoadedUplinkLatencyMs: 30},
			want:   40,
		},
		{
			name:   "uplink-only run",
			result: common.TestResult{Type: common.BufferbloatTest, BaselineLatencyMs: 10, LoadedUplinkLatencyMs: 30},
			want:   30,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := loadedLatencyMs(tc.result); got != tc.want {
				t.Fatalf("loadedLatencyMs = %v, want %v", got, tc.want)
			}

			m := bareModel()
			wantRow := fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Latency (ms)", tc.result.BaselineLatencyMs, tc.want-tc.result.BaselineLatencyMs, tc.want)
			if table := m.formatBufferbloatTable([]common.TestResult{tc.result}); !strings.Contains(table, wantRow) {
				t.Errorf("bufferbloat table missing %q:\n%s", wantRow, table)
			}

			wantLine := fmt.Sprintf("Loaded: %.2fms", tc.want)
			if line := m.formatResult(tc.result); !strings.Contains(line, wantLine) {
				t.Errorf("formatResult = %q, want it to contain %q", line, wantLine)
			}
		})
	}

	t.Run("no loaded figure renders no latency row", func(t *testing.T) {
		m := bareModel()
		table := m.formatBufferbloatTable([]common.TestResult{{Type: common.BufferbloatTest, BaselineLatencyMs: 10}})
		if strings.Contains(table, "Latency (ms)") {
			t.Errorf("unexpected latency row:\n%s", table)
		}
	})
}

// An uplink load of which nothing arrived is a measurement, so its 0 is
// shown.
func TestFormatBufferbloatShowsZeroUplinkThroughput(t *testing.T) {
	r := common.TestResult{Type: common.BufferbloatTest, BaselineLatencyMs: 10, LoadedLatencyMs: 40, BytesSent: 1 << 20, PacketLoss: 100}
	if out := bareModel().formatBufferbloatTable([]common.TestResult{r}); !strings.Contains(out, "Uplink throughput") {
		t.Errorf("no uplink throughput row for a load that was all lost:\n%s", out)
	}
}

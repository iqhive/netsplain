// Package ui provides interactive measurement controls and terminal views.
package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

type screen int

const (
	mainMenuScreen screen = iota
	connectionModeScreen
	serverConfigScreen
	remoteConfigScreen
	testSelectionScreen
	testRunningScreen
	resultsScreen
)

// Test-selection constants define screen rows and model.selected keys.
// "Run Selected Tests" follows the final test row.
const (
	testTCP = iota
	testUDP
	testQUIC
	testMTU
	testDNS
	testBufferbloat
	testMPQUIC
	numSelectableTests
	runSelectedRow = numSelectableTests
)

type connectionMode int

const (
	localMode connectionMode = iota
	remoteMode
)

type model struct {
	cfg           *config.Config
	currentScreen screen
	cursor        int
	selected      map[int]struct{}
	serverAddr    string
	testResults   []common.TestResult
	testErrors    []string // per-test failures from the last run, shown on the results screen
	// testProblems and testInvestigations are what the problem detectors
	// and the investigations of the last run produced; they are shown in
	// their own sections after the grouped results, never as tests.
	testProblems       []common.DetectedProblem
	testInvestigations []common.TestResult
	running            bool
	message            string

	mode        connectionMode
	apiEndpoint string
	apiKey      string
	inputBuffer string
	inputMode   string // "endpoint", "key" or "target"

	currentTest    string
	totalTests     int
	completedTests int
	testProgress   float64
	testStatus     string // the current test's last reported Status; see currentTestBar
	currentStats   string

	// progressCh carries testProgressMsg and the final testCompleteMsg from
	// the background goroutine running the selected tests to Update, via
	// waitForActivity; it is created fresh for each run.
	progressCh chan tea.Msg

	skippedMainMenu bool // tracks if we skipped main menu due to pre-configured client
}

type testCompleteMsg struct {
	results []common.TestResult
	// problems and investigations come from the investigation pass that
	// follows each address's tests (local runs only).
	problems       []common.DetectedProblem
	investigations []common.TestResult
	// errors lists individual tests that failed ("<test>: <error>") while the
	// run as a whole still completed; err is reserved for fatal failures that
	// abort the run and return to the main menu.
	errors []string
	err    error
}

type testProgressMsg struct {
	testName       string
	progress       float64
	status         string // the report's Status; "" for a remote run's group announcements
	completedTests int
	totalTests     int
	currentStats   string
}

var (
	titleStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FAFAFA")).
			Background(lipgloss.Color("#7D56F4")).
			Padding(0, 1)

	selectedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FAFAFA")).
			Background(lipgloss.Color("#7D56F4")).
			Padding(0, 1)

	normalStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FAFAFA")).
			Padding(0, 1)

	helpStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#626262"))

	errorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FF0000"))
)

// NewModel initialises the terminal interface from the configured connection settings.
func NewModel(cfg *config.Config) model {
	clientTarget := cfg.Client()
	var initialScreen screen
	var serverAddr string
	var skippedMainMenu bool

	switch {
	case clientTarget != "":

		initialScreen = testSelectionScreen
		serverAddr = clientTarget
		skippedMainMenu = true

	default:

		initialScreen = connectionModeScreen
		serverAddr = "localhost:5201"
		skippedMainMenu = false
	}

	selected := make(map[int]struct{})
	if cfg != nil && cfg.MPQUICEnabled() {
		selected[testMPQUIC] = struct{}{}
	}

	return model{
		cfg:             cfg,
		currentScreen:   initialScreen,
		selected:        selected,
		serverAddr:      serverAddr,
		mode:            localMode,
		apiEndpoint:     "http://localhost:5200",
		apiKey:          "",
		inputBuffer:     "",
		inputMode:       "",
		currentTest:     "",
		totalTests:      0,
		completedTests:  0,
		testProgress:    0.0,
		currentStats:    "",
		skippedMainMenu: skippedMainMenu,
	}
}

// Init schedules the first update for the terminal interface.
func (m model) Init() tea.Cmd {
	return tea.Tick(time.Millisecond*100, func(t time.Time) tea.Msg {
		return tea.KeyMsg{}
	})
}

// Update handles a terminal message and returns the next model and command.
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch m.currentScreen {
		case connectionModeScreen:
			return m.updateConnectionMode(msg)
		case mainMenuScreen:
			return m.updateMainMenu(msg)
		case serverConfigScreen:
			return m.updateServerConfig(msg)
		case remoteConfigScreen:
			return m.updateRemoteConfig(msg)
		case testSelectionScreen:
			return m.updateTestSelection(msg)
		case testRunningScreen:
			return m.updateTestRunning(msg)
		case resultsScreen:
			return m.updateResults(msg)
		}
	case testCompleteMsg:
		m.running = false
		m.testResults = msg.results
		m.testErrors = msg.errors
		m.testProblems = msg.problems
		m.testInvestigations = msg.investigations
		m.currentTest = ""
		m.testProgress = 0.0
		m.testStatus = ""
		m.completedTests = 0
		m.totalTests = 0
		m.currentStats = ""
		switch {
		case msg.err != nil:
			m.message = fmt.Sprintf("Test failed: %v", msg.err)
			m.currentScreen = mainMenuScreen
			m.cursor = 0

		default:
			m.currentScreen = resultsScreen
		}
		return m, nil
	case testProgressMsg:
		m.currentTest = msg.testName
		m.testProgress = msg.progress
		m.testStatus = msg.status
		m.completedTests = msg.completedTests
		m.totalTests = msg.totalTests
		m.currentStats = msg.currentStats

		return m, waitForActivity(m.progressCh)
	}
	return m, nil
}

func (m model) updateConnectionMode(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < 1 {
			m.cursor++
		}
	case "enter", " ":
		switch m.cursor {
		case 0:
			m.mode = localMode
			m.currentScreen = mainMenuScreen
			m.cursor = 0
		case 1:
			m.mode = remoteMode
			m.currentScreen = remoteConfigScreen
			m.cursor = 0
			m.inputMode = "endpoint"
			m.inputBuffer = m.apiEndpoint
		}
	}
	return m, nil
}

func (m model) updateMainMenu(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc":
		m.currentScreen = connectionModeScreen
		m.cursor = 0
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < 2 {
			m.cursor++
		}
	case "enter", " ":
		switch m.cursor {
		case 0:
			switch {
			case m.mode == localMode:
				m.currentScreen = serverConfigScreen

			default:

				m.currentScreen = remoteConfigScreen
				m.inputMode = "endpoint"
				m.inputBuffer = m.apiEndpoint
			}
			m.cursor = 0
		case 1:
			m.currentScreen = testSelectionScreen
			m.cursor = 0
		case 2:
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m model) updateServerConfig(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "esc":
		m.currentScreen = mainMenuScreen
		m.cursor = 0
	case "enter":
		m.currentScreen = mainMenuScreen
		m.cursor = 0
	case "backspace":
		m.serverAddr = trimLastRune(m.serverAddr)
	default:
		m.serverAddr += typedText(msg)
	}
	return m, nil
}

func (m model) updateTestSelection(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc":
		switch {
		case m.skippedMainMenu:
			m.currentScreen = connectionModeScreen

		default:
			m.currentScreen = mainMenuScreen
		}
		m.cursor = 0
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < runSelectedRow {
			m.cursor++
		}
	case " ":
		if m.cursor < numSelectableTests {
			_, ok := m.selected[m.cursor]
			switch {
			case ok:
				delete(m.selected, m.cursor)

			default:
				m.selected[m.cursor] = struct{}{}
			}
		}
	case "enter":
		switch {
		case len(m.selected) > 0:
			m.currentScreen = testRunningScreen
			m.running = true
			m.progressCh = make(chan tea.Msg, 16)
			return m, tea.Batch(m.runTests(), waitForActivity(m.progressCh))

		case m.cursor == runSelectedRow:
			m.message = "Please select at least one test"
		}
	}
	return m, nil
}

// waitForActivity turns the next message sent on ch into a tea.Cmd, so a
// background test run can stream live progress into Update instead of a
// tea.Cmd's usual single return value at the end of the run.
func waitForActivity(ch chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		return <-ch
	}
}

func (m model) updateTestRunning(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	}
	return m, nil
}

func (m model) updateRemoteConfig(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "esc":
		m.currentScreen = connectionModeScreen
		m.cursor = 0
		m.inputBuffer = ""
		m.inputMode = ""
	case "enter":
		switch {
		case m.inputMode == "endpoint":
			m.apiEndpoint = m.inputBuffer
			m.inputMode = "key"
			m.inputBuffer = ""

		case m.inputMode == "key":
			m.apiKey = m.inputBuffer
			m.inputMode = "target"
			m.inputBuffer = m.serverAddr

		case m.inputMode == "target":
			if target := strings.TrimSpace(m.inputBuffer); target != "" {
				m.serverAddr = target
			}
			m.currentScreen = mainMenuScreen
			m.cursor = 0
			m.inputBuffer = ""
			m.inputMode = ""
		}
	case "backspace":
		m.inputBuffer = trimLastRune(m.inputBuffer)
	default:
		m.inputBuffer += typedText(msg)
	}
	return m, nil
}

// typedText returns the text a key event contributes to a text-entry field.
// A tea.KeyRunes event carries one typed character, a burst of characters
// the terminal delivered at once, or a bracketed paste; all of its runes are
// accepted minus control characters and line breaks. Other keys count only
// when they name a single printable character (space). Named keys and alt
// combinations contribute nothing.
func typedText(msg tea.KeyMsg) string {
	if msg.Type == tea.KeyRunes {
		if msg.Alt {
			return ""
		}
		var b strings.Builder
		for _, r := range msg.Runes {
			if !unicode.IsControl(r) {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	if s := msg.String(); len(s) == 1 {
		return s
	}
	return ""
}

func (m model) updateResults(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc", "enter":
		m.currentScreen = mainMenuScreen
		m.cursor = 0
		m.testResults = nil
		m.testErrors = nil
		m.testProblems = nil
		m.testInvestigations = nil
		m.message = ""
	}
	return m, nil
}

func (m model) runTests() tea.Cmd {
	return func() tea.Msg {
		switch {
		case m.mode == remoteMode:
			m.runRemoteTestsWithProgress(m.progressCh)

		default:
			m.runLocalTestsWithProgress(m.progressCh)
		}

		return nil
	}
}

// progressTestName is the "Current Test" heading for one progress report:
// the group label, followed by the leg when the report carries one, so a
// bidirectional run reads "TCP large (IPv4) upload" and then "... download"
// rather than one heading over a bar that restarts at zero.
func progressTestName(label string, d common.Direction) string {
	if d == "" {
		return label
	}
	return label + " " + string(d)
}

// formatProgressStats renders a common.TestProgress as the one-line summary
// shown under "Real-time Stats" while a test is running.
func formatProgressStats(p common.TestProgress) string {
	var parts []string
	if p.ElapsedTime > 0 {
		parts = append(parts, fmt.Sprintf("Elapsed: %.1fs", p.ElapsedTime))
	}
	if p.CurrentRate > 0 {
		parts = append(parts, fmt.Sprintf("Rate: %.2f Mbps", p.CurrentRate))
	}

	switch {
	case p.BytesReceived > 0:
		parts = append(parts, fmt.Sprintf("Received: %s", common.FormatBytes(p.BytesReceived)))
	case p.BytesSent > 0:
		parts = append(parts, fmt.Sprintf("Sent: %s", common.FormatBytes(p.BytesSent)))
	}
	switch {
	case p.PacketsSent > 0:
		parts = append(parts, fmt.Sprintf("Packets: %d", p.PacketsSent))
	case p.PacketsReceived > 0:
		parts = append(parts, fmt.Sprintf("Packets: %d", p.PacketsReceived))
	}
	if p.LossPct > 0 {
		parts = append(parts, fmt.Sprintf("Loss: %.2f%%", p.LossPct))
	}
	return strings.Join(parts, " | ")
}

// countSelectedGroups mirrors the completedTests bookkeeping below: one unit
// of work per selected test group per address, regardless of how many sizes
// a group runs internally.
func countSelectedGroups(selected map[int]struct{}) int {
	count := 0
	for i := 0; i < numSelectableTests; i++ {
		if _, ok := selected[i]; ok {
			count++
		}
	}
	return count
}

func (m model) runLocalTestsWithProgress(ch chan tea.Msg) {
	var results []common.TestResult
	var errs []string
	var problems []common.DetectedProblem
	var investigations []common.TestResult

	target := m.serverAddr
	_, ipv4, ipv6, err := m.cfg.GetAddressesFor(target)
	if err != nil {
		ch <- testCompleteMsg{err: fmt.Errorf("failed to resolve server address: %v", err)}
		return
	}

	tcpPort, udpPort, err := m.cfg.PortsFor(target)
	if err != nil {
		ch <- testCompleteMsg{err: err}
		return
	}

	addresses := []struct {
		label string
		addr  string
	}{}

	if ipv4.IsValid() {
		addresses = append(addresses, struct {
			label string
			addr  string
		}{"IPv4", ipv4.String()})
	}

	if ipv6.IsValid() && (m.cfg.UseIPv6() || !ipv4.IsValid()) {
		addresses = append(addresses, struct {
			label string
			addr  string
		}{"IPv6", ipv6.String()})
	}

	// The DNS test queries --dns-server-ip, not the server under test, so it
	// runs once whatever the number of addresses, and belongs to none.
	_, dnsPending := m.selected[testDNS]

	completedTests := 0
	totalTests := len(addresses) * countSelectedGroups(m.selected)
	if dnsPending && len(addresses) > 1 {
		totalTests -= len(addresses) - 1
	}

	report := func(label string, p common.TestProgress) {
		ch <- testProgressMsg{
			testName:       progressTestName(label, p.Direction),
			progress:       p.Progress,
			status:         p.Status,
			completedTests: completedTests,
			totalTests:     totalTests,
			currentStats:   formatProgressStats(p),
		}
	}

	oneWay := m.cfg != nil && m.cfg.RequestOneWay()
	throughputProgress := func(label string) common.ProgressCallback {
		return func(p common.TestProgress) {
			if !oneWay && p.Direction == "" {
				p.Direction = common.DirectionUpload
			}
			report(label, p)
		}
	}

	for _, a := range addresses {
		if a.addr == "<invalid>" || a.addr == "" || a.addr == "invalid IP" {
			continue
		}

		c := client.NewClient(a.addr, tcpPort, m.cfg.TLSPort(), udpPort, m.cfg.QUICPort(), m.cfg.DNSServerPort(), m.cfg.DNSServerIP(), m.cfg.Verbose(), m.cfg.UseTLS(), m.cfg.UseIPv6(), m.cfg.TLSVerifyCert(), m.cfg.TLSSessionResume(), m.cfg)
		firstResultForAddr := len(results)
		if _, ok := m.selected[testBufferbloat]; ok {
			label := fmt.Sprintf("Bufferbloat (%s)", a.label)
			result, err := c.RunBufferbloatTestWithProgress(common.BufferbloatTestParams{
				Duration:        m.cfg.BBDuration(),
				BaselineProbeHz: m.cfg.BBProbeHz(),
				LoadBandwidth:   m.cfg.BBLoadBandwidth(),
				LoadPacketSize:  m.cfg.BBLoadPacketSize(),
				ProtoTest:       m.cfg.BBProtoTest(),
				ProtoLoad:       m.cfg.BBProtoLoad(),
				EnablePCAP:      m.cfg.BBPCAP(),
				Uplink:          m.cfg.BBUplink(),
				Downlink:        m.cfg.BBDownlink(),
			}, func(p common.TestProgress) { report(label, p) })
			switch {
			case err != nil:
				errs = append(errs, fmt.Sprintf("Bufferbloat (%s): %v", a.label, err))

			default:
				results = append(results, withAddress(*result, a.addr))
			}
			completedTests++
		}

		if _, ok := m.selected[testTCP]; ok {
			sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
			for _, size := range sizes {
				label := fmt.Sprintf("TCP %s (%s)", size, a.label)
				result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
					Size:       size,
					Parallel:   m.cfg.Parallel(),
					Duration:   m.cfg.Duration(),
					BufferSize: m.cfg.TCPBufferSize(),
				}, throughputProgress(label), nil)
				switch {
				case err != nil:
					errs = append(errs, fmt.Sprintf("TCP %s (%s): %v", size, a.label, err))

				default:
					results = append(results, withAddress(*result, a.addr))
				}
			}
			completedTests++
		}

		if _, ok := m.selected[testUDP]; ok {
			switch err := c.CheckUDPReachability(); {
			case err != nil:
				errs = append(errs, fmt.Sprintf("UDP (%s) skipped: %v", a.label, err))

			default:
				sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
				for _, size := range sizes {
					label := fmt.Sprintf("UDP %s (%s)", size, a.label)
					result, err := c.RunUDPTestWithProgress(common.UDPTestParams{
						Size:      size,
						Duration:  m.cfg.Duration(),
						Bandwidth: m.cfg.UDPBandwidth(),
					}, throughputProgress(label), nil)
					switch {
					case err != nil:
						errs = append(errs, fmt.Sprintf("UDP %s (%s): %v", size, a.label, err))

					default:
						results = append(results, withAddress(*result, a.addr))
					}
				}
			}
			completedTests++
		}

		if _, ok := m.selected[testQUIC]; ok {
			sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
			for _, size := range sizes {
				label := fmt.Sprintf("QUIC %s (%s)", size, a.label)
				result, err := c.RunQUICTestWithProgress(common.QUICTestParams{
					Size:     size,
					Duration: m.cfg.Duration(),
				}, throughputProgress(label))
				switch {
				case err != nil:
					errs = append(errs, fmt.Sprintf("QUIC %s (%s): %v", size, a.label, err))

				default:
					results = append(results, withAddress(*result, a.addr))
				}
			}
			completedTests++
		}

		if _, ok := m.selected[testMPQUIC]; ok {
			label := fmt.Sprintf("MP-QUIC %s (%s)", common.LargeTest, a.label)
			result, err := c.RunMPQUICTestWithProgress(common.QUICTestParams{
				Size:     common.LargeTest,
				Duration: m.cfg.Duration(),
			}, throughputProgress(label))
			switch {
			case err != nil:
				errs = append(errs, fmt.Sprintf("MP-QUIC (%s): %v", a.label, err))

			default:
				results = append(results, withAddress(*result, a.addr))
			}
			completedTests++
		}

		if _, ok := m.selected[testMTU]; ok {
			label := fmt.Sprintf("MTU Discovery (%s)", a.label)
			mtu, err := c.DiscoverMTUWithProgress(func(p common.TestProgress) { report(label, p) })
			switch {
			case err != nil:
				errs = append(errs, fmt.Sprintf("MTU Discovery (%s): %v", a.label, err))

			default:
				result := common.TestResult{
					Type: common.MTUTest,
					MTU:  mtu,
				}
				results = append(results, result)
			}
			completedTests++
		}

		if dnsPending {
			dnsPending = false
			result, err := c.RunDNSTestWithProgress(common.DNSTestParams{
				Queries:    m.cfg.DNSQueries(),
				Serial:     m.cfg.DNSSerial(),
				Parallel:   m.cfg.DNSParallel(),
				RecordType: m.cfg.DNSRecordType(),
				RecordName: m.cfg.DNSRecordName(),
			}, func(p common.TestProgress) { report("DNS", p) })
			switch {
			case err != nil:
				errs = append(errs, fmt.Sprintf("DNS: %v", err))

			default:
				results = append(results, *result)
			}
			completedTests++
		}

		p, inv := c.RunInvestigations(context.Background(), client.InvestigationOptions{
			Mode:    tuiInvestigateMode(m.cfg),
			Address: a.addr,
			Results: results[firstResultForAddr:],
			Progress: func(mode, status string) {
				report(fmt.Sprintf("Investigation %s (%s)", mode, a.label), common.TestProgress{Status: status})
			},
		})
		problems = append(problems, p...)
		investigations = append(investigations, inv...)
	}

	ch <- testCompleteMsg{results: results, errors: errs, problems: problems, investigations: investigations}
}

// tuiInvestigateMode is the TUI's investigation mode, as on the CLI:
// detector-triggered by default, every mode with --investigate.
func tuiInvestigateMode(cfg *config.Config) common.InvestigateMode {
	if cfg != nil && cfg.Investigate != nil && cfg.Investigate() {
		return common.InvestigateAll
	}
	return common.InvestigateAuto
}

func (m model) runRemoteTestsWithProgress(ch chan tea.Msg) {
	m.runRemoteTests(ch)
}

// runRemoteTests drives each selected test as a blocking REST call, so
// unlike the local path there is no per-size progress to stream; runGroup
// still announces a group before its call and reports it done afterwards,
// so the overall bar advances instead of sitting frozen for the whole run.
func (m model) runRemoteTests(ch chan tea.Msg) {
	var results []common.TestResult
	var errs []string

	target, err := remoteTargetFor(m.cfg, m.serverAddr)
	if err != nil {
		ch <- testCompleteMsg{err: err}
		return
	}

	record := func(name string, result *common.TestResult, err error) {
		switch {
		case err != nil:
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
		case result == nil:
			errs = append(errs, fmt.Sprintf("%s: empty response", name))
		default:
			results = append(results, *result)
		}
	}

	completedTests := 0
	totalTests := countSelectedGroups(m.selected)
	runGroup := func(label string, fn func()) {
		ch <- testProgressMsg{
			testName:       label,
			completedTests: completedTests,
			totalTests:     totalTests,
			currentStats:   "Waiting for remote API response...",
		}
		fn()
		completedTests++
		ch <- testProgressMsg{
			testName:       label,
			progress:       100,
			completedTests: completedTests,
			totalTests:     totalTests,
		}
	}

	if _, ok := m.selected[testTCP]; ok {
		runGroup("TCP", func() {
			result, err := m.callRemoteAPI("/api/test/tcp", tcpAPIParams(m.cfg, target))
			record("TCP", result, err)
		})
	}

	if _, ok := m.selected[testUDP]; ok {
		runGroup("UDP", func() {
			result, err := m.callRemoteAPI("/api/test/udp", map[string]interface{}{
				"server-addr":     target.host,
				"server-udp-port": target.udpPort,
				"size":            common.SmallTest,
				"duration":        m.cfg.Duration(),
				"bandwidth":       m.cfg.UDPBandwidth(),
				"one-way":         m.cfg.RequestOneWay(),
				"verbose":         m.cfg.Verbose(),
				"use-tls":         m.cfg.UseTLS(),
				"use-ipv6":        m.cfg.UseIPv6(),
			})
			record("UDP", result, err)
		})
	}

	if _, ok := m.selected[testBufferbloat]; ok {
		runGroup("Bufferbloat", func() {
			result, err := m.callRemoteAPI("/api/test/bufferbloat", bufferbloatAPIParams(m.cfg, target))
			record("Bufferbloat", result, err)
		})
	}

	if _, ok := m.selected[testQUIC]; ok {
		runGroup("QUIC", func() {
			result, err := m.callRemoteAPI("/api/test/quic", map[string]interface{}{
				"server_addr":      target.host,
				"server_quic_port": m.cfg.QUICPort(),
				"size":             common.SmallTest,
				"duration":         m.cfg.Duration(),
				"one_way":          m.cfg.RequestOneWay(),
				"verbose":          m.cfg.Verbose(),
				"use_tls":          m.cfg.UseTLS(),
				"use_ipv6":         m.cfg.UseIPv6(),
			})
			record("QUIC", result, err)
		})
	}

	if _, ok := m.selected[testMPQUIC]; ok {
		runGroup("MP-QUIC", func() {
			result, err := m.callRemoteAPI("/api/test/mp_quic", mpquicAPIParams(m.cfg, target.host))
			record("MP-QUIC", result, err)
		})
	}

	if _, ok := m.selected[testMTU]; ok {
		runGroup("MTU Discovery", func() {
			mtuResult, err := m.callRemoteMTU("/api/test/mtu", map[string]interface{}{
				"server_addr": target.host,
				"server_port": target.udpPort,
				"verbose":     m.cfg.Verbose(),
				"use_tls":     m.cfg.UseTLS(),
				"use_ipv6":    m.cfg.UseIPv6(),
			})
			record("MTU Discovery", mtuResult, err)
		})
	}

	if _, ok := m.selected[testDNS]; ok {
		runGroup("DNS", func() {
			result, err := m.callRemoteAPI("/api/test/dns", map[string]interface{}{
				"dns_server_ip":   m.cfg.DNSServerIP(),
				"dns_server_port": m.cfg.DNSServerPort(),
				"queries":         m.cfg.DNSQueries(),
				"serial":          m.cfg.DNSSerial(),
				"parallel":        m.cfg.DNSParallel(),
				"record_type":     m.cfg.DNSRecordType(),
				"record_name":     m.cfg.DNSRecordName(),
				"verbose":         m.cfg.Verbose(),
			})
			record("DNS", result, err)
		})
	}

	ch <- testCompleteMsg{results: results, errors: errs}
}

// normaliseEndpoint turns the API endpoint as the user typed it into a base
// URL the /api/... paths can be appended to. Surrounding whitespace and
// trailing slashes are dropped, because "host//api/test/tcp" makes the API's
// ServeMux redirect the POST to a GET that it then rejects with 405, and
// "http://" is prepended when no scheme was given so http.NewRequest does
// not fail on "localhost:5200".
func normaliseEndpoint(endpoint string) string {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		return ""
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "http://" + endpoint
	}
	return endpoint
}

func (m model) callRemoteAPI(endpoint string, params map[string]interface{}) (*common.TestResult, error) {
	jsonData, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", normaliseEndpoint(m.apiEndpoint)+endpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", m.apiKey)

	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API request failed with status %d", resp.StatusCode)
	}

	var result common.TestResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	return &result, nil
}

func (m model) callRemoteMTU(endpoint string, params map[string]interface{}) (*common.TestResult, error) {
	jsonData, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", normaliseEndpoint(m.apiEndpoint)+endpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", m.apiKey)

	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API request failed with status %d", resp.StatusCode)
	}

	var mtuResponse struct {
		MTU int `json:"mtu"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&mtuResponse); err != nil {
		return nil, err
	}

	result := &common.TestResult{
		Type: common.MTUTest,
		MTU:  mtuResponse.MTU,
	}

	return result, nil
}

// View renders the currently selected screen.
func (m model) View() string {
	switch m.currentScreen {
	case connectionModeScreen:
		return m.viewConnectionMode()
	case mainMenuScreen:
		return m.viewMainMenu()
	case serverConfigScreen:
		return m.viewServerConfig()
	case remoteConfigScreen:
		return m.viewRemoteConfig()
	case testSelectionScreen:
		return m.viewTestSelection()
	case testRunningScreen:
		return m.viewTestRunning()
	case resultsScreen:
		return m.viewResults()
	}
	return ""
}

func (m model) viewConnectionMode() string {
	s := titleStyle.Render("NetSplain Interactive CLI - Connection Mode") + "\n\n"

	if m.message != "" {
		s += errorStyle.Render(m.message) + "\n\n"
	}

	choices := []string{
		"Local Mode (Direct Connection)",
		"Remote Mode (API Connection)",
	}

	for i, choice := range choices {
		cursor := " "
		switch {
		case m.cursor == i:
			cursor = ">"
			choice = selectedStyle.Render(choice)

		default:
			choice = normalStyle.Render(choice)
		}
		s += fmt.Sprintf("%s %s\n", cursor, choice)
	}

	s += "\n" + helpStyle.Render("Use ↑/↓ to navigate, Enter to select, q to quit")
	return s
}

func (m model) viewMainMenu() string {
	var modeStr string
	switch {
	case m.mode == localMode:
		modeStr = "Local Mode"

	default:
		modeStr = fmt.Sprintf("Remote Mode (%s)", m.apiEndpoint)
	}

	s := titleStyle.Render("NetSplain Interactive CLI - "+modeStr) + "\n\n"

	if m.message != "" {
		s += errorStyle.Render(m.message) + "\n\n"
	}

	var choices []string
	switch {
	case m.mode == localMode:
		choices = []string{
			"Configure Server",
			"Run Tests",
			"Exit",
		}

	default:
		choices = []string{
			"Configure Remote Settings",
			"Run Tests",
			"Exit",
		}
	}

	for i, choice := range choices {
		cursor := " "
		switch {
		case m.cursor == i:
			cursor = ">"
			choice = selectedStyle.Render(choice)

		default:
			choice = normalStyle.Render(choice)
		}
		s += fmt.Sprintf("%s %s\n", cursor, choice)
	}

	s += "\n" + helpStyle.Render("Use ↑/↓ to navigate, Enter to select, Esc to change mode, q to quit")
	return s
}

func (m model) viewServerConfig() string {
	s := titleStyle.Render("Server Configuration") + "\n\n"
	s += fmt.Sprintf("Server Address: %s\n\n", m.serverAddr)
	s += helpStyle.Render("Type server address (host:port), Enter to confirm, Esc to go back")
	return s
}

func (m model) viewTestSelection() string {
	s := titleStyle.Render("Test Selection") + "\n\n"

	switch {
	case m.mode == localMode:
		s += fmt.Sprintf("Server: %s\n\n", m.serverAddr)

	default:
		s += fmt.Sprintf("Remote API: %s\n", m.apiEndpoint)
		s += fmt.Sprintf("Target Server: %s\n\n", m.serverAddr)
	}

	if m.message != "" {
		s += errorStyle.Render(m.message) + "\n\n"
	}

	tests := []string{
		testTCP:         "TCP Test",
		testUDP:         "UDP Test",
		testQUIC:        "QUIC Test",
		testMTU:         "MTU Discovery",
		testDNS:         "DNS Test",
		testBufferbloat: "Bufferbloat Test",
		testMPQUIC:      "MP-QUIC Test",
		runSelectedRow:  "Run Selected Tests",
	}

	for i, test := range tests {
		cursor := " "
		if m.cursor == i {
			cursor = ">"
		}

		switch {
		case i < numSelectableTests:
			checkbox := "[ ]"
			if _, ok := m.selected[i]; ok {
				checkbox = "[x]"
			}
			switch {
			case m.cursor == i:
				test = selectedStyle.Render(fmt.Sprintf("%s %s", checkbox, test))

			default:
				test = normalStyle.Render(fmt.Sprintf("%s %s", checkbox, test))
			}

		default:
			switch {
			case m.cursor == i:
				test = selectedStyle.Render(test)

			default:
				test = normalStyle.Render(test)
			}
		}

		s += fmt.Sprintf("%s %s\n", cursor, test)
	}

	_, mpquicTicked := m.selected[testMPQUIC]
	if m.cursor == testMPQUIC || mpquicTicked {
		s += "\n" + helpStyle.Render(mpquicSelectionHint(m.cfg, m.mode)) + "\n"
	}

	// Update help text based on whether we skipped the main menu
	var helpText string
	switch {
	case m.skippedMainMenu:
		helpText = "Use ↑/↓ to navigate, Space to select/deselect, Enter to run, Esc to change mode"

	default:
		helpText = "Use ↑/↓ to navigate, Space to select/deselect, Enter to run, Esc to go back"
	}
	s += "\n" + helpStyle.Render(helpText)
	return s
}

func (m model) viewTestRunning() string {
	s := titleStyle.Render("Running Tests") + "\n\n"

	switch {
	case m.totalTests > 0:
		overallProgress := float64(m.completedTests) / float64(m.totalTests) * 100
		s += fmt.Sprintf("Overall Progress: %d/%d tests\n", m.completedTests, m.totalTests)
		s += progressBarLine(overallProgress, "") + "\n\n"

		if m.currentTest != "" {
			heading := m.currentTest
			if phase := progressPhase(m.testStatus); phase != "" {
				heading += " " + phase
			}
			s += fmt.Sprintf("Current Test: %s\n", heading)

			if m.testStatus != "" || m.testProgress > 0 {
				s += currentTestBar(m.testProgress, m.testStatus) + "\n"
			}
			s += "\n"
		}

		if m.currentStats != "" {
			s += fmt.Sprintf("Real-time Stats:\n%s\n\n", m.currentStats)
		}

	default:
		s += "Initializing tests...\n\n"
	}

	s += helpStyle.Render("Press q to quit")
	return s
}

func (m model) viewRemoteConfig() string {
	s := titleStyle.Render("Remote API Configuration") + "\n\n"

	switch {
	case m.inputMode == "endpoint":
		s += fmt.Sprintf("API Endpoint: %s\n\n", m.inputBuffer)
		s += helpStyle.Render("Enter the API endpoint URL (e.g., http://localhost:5200), then press Enter")

	case m.inputMode == "key":
		s += fmt.Sprintf("API Endpoint: %s\n", m.apiEndpoint)
		s += fmt.Sprintf("API Key: %s\n\n", strings.Repeat("*", utf8.RuneCountInString(m.inputBuffer)))
		s += helpStyle.Render("Enter the API key, then press Enter")

	case m.inputMode == "target":
		s += fmt.Sprintf("API Endpoint: %s\n", m.apiEndpoint)
		s += fmt.Sprintf("Target Server: %s\n\n", m.inputBuffer)
		s += helpStyle.Render("Enter the NetSplain server the API host tests against (host:port, as that host reaches it), then press Enter")
	}

	s += "\n\n" + helpStyle.Render("Type to input, Enter to confirm, Esc to go back")
	return s
}

func (m model) viewResults() string {
	s := titleStyle.Render("Test Results") + "\n\n"

	switch {
	case len(m.testResults) == 0:
		s += errorStyle.Render("No test results available") + "\n\n"

	default:
		s += m.formatGroupedResults() + "\n"
	}
	s += m.formatInvestigationSections()

	if len(m.testErrors) > 0 {
		s += errorStyle.Render("Errors:") + "\n"
		for _, e := range m.testErrors {
			s += errorStyle.Render("  "+e) + "\n"
		}
		s += "\n"
	}

	s += "\n" + helpStyle.Render("Press Enter or Esc to return to main menu")
	return s
}

// formatInvestigationSections renders the detected problems and the
// investigations of the last run, each under its own heading, after the
// grouped test results ("" when there are neither).
func (m model) formatInvestigationSections() string {
	var s strings.Builder
	if len(m.testProblems) > 0 {
		s.WriteString("\nProblems:\n")
		s.WriteString(strings.Repeat("=", 80) + "\n")
		s.WriteString(common.FormatProblemsInvestigated(m.testProblems, m.testInvestigations))
		s.WriteString("\n")
	}
	if len(m.testInvestigations) > 0 {
		s.WriteString("\nInvestigations:\n")
		s.WriteString(strings.Repeat("=", 80) + "\n")
		s.WriteString(common.FormatInvestigationResults(m.testInvestigations))
		s.WriteString("\n")
	}
	return s.String()
}

func (m model) formatResult(result common.TestResult) string {
	var s strings.Builder

	switch result.Type {
	case common.TCPTest:
		s.WriteString(fmt.Sprintf("TCP Test - Duration: %.2fs, %s\n",
			result.Duration, legThroughputSummary(result)))
	case common.UDPTest:
		s.WriteString(fmt.Sprintf("UDP Test - Duration: %.2fs, %s, %s\n",
			result.Duration, legThroughputSummary(result), legLossSummary(result)))
	case common.QUICTest:
		s.WriteString(fmt.Sprintf("QUIC Test - Duration: %.2fs, %s\n",
			result.Duration, legThroughputSummary(result)))
	case common.MTUTest:
		s.WriteString(fmt.Sprintf("MTU Discovery - Path MTU: %d bytes\n", result.MTU))
	case common.DNSTest:
		s.WriteString(fmt.Sprintf("DNS Test - Mean Latency: %.2fms\n",
			result.MeanLatency))
	case common.BufferbloatTest:
		s.WriteString(fmt.Sprintf("Bufferbloat Test - Baseline: %.2fms, Loaded: %.2fms, Bufferbloat: %.2fms\n",
			result.BaselineLatencyMs, loadedLatencyMs(result), result.BufferbloatMs))
	}
	for _, note := range common.CapturePressureNotes(result) {
		s.WriteString("  ! " + note + "\n")
	}

	return s.String()
}

// legThroughputSummary names each measured leg of a throughput result on
// its own: "Throughput: X" for a one-way run, "Up: X, Down: Y" when the
// download leg was measured too, and "Down: failed" when it was attempted
// and failed. The two figures are never folded into one.
func legThroughputSummary(result common.TestResult) string {
	switch {
	case result.Download != nil:
		return fmt.Sprintf("Up: %s, Down: %s",
			common.FormatThroughput(result.MeanThroughput), common.FormatThroughput(result.Download.MeanThroughput))
	case result.DownloadError != "":
		return fmt.Sprintf("Up: %s, Down: failed", common.FormatThroughput(result.MeanThroughput))
	}
	return "Throughput: " + common.FormatThroughput(result.MeanThroughput)
}

// legLossSummary is the UDP loss part of a result line: one figure for a
// one-way run, "Loss up/down: a%/b%" when both legs were measured. Each loss
// figure is followed by the three disjoint anomaly buckets it is summed from,
// kept per leg (never folded into one): "(lost N, ooo N, corrupt N)" for a
// one-way run, "(lost N/M, ooo N/M, corrupt N/M)" when both legs ran.
func legLossSummary(result common.TestResult) string {
	if result.Download != nil {
		d := result.Download
		return fmt.Sprintf("Loss up/down: %.2f%%/%.2f%% (lost %d/%d, ooo %d/%d, corrupt %d/%d)",
			result.PacketLoss, d.PacketLoss,
			result.PacketsLost, d.PacketsLost,
			result.PacketsReordered, d.PacketsReordered,
			result.PayloadCorrupted, d.PayloadCorrupted)
	}
	return fmt.Sprintf("Loss: %.2f%% (lost %d, ooo %d, corrupt %d)",
		result.PacketLoss, result.PacketsLost, result.PacketsReordered, result.PayloadCorrupted)
}

// resultSectionOrder defines stable section ordering across renders.
var resultSectionOrder = []common.TestType{
	common.TCPTest,
	common.TCPFastOpenTest,
	common.TLSFastOpenTest,
	common.UDPTest,
	common.QUICTest,
	common.MPQUICTest,
	common.MTUTest,
	common.DNSTest,
	common.HTTPTest,
	common.QoSTest,
	common.BufferbloatTest,
}

// orderedResultTypes returns the test types present in results: the known
// types in resultSectionOrder first, then any others in first-seen order.
func orderedResultTypes(results []common.TestResult) []common.TestType {
	present := make(map[common.TestType]bool, len(results))
	var extra []common.TestType
	for _, r := range results {
		if present[r.Type] {
			continue
		}
		present[r.Type] = true
		known := false
		for _, t := range resultSectionOrder {
			if t == r.Type {
				known = true
				break
			}
		}
		if !known {
			extra = append(extra, r.Type)
		}
	}

	ordered := make([]common.TestType, 0, len(present))
	for _, t := range resultSectionOrder {
		if present[t] {
			ordered = append(ordered, t)
		}
	}
	return append(ordered, extra...)
}

func (m model) formatGroupedResults() string {
	groupedResults := make(map[common.TestType][]common.TestResult)
	for _, result := range m.testResults {
		groupedResults[result.Type] = append(groupedResults[result.Type], result)
	}

	var s strings.Builder

	for _, testType := range orderedResultTypes(m.testResults) {
		results := groupedResults[testType]
		if len(results) == 0 {
			continue
		}

		title := strings.ToUpper(string(testType))
		if testType == common.MPQUICTest {
			title = "MP-QUIC"
		}
		s.WriteString(fmt.Sprintf("\n%s Results:\n", title))
		s.WriteString(strings.Repeat("=", 80) + "\n")

		switch testType {
		case common.TCPTest, common.UDPTest, common.QUICTest:
			s.WriteString(m.formatThroughputTable(testType, results))
		case common.MPQUICTest:

			s.WriteString(perAddress(results, func(r []common.TestResult) string {
				out := m.formatThroughputTableFor(testType, r)
				if lines := common.MPQUICPathLines(r); len(lines) > 0 {
					out += strings.Join(lines, "\n") + "\n"
				}
				return out
			}))
		case common.DNSTest:
			s.WriteString(m.formatLatencyTable(testType, results))
		case common.MTUTest:
			s.WriteString(m.formatMTUTable(results))
		case common.BufferbloatTest:
			s.WriteString(m.formatBufferbloatTable(results))
		default:
			for _, result := range results {
				s.WriteString(m.formatResult(result))
			}
		}
		s.WriteString("\n")
	}

	return s.String()
}

// sizeRowLabel names a table row for a result size; results that carry no
// size (DNS, some remote responses) are shown as a single "All" row, or as
// "DNS" for the DNS table.
func sizeRowLabel(testType common.TestType, size common.TestSize) string {
	if size == "" {
		if testType == common.DNSTest {
			return "DNS"
		}
		return "All"
	}
	return cases.Title(language.Und).String(string(size))
}

// orderedSizes returns the sizes present in results: Small, Medium and
// Large first, then any other size (including "") in first-seen order, so
// that every result ends up in some row.
func orderedSizes(results []common.TestResult) []common.TestSize {
	known := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
	present := make(map[common.TestSize]bool, len(results))
	var extra []common.TestSize
	for _, r := range results {
		if present[r.Size] {
			continue
		}
		present[r.Size] = true
		isKnown := false
		for _, k := range known {
			if k == r.Size {
				isKnown = true
				break
			}
		}
		if !isKnown {
			extra = append(extra, r.Size)
		}
	}

	ordered := make([]common.TestSize, 0, len(present))
	for _, k := range known {
		if present[k] {
			ordered = append(ordered, k)
		}
	}
	return append(ordered, extra...)
}

// trimLastRune removes the last character of s. Trimming a byte, as
// before, left a partial UTF-8 sequence behind after a multi-byte character.
func trimLastRune(s string) string {
	if s == "" {
		return s
	}
	_, size := utf8.DecodeLastRuneInString(s)
	return s[:len(s)-size]
}

// withAddress stamps a result with the server address it was measured
// against so dual-stack runs are shown per family rather than merged.
func withAddress(result common.TestResult, addr string) common.TestResult {
	result.SetAddress(addr)
	return result
}

// perAddress renders results separately for each server address and labels
// the blocks when more than one address was tested.
func perAddress(results []common.TestResult, render func([]common.TestResult) string) string {
	groups := common.GroupResultsByAddress(results)
	var s strings.Builder
	for _, g := range groups {
		if len(groups) > 1 && g.Address != "" {
			s.WriteString(fmt.Sprintf("Server address: %s\n", g.Address))
		}
		s.WriteString(render(g.Results))
		if len(groups) > 1 {
			s.WriteString("\n")
		}
	}
	return s.String()
}

func (m model) formatThroughputTable(testType common.TestType, results []common.TestResult) string {
	return perAddress(results, func(r []common.TestResult) string { return m.formatThroughputTableFor(testType, r) })
}

// throughputLeg keys one table row: the results of one size measured in one
// direction. Grouping by direction as well as size is what keeps an upload
// and its download from ever being merged into one row.
type throughputLeg struct {
	size common.TestSize
	dir  common.Direction
}

func (m model) formatThroughputTableFor(testType common.TestType, results []common.TestResult) string {
	var s strings.Builder

	legGroups := make(map[throughputLeg][]common.TestResult)
	failedDownloads := make(map[common.TestSize]bool)
	anyDown := false
	for _, result := range results {
		legGroups[throughputLeg{result.Size, common.DirectionUpload}] = append(legGroups[throughputLeg{result.Size, common.DirectionUpload}], result)
		switch {
		case result.Download != nil:
			anyDown = true
			legGroups[throughputLeg{result.Size, common.DirectionDownload}] = append(legGroups[throughputLeg{result.Size, common.DirectionDownload}], *result.Download)
		case result.DownloadError != "":
			anyDown = true
			failedDownloads[result.Size] = true
		}
	}

	switch {
	case testType == common.UDPTest:

		s.WriteString(fmt.Sprintf("%-12s %-15s %-15s %-15s %-15s %-15s %-15s %-15s\n",
			"Size", "Min (Mbps)", "Average (Mbps)", "Max (Mbps)", "Packet Loss (%)",
			"Lost (pkts)", "OOO (pkts)", "Corrupt (pkts)"))

	default:
		s.WriteString(fmt.Sprintf("%-12s %-15s %-15s %-15s %-15s\n", "Size", "Min (Mbps)", "Average (Mbps)", "Max (Mbps)", "Packet Loss (%)"))
	}
	s.WriteString(strings.Repeat("-", 80) + "\n")

	for _, size := range orderedSizes(results) {
		label := sizeRowLabel(testType, size)
		switch {
		case anyDown:

			s.WriteString(m.formatThroughputRow(testType, label+" Up", legGroups[throughputLeg{size, common.DirectionUpload}]))

		default:
			s.WriteString(m.formatThroughputRow(testType, label, legGroups[throughputLeg{size, common.DirectionUpload}]))
		}
		switch downs := legGroups[throughputLeg{size, common.DirectionDownload}]; {
		case len(downs) > 0:
			s.WriteString(m.formatThroughputRow(testType, label+" Down", downs))

		case failedDownloads[size]:
			row := fmt.Sprintf("%-12s %-15s %-15s %-15s %-15s", label+" Down", "failed", "failed", "failed", "N/A")
			if testType == common.UDPTest {
				row += fmt.Sprintf(" %-15s %-15s %-15s", "N/A", "N/A", "N/A")
			}
			s.WriteString(row + "\n")
		}
	}

	// The TCP and TLS tests dial with TCP Fast Open: one line names each
	// size's outcome (only when a stream tried it, so other tables read as
	// before).
	var fo []string
	for _, size := range orderedSizes(results) {
		for _, r := range results {
			if r.Size == size && common.HasFastOpenInfo(r) {
				fo = append(fo, fmt.Sprintf("%s %s", sizeRowLabel(testType, size), common.FastOpenStatus(r)))
				break
			}
		}
	}
	if len(fo) > 0 {
		s.WriteString("Fast Open: " + strings.Join(fo, ", ") + "\n")
	}

	if line := congestionSummaryLine(testType, results); line != "" {
		s.WriteString(line + "\n")
	}

	return s.String()
}

// congestionSummaryLine renders the legs' congestion control compactly:
// one entry per size and leg ("Large Up cubic (client), Large Down bbr
// (server)"), collapsed to "Up cubic (client), Down bbr (server)" when
// several sizes agree per direction. Empty when no leg reported one.
func congestionSummaryLine(testType common.TestType, results []common.TestResult) string {
	type entry struct{ label, dir, cell string }
	var entries []entry
	anyCC := false
	sizes := orderedSizes(results)
	for _, size := range sizes {
		for _, r := range results {
			if r.Size != size {
				continue
			}
			label := sizeRowLabel(testType, size)
			entries = append(entries, entry{label, "Up", r.CongestionControl.Cell()})
			anyCC = anyCC || r.CongestionControl != nil
			if r.Download != nil {
				entries = append(entries, entry{label, "Down", r.Download.CongestionControl.Cell()})
				anyCC = anyCC || r.Download.CongestionControl != nil
			}
			break
		}
	}
	if !anyCC {
		return ""
	}

	perDir := map[string]string{}
	uniform := len(sizes) > 1
	var order []string
	for _, e := range entries {
		prev, seen := perDir[e.dir]
		if !seen {
			perDir[e.dir] = e.cell
			order = append(order, e.dir)
			continue
		}
		uniform = uniform && prev == e.cell
	}
	var parts []string
	switch {
	case uniform:
		for _, dir := range order {
			parts = append(parts, dir+" "+perDir[dir])
		}

	default:
		for _, e := range entries {
			parts = append(parts, e.label+" "+e.dir+" "+e.cell)
		}
	}
	return "Congestion control: " + strings.Join(parts, ", ")
}

// formatThroughputRow merges the results of one size measured in one
// direction (a dual-stack run without addresses contributes one per
// family) into a single row: the lowest min, the highest max, the mean of
// the means, and for UDP the mean loss plus the three disjoint anomaly
// buckets summed across the merged families.
func (m model) formatThroughputRow(testType common.TestType, label string, legResults []common.TestResult) string {
	if len(legResults) == 0 {
		return ""
	}

	// Every result in the group contributes: a result with interval
	// min/max supplies those directly, otherwise its mean stands in for
	// both. Packet loss is recorded for every UDP result regardless.
	var minThroughput, maxThroughput float64
	var means, packetLosses []float64
	var lost, reordered, corrupted int64

	for i, result := range legResults {
		lo, hi := result.MinThroughput, result.MaxThroughput
		if lo <= 0 || hi <= 0 {
			lo, hi = result.MeanThroughput, result.MeanThroughput
		}
		if i == 0 || lo < minThroughput {
			minThroughput = lo
		}
		if i == 0 || hi > maxThroughput {
			maxThroughput = hi
		}
		means = append(means, result.MeanThroughput)

		if testType == common.UDPTest {
			packetLosses = append(packetLosses, result.PacketLoss)
			lost += result.PacketsLost
			reordered += result.PacketsReordered
			corrupted += result.PayloadCorrupted
		}
	}

	_, avgThroughput, _, _ := common.CalculateStatistics(means)

	packetLossStr := "N/A"
	if len(packetLosses) > 0 {
		_, avgLoss, _, _ := common.CalculateStatistics(packetLosses)
		packetLossStr = fmt.Sprintf("%.2f", avgLoss)
	}

	if testType == common.UDPTest {
		return fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f %-15s %-15d %-15d %-15d\n",
			label, minThroughput, avgThroughput, maxThroughput, packetLossStr, lost, reordered, corrupted)
	}
	return fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f %-15s\n",
		label, minThroughput, avgThroughput, maxThroughput, packetLossStr)
}

func (m model) formatLatencyTable(testType common.TestType, results []common.TestResult) string {
	return perAddress(results, func(r []common.TestResult) string { return m.formatLatencyTableFor(testType, r) })
}

func (m model) formatLatencyTableFor(testType common.TestType, results []common.TestResult) string {
	var s strings.Builder

	sizeGroups := make(map[common.TestSize][]common.TestResult)
	for _, result := range results {
		sizeGroups[result.Size] = append(sizeGroups[result.Size], result)
	}

	s.WriteString(fmt.Sprintf("%-12s %-15s %-15s %-15s\n", "Size", "Min (ms)", "Average (ms)", "Max (ms)"))
	s.WriteString(strings.Repeat("-", 60) + "\n")

	for _, size := range orderedSizes(results) {
		sizeResults := sizeGroups[size]
		if len(sizeResults) == 0 {
			continue
		}

		var minLatency, avgLatency, maxLatency float64
		var means []float64
		found := false

		for _, result := range sizeResults {
			lo, hi := result.MinLatency, result.MaxLatency
			if lo <= 0 || hi <= 0 {
				if result.MeanLatency <= 0 {
					continue
				}
				lo, hi = result.MeanLatency, result.MeanLatency
			}
			if !found || lo < minLatency {
				minLatency = lo
			}
			if !found || hi > maxLatency {
				maxLatency = hi
			}
			found = true
			means = append(means, result.MeanLatency)
		}

		if !found {
			continue
		}
		_, avgLatency, _, _ = common.CalculateStatistics(means)

		s.WriteString(fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f\n",
			sizeRowLabel(testType, size), minLatency, avgLatency, maxLatency))
	}

	return s.String()
}

func (m model) formatMTUTable(results []common.TestResult) string {
	var s strings.Builder

	s.WriteString(fmt.Sprintf("%-20s %-15s\n", "Address", "MTU (bytes)"))
	s.WriteString(strings.Repeat("-", 40) + "\n")

	for i, result := range results {
		addressLabel := fmt.Sprintf("Address %d", i+1)
		s.WriteString(fmt.Sprintf("%-20s %-15d\n", addressLabel, result.MTU))
	}

	return s.String()
}

func (m model) formatBufferbloatTable(results []common.TestResult) string {
	return perAddress(results, m.formatBufferbloatTableFor)
}

func (m model) formatBufferbloatTableFor(results []common.TestResult) string {
	if len(results) == 0 {
		return ""
	}

	result := results[0]
	var s strings.Builder

	s.WriteString(fmt.Sprintf("%-20s %-12s %-12s %-12s\n", "Metric", "Low Load", "Delta", "High Load"))
	s.WriteString(strings.Repeat("-", 60) + "\n")

	loaded := loadedLatencyMs(result)
	if result.BaselineLatencyMs > 0 && loaded > 0 {
		delta := loaded - result.BaselineLatencyMs
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Latency (ms)", result.BaselineLatencyMs, delta, loaded))
	}

	if result.BufferbloatMs != 0 {
		s.WriteString(fmt.Sprintf("%-20s %-12s %-12.2f %-12s\n", "Bufferbloat (ms)", "-", result.BufferbloatMs, "-"))
	}

	if result.LoadedThroughputUplinkMbps > 0 || result.BytesSent > 0 {
		delta := result.LoadedThroughputUplinkMbps - 0
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Uplink throughput", 0.0, delta, result.LoadedThroughputUplinkMbps))
	}

	if result.LoadedThroughputDownlinkMbps > 0 {
		delta := result.LoadedThroughputDownlinkMbps - 0
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Downlink throughput", 0.0, delta, result.LoadedThroughputDownlinkMbps))
	}

	if len(result.SuitabilityUnloaded) > 0 && len(result.SuitabilityLoaded) > 0 {
		keys := []string{"web", "audio", "video_conf", "4k", "gaming"}
		for _, k := range keys {
			var sUnloaded string
			var sLoaded string
			if v, ok := result.SuitabilityUnloaded[k]; ok {
				sUnloaded = v
			}
			if v, ok := result.SuitabilityLoaded[k]; ok {
				sLoaded = v
			}
			label := strings.ToUpper(strings.ReplaceAll(k, "_", " "))
			s.WriteString(fmt.Sprintf("%-20s %-12s %-12s %-12s\n", label, sUnloaded, "-", sLoaded))
		}
	}

	return s.String()
}

// RunInteractiveUI runs the terminal interface in the alternate screen until the program exits.
func RunInteractiveUI(cfg *config.Config) error {
	p := tea.NewProgram(NewModel(cfg), tea.WithAltScreen())
	_, err := p.Run()
	return err
}

// loadedLatencyMs returns LoadedLatencyMs when present, falling back to
// per-direction downlink and uplink values for single-direction results.
func loadedLatencyMs(result common.TestResult) float64 {
	switch {
	case result.LoadedLatencyMs > 0:
		return result.LoadedLatencyMs
	case result.DownlinkLoadedLatencyMs > 0:
		return result.DownlinkLoadedLatencyMs
	default:
		return result.LoadedUplinkLatencyMs
	}
}

// progressBarWidth is the width, in cells, of both bars on the running
// screen; the CLI caps its progress bar at the same width.
const progressBarWidth = 40

// progressBarLine renders one bar of the running screen, "[bar] 42.5%",
// with note in place of the percentage when set. The bar is
// common.RenderProgressBar, so the TUI draws the CLI's bar: 1/8-cell
// resolution (a 10 s leg's bar moves every 31 ms rather than every
// quarter second) and clamped input, so a report outside 0..100 (timer
// jitter, NaN) can neither panic the render loop nor overflow the bar.
func progressBarLine(percent float64, note string) string {
	pct := clampPercent(percent)
	if note == "" {
		note = formatBarPercent(pct)
	}
	return fmt.Sprintf("[%s] %s", common.RenderProgressBar(pct, progressBarWidth), note)
}

// clampPercent bounds a progress figure to [0, 100]. NaN and ±Inf read as
// 0, as the CLI line treats them, so the figure always agrees with the bar.
func clampPercent(pct float64) float64 {
	switch {
	case math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0:
		return 0
	case pct > 100:
		return 100
	}
	return pct
}

// formatBarPercent renders a clamped percentage rounded down to 0.1, like
// the bar's fill, so "100.0%" appears only beside a full bar and never
// while the last cell is still partial. The epsilon absorbs float noise
// from elapsed/duration (2.9/10*100 is 28.999...), which would otherwise
// floor a whole step low; the 99.9 cap keeps it from lifting a figure just
// short of 100 onto "100.0%".
func formatBarPercent(pct float64) string {
	if pct >= 100 {
		return "100.0%"
	}
	return fmt.Sprintf("%.1f%%", math.Min(math.Floor(pct*10+1e-9)/10, 99.9))
}

// currentTestBar renders the current test's bar from its last report's
// Progress and Status. A leg that is still connecting shows an empty bar
// saying so, where "0.0%" would read as a stalled test; a finished leg
// shows a full bar even when its last running sample read 99.x%; a failed
// test shows an empty bar marked failed rather than the full bar its
// closing 100% report would draw.
func currentTestBar(progress float64, status string) string {
	switch s := strings.ToLower(status); s {
	case "connecting", "starting":
		return progressBarLine(0, s+"...")
	case "finishing", "completed":
		return progressBarLine(100, "")
	case "failed":
		return progressBarLine(0, "failed")
	}
	return progressBarLine(progress, "")
}

// progressPhase returns the phase a report's Status names, such as
// bufferbloat's "baseline", "uplink" and "downlink": each restarts the bar
// at 0%, so the heading names it the way it names a throughput leg. The
// lifecycle words currentTestBar draws are not phases and return "".
func progressPhase(status string) string {
	switch strings.ToLower(status) {
	case "", "running", "connecting", "starting", "finishing", "completed", "failed":
		return ""
	}
	return status
}

// remoteTarget is the server a remote API is asked to test, with the ports
// a port typed into its address stands for, as in local mode.
type remoteTarget struct {
	host             string
	tcpPort, udpPort int
}

func remoteTargetFor(cfg *config.Config, serverAddr string) (remoteTarget, error) {
	tcp, udp, err := cfg.PortsFor(serverAddr)
	if err != nil {
		return remoteTarget{}, fmt.Errorf("target server %q: %w", serverAddr, err)
	}
	return remoteTarget{host: serverHost(serverAddr), tcpPort: tcp, udpPort: udp}, nil
}

// tcpAPIParams builds the request body for /api/test/tcp. The API server
// dials every stream with TCP Fast Open unless told otherwise, so
// --use-tcp-fast-open=false travels as no-fast-open (the handler folds
// '-' to '_'), as it is honoured in local mode.
func tcpAPIParams(cfg *config.Config, target remoteTarget) map[string]interface{} {
	return map[string]interface{}{
		"server-addr":     target.host,
		"server-tcp-port": target.tcpPort,
		"server-tls-port": cfg.TLSPort(),
		"size":            common.SmallTest,
		"parallel":        cfg.Parallel(),
		"duration":        cfg.Duration(),
		"buffer-size":     cfg.TCPBufferSize(),
		"one-way":         cfg.RequestOneWay(),
		"verbose":         cfg.Verbose(),
		"use-tls":         cfg.UseTLS(),
		"use-ipv6":        cfg.UseIPv6(),
		"no-fast-open":    !cfg.RequestUseTCPFastOpen(),
	}
}

// bufferbloatAPIParams builds the /api/test/bufferbloat body using the
// handler's snake_case JSON tags.
func bufferbloatAPIParams(cfg *config.Config, target remoteTarget) map[string]interface{} {
	return map[string]interface{}{
		"server_addr":      target.host,
		"server_tcp_port":  target.tcpPort,
		"server_tls_port":  cfg.TLSPort(),
		"server_udp_port":  target.udpPort,
		"server_quic_port": cfg.QUICPort(),
		"duration":         cfg.BBDuration(),
		"probe_hz":         cfg.BBProbeHz(),
		"bandwidth":        cfg.BBLoadBandwidth(),
		"packet_size":      cfg.BBLoadPacketSize(),
		"proto_test":       cfg.BBProtoTest(),
		"proto_load":       cfg.BBProtoLoad(),
		"enable_pcap":      cfg.BBPCAP(),
		"uplink":           cfg.BBUplink(),
		"downlink":         cfg.BBDownlink(),
		"verbose":          cfg.Verbose(),
		"use_tls":          cfg.UseTLS(),
		"use_ipv6":         cfg.UseIPv6(),
	}
}

// serverHost strips an optional :port from the configured server address.
// The remote API takes the bare host and adds the per-protocol port itself;
// sending "host:port" made every remote test dial host:port:port.
func serverHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
}

// mpquicAPIParams builds the request body for /api/test/mp_quic (the
// handler's snake_case keys). --mp-quic-local-addrs is not sent: it names
// this machine's addresses, and the API host runs the client, so it uses
// its own source address (one path) instead.
func mpquicAPIParams(cfg *config.Config, serverAddr string) map[string]interface{} {
	o := cfg.RequestMPQUIC().WithDefaults(true)
	return map[string]interface{}{
		"server_addr":         serverAddr,
		"server_mp_quic_port": o.Port,
		"scheduler":           o.Scheduler,
		"max_paths":           o.MaxPaths,
		"size":                common.LargeTest,
		"duration":            cfg.Duration(),
		"one_way":             cfg.RequestOneWay(),
		"verbose":             cfg.Verbose(),
		"use_ipv6":            cfg.UseIPv6(),
	}
}

// mpquicSelectionHint is the line under the test list describing the
// MP-QUIC run the current settings give: size, port, scheduler, path
// limit and local addresses (or why they are not used in remote mode).
func mpquicSelectionHint(cfg *config.Config, mode connectionMode) string {
	o := common.MPQUICOptions{}
	if cfg != nil {
		o = cfg.RequestMPQUIC()
	}
	o = o.WithDefaults(true)
	hint := fmt.Sprintf("MP-QUIC: Large size, UDP port %d, %s scheduler, max %d paths", o.Port, o.Scheduler, o.MaxPaths)
	switch {
	case mode == remoteMode && len(o.LocalAddrs) > 0:
		hint += "; the API host uses its own source address (--mp-quic-local-addrs names this machine's)"
	case mode == remoteMode:
		hint += "; one path from the API host's source address"
	case len(o.LocalAddrs) > 0:
		hint += "; local addresses " + strings.Join(o.LocalAddrs, ", ")
	default:
		hint += "; one path (set --mp-quic-local-addrs for several)"
	}
	return hint + ". The server must run with --mp-quic."
}

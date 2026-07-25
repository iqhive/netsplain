// Package ui provides interactive measurement controls and terminal views.
package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	running       bool
	message       string

	mode        connectionMode
	apiEndpoint string
	apiKey      string
	inputBuffer string
	inputMode   string // "endpoint" or "key"

	currentTest    string
	totalTests     int
	completedTests int
	testProgress   float64
	currentStats   string

	// progressCh carries testProgressMsg and the final testCompleteMsg from
	// the background goroutine running the selected tests to Update, via
	// waitForActivity; it is created fresh for each run.
	progressCh chan tea.Msg

	skippedMainMenu bool // tracks if we skipped main menu due to pre-configured client
}

type testCompleteMsg struct {
	results []common.TestResult
	// errors lists individual tests that failed ("<test>: <error>") while the
	// run as a whole still completed; err is reserved for fatal failures that
	// abort the run and return to the main menu.
	errors []string
	err    error
}

type testProgressMsg struct {
	testName       string
	progress       float64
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

func NewModel(cfg *config.Config) model {
	// Check if client mode is already configured
	clientTarget := cfg.Client()
	var initialScreen screen
	var serverAddr string
	var skippedMainMenu bool

	switch {
	case clientTarget != "":
		// Client mode is already configured, skip connection mode and main menu screens
		initialScreen = testSelectionScreen
		serverAddr = clientTarget
		skippedMainMenu = true

	default:
		// No client configured, start with connection mode selection
		initialScreen = connectionModeScreen
		serverAddr = "localhost:5201"
		skippedMainMenu = false
	}

	return model{
		cfg:             cfg,
		currentScreen:   initialScreen,
		selected:        make(map[int]struct{}),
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

func (m model) Init() tea.Cmd {
	return tea.Tick(time.Millisecond*100, func(t time.Time) tea.Msg {
		return tea.KeyMsg{}
	})
}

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
		m.currentTest = ""
		m.testProgress = 0.0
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
		m.completedTests = msg.completedTests
		m.totalTests = msg.totalTests
		m.currentStats = msg.currentStats
		// Keep listening on the same channel for the next update or the
		// final testCompleteMsg; without this the bar froze after the
		// first tick because the Cmd that delivered it was one-shot.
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
				// Prime the text entry the same way updateConnectionMode does;
				// without an inputMode the remote config screen ignores Enter.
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
	// Text-entry screen: only ctrl+c quits so that "q" can be typed as part
	// of a hostname.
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
		if m.cursor < 6 {
			m.cursor++
		}
	case " ":
		if m.cursor < 6 {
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

		case m.cursor == 6:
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
	// Text-entry screen: only ctrl+c quits so that "q" can be typed as part
	// of an endpoint URL or API key.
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
		// The run already delivered every update, including the final
		// testCompleteMsg, on progressCh; waitForActivity is what forwards
		// them to Update, so this Cmd itself has nothing left to report.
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
	// The download leg reports what the client received, so the byte and
	// packet figures are labelled by direction rather than assumed sent.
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
	for i := 0; i <= 5; i++ {
		if _, ok := selected[i]; ok {
			count++
		}
	}
	return count
}

func (m model) runLocalTestsWithProgress(ch chan tea.Msg) {
	var results []common.TestResult
	var errs []string

	// m.serverAddr starts as the --client value and is what the Server
	// Configuration screen edits; preferring the flag here ignored those
	// edits whenever --client had been given.
	target := m.serverAddr
	_, ipv4, ipv6, err := m.cfg.GetAddressesFor(target)
	if err != nil {
		ch <- testCompleteMsg{err: fmt.Errorf("failed to resolve server address: %v", err)}
		return
	}
	// An explicit host:port selects the target port.
	tcpPort, udpPort := m.cfg.TCPPort(), m.cfg.UDPPort()
	if port, err := m.cfg.GetPortFor(target); err == nil && port > 0 && port != tcpPort {
		const defaultPort = 5201
		if tcpPort == defaultPort {
			tcpPort = port
		}
		if udpPort == defaultPort {
			udpPort = port
		}
	}

	addresses := []struct {
		label string
		addr  string
	}{}

	// netip.Addr{}.String() returns "invalid IP"; only include valid
	// addresses so tests are not aimed at a garbage hostname.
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

	completedTests := 0
	totalTests := len(addresses) * countSelectedGroups(m.selected)

	// report renders one group's live progress into a testProgressMsg;
	// completedTests is read at call time so the overall count keeps
	// advancing as later groups run.
	report := func(label string, p common.TestProgress) {
		ch <- testProgressMsg{
			testName:       progressTestName(label, p.Direction),
			progress:       p.Progress,
			completedTests: completedTests,
			totalTests:     totalTests,
			currentStats:   formatProgressStats(p),
		}
	}

	// The client labels only its download reports, so on a bidirectional
	// run a throughput test's upload reports are stamped here, as the CLI
	// does; the heading then changes with the leg instead of staying the
	// same over a bar that drops back to zero. A --one-way run keeps its
	// undirected heading.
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
		if _, ok := m.selected[5]; ok {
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

		if _, ok := m.selected[0]; ok {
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

		if _, ok := m.selected[1]; ok {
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
			completedTests++
		}

		if _, ok := m.selected[2]; ok {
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

		if _, ok := m.selected[3]; ok {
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

		if _, ok := m.selected[4]; ok {
			label := fmt.Sprintf("DNS (%s)", a.label)
			result, err := c.RunDNSTestWithProgress(common.DNSTestParams{
				Queries:    m.cfg.DNSQueries(),
				Serial:     m.cfg.DNSSerial(),
				Parallel:   m.cfg.DNSParallel(),
				RecordType: m.cfg.DNSRecordType(),
				RecordName: m.cfg.DNSRecordName(),
			}, func(p common.TestProgress) { report(label, p) })
			switch {
			case err != nil:
				errs = append(errs, fmt.Sprintf("DNS (%s): %v", a.label, err))

			default:
				results = append(results, withAddress(*result, a.addr))
			}
			completedTests++
		}
	}

	ch <- testCompleteMsg{results: results, errors: errs}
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

	// record appends a successful result or records the failure so the
	// results screen can explain why a selected test produced nothing.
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

	if _, ok := m.selected[0]; ok {
		runGroup("TCP", func() {
			result, err := m.callRemoteAPI("/api/test/tcp", map[string]interface{}{
				"server-addr":     serverHost(m.serverAddr),
				"server-tcp-port": m.cfg.TCPPort(),
				"server-tls-port": m.cfg.TLSPort(),
				"size":            common.SmallTest,
				"parallel":        m.cfg.Parallel(),
				"duration":        m.cfg.Duration(),
				"buffer-size":     m.cfg.TCPBufferSize(),
				"verbose":         m.cfg.Verbose(),
				"use-tls":         m.cfg.UseTLS(),
				"use-ipv6":        m.cfg.UseIPv6(),
			})
			record("TCP", result, err)
		})
	}

	if _, ok := m.selected[1]; ok {
		runGroup("UDP", func() {
			result, err := m.callRemoteAPI("/api/test/udp", map[string]interface{}{
				"server-addr":     serverHost(m.serverAddr),
				"server-udp-port": m.cfg.UDPPort(),
				"size":            common.SmallTest,
				"duration":        m.cfg.Duration(),
				"bandwidth":       m.cfg.UDPBandwidth(),
				"verbose":         m.cfg.Verbose(),
				"use-tls":         m.cfg.UseTLS(),
				"use-ipv6":        m.cfg.UseIPv6(),
			})
			record("UDP", result, err)
		})
	}

	// Bufferbloat runs independently of the UDP selection.
	if _, ok := m.selected[5]; ok {
		runGroup("Bufferbloat", func() {
			result, err := m.callRemoteAPI("/api/test/bufferbloat", bufferbloatAPIParams(m.cfg, serverHost(m.serverAddr)))
			record("Bufferbloat", result, err)
		})
	}

	if _, ok := m.selected[2]; ok {
		runGroup("QUIC", func() {
			result, err := m.callRemoteAPI("/api/test/quic", map[string]interface{}{
				"server_addr":      serverHost(m.serverAddr),
				"server_quic_port": m.cfg.QUICPort(),
				"size":             common.SmallTest,
				"duration":         m.cfg.Duration(),
				"verbose":          m.cfg.Verbose(),
				"use_tls":          m.cfg.UseTLS(),
				"use_ipv6":         m.cfg.UseIPv6(),
			})
			record("QUIC", result, err)
		})
	}

	if _, ok := m.selected[3]; ok {
		runGroup("MTU Discovery", func() {
			mtuResult, err := m.callRemoteMTU("/api/test/mtu", map[string]interface{}{
				"server_addr": serverHost(m.serverAddr),
				"server_port": m.cfg.UDPPort(),
				"verbose":     m.cfg.Verbose(),
				"use_tls":     m.cfg.UseTLS(),
				"use_ipv6":    m.cfg.UseIPv6(),
			})
			record("MTU Discovery", mtuResult, err)
		})
	}

	if _, ok := m.selected[4]; ok {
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

	client := &http.Client{Timeout: 10 * time.Minute} // bound requests; remote tests may run for minutes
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

	client := &http.Client{Timeout: 10 * time.Minute} // bound requests; remote tests may run for minutes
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
		"TCP Test",
		"UDP Test",
		"QUIC Test",
		"MTU Discovery",
		"DNS Test",
		"Bufferbloat Test",
		"Run Selected Tests",
	}

	for i, test := range tests {
		cursor := " "
		if m.cursor == i {
			cursor = ">"
		}

		switch {
		case i < 6: // The first six rows are selectable tests (index 6 is "Run Selected Tests")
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
		s += fmt.Sprintf("Overall Progress: %d/%d tests (%.1f%%)\n", m.completedTests, m.totalTests, overallProgress)

		progressBarWidth := 40
		// Clamp to [0, width] so out-of-range progress values cannot produce
		// a negative strings.Repeat count and panic the render loop.
		filledWidth := clampProgressWidth(overallProgress/100*float64(progressBarWidth), progressBarWidth)
		progressBar := strings.Repeat("█", filledWidth) + strings.Repeat("░", progressBarWidth-filledWidth)
		s += fmt.Sprintf("[%s] %.1f%%\n\n", progressBar, overallProgress)

		if m.currentTest != "" {
			s += fmt.Sprintf("Current Test: %s\n", m.currentTest)
			if m.testProgress > 0 {
				s += fmt.Sprintf("Test Progress: %.1f%%\n", m.testProgress)

				testFilledWidth := clampProgressWidth(m.testProgress/100*float64(progressBarWidth), progressBarWidth)
				testProgressBar := strings.Repeat("█", testFilledWidth) + strings.Repeat("░", progressBarWidth-testFilledWidth)
				s += fmt.Sprintf("[%s] %.1f%%\n", testProgressBar, m.testProgress)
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

// resultSectionOrder fixes the order in which result sections are rendered;
// iterating the grouping map directly reshuffled sections on every re-render.
var resultSectionOrder = []common.TestType{
	common.TCPTest,
	common.TCPFastOpenTest,
	common.TLSFastOpenTest,
	common.UDPTest,
	common.QUICTest,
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

		s.WriteString(fmt.Sprintf("\n%s Results:\n", strings.ToUpper(string(testType))))
		s.WriteString(strings.Repeat("=", 80) + "\n")

		switch testType {
		case common.TCPTest, common.UDPTest, common.QUICTest:
			s.WriteString(m.formatThroughputTable(testType, results))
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

// perAddress renders results once per server address, labelling each block
// when the measurement covers multiple addresses.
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
		// UDP reports packet loss, so it also names the three disjoint
		// buckets the loss was summed from; the throughput and loss
		// columns keep their existing format.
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
			// Only a table with a download leg labels its rows by
			// direction.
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
				// A failed leg yields no packets, so its buckets are N/A.
				row += fmt.Sprintf(" %-15s %-15s %-15s", "N/A", "N/A", "N/A")
			}
			s.WriteString(row + "\n")
		}
	}

	return s.String()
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

	// DNS results carry no Size, so they land in the "" group and are shown
	// as a single row; sized results keep their Small/Medium/Large rows.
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

	result := results[0] // one result per address
	var s strings.Builder

	s.WriteString(fmt.Sprintf("%-20s %-12s %-12s %-12s\n", "Metric", "Low Load", "Delta", "High Load"))
	s.WriteString(strings.Repeat("-", 60) + "\n")

	// Network latency metrics. The loaded figure comes from whichever phase
	// ran (uplink-only runs never set DownlinkLoadedLatencyMs).
	loaded := loadedLatencyMs(result)
	if result.BaselineLatencyMs > 0 && loaded > 0 {
		delta := loaded - result.BaselineLatencyMs
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Latency (ms)", result.BaselineLatencyMs, delta, loaded))
	}

	if result.BufferbloatMs != 0 {
		s.WriteString(fmt.Sprintf("%-20s %-12s %-12.2f %-12s\n", "Bufferbloat (ms)", "-", result.BufferbloatMs, "-"))
	}

	// Uplink metrics
	if result.LoadedThroughputUplinkMbps > 0 {
		delta := result.LoadedThroughputUplinkMbps - 0
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Uplink throughput", 0.0, delta, result.LoadedThroughputUplinkMbps))
	}

	// Downlink metrics
	if result.LoadedThroughputDownlinkMbps > 0 {
		delta := result.LoadedThroughputDownlinkMbps - 0
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Downlink throughput", 0.0, delta, result.LoadedThroughputDownlinkMbps))
	}

	// Application suitability - only in Low Load and High Load columns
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

func RunInteractiveUI(cfg *config.Config) error {
	p := tea.NewProgram(NewModel(cfg), tea.WithAltScreen())
	_, err := p.Run()
	return err
}

// loadedLatencyMs returns the under-load latency for a bufferbloat result.
// Read the combined figure first, then the per-direction measurements.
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

// clampProgressWidth bounds a computed bar fill to [0, width] so progress
// values outside 0..100 cannot trigger a negative strings.Repeat count.
func clampProgressWidth(filled float64, width int) int {
	if filled < 0 {
		return 0
	}
	if filled > float64(width) {
		return width
	}
	return int(filled)
}

// bufferbloatAPIParams builds the request body for /api/test/bufferbloat.
// Keys match the request type accepted by the API.
func bufferbloatAPIParams(cfg *config.Config, serverAddr string) map[string]interface{} {
	return map[string]interface{}{
		"server_addr":      serverAddr,
		"server_tcp_port":  cfg.TCPPort(),
		"server_tls_port":  cfg.TLSPort(),
		"server_udp_port":  cfg.UDPPort(),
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

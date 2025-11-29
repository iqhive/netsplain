// Package ui provides interactive measurement controls and terminal views.
package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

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
	running       bool
	message       string

	mode        connectionMode
	apiEndpoint string
	apiKey      string
	inputBuffer string
	inputMode   string

	currentTest    string
	totalTests     int
	completedTests int
	testProgress   float64
	currentStats   string

	skippedMainMenu bool
}

type testCompleteMsg struct {
	results []common.TestResult
	err     error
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
		m.currentTest = ""
		m.testProgress = 0.0
		m.completedTests = 0
		m.totalTests = 0
		m.currentStats = ""
		switch {
		case msg.err != nil:
			m.message = fmt.Sprintf("Test failed: %v", msg.err)
			m.currentScreen = mainMenuScreen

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
		return m, nil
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
				m.currentScreen = testSelectionScreen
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
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc":
		m.currentScreen = mainMenuScreen
	case "enter":
		m.currentScreen = mainMenuScreen
		m.cursor = 0
	case "backspace":
		if len(m.serverAddr) > 0 {
			m.serverAddr = m.serverAddr[:len(m.serverAddr)-1]
		}
	default:
		if len(msg.String()) == 1 {
			m.serverAddr += msg.String()
		}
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
			m.cursor = 0

		default:
			m.currentScreen = mainMenuScreen
		}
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
			return m, m.runTests()

		case m.cursor == 6:
			m.message = "Please select at least one test"
		}
	}
	return m, nil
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
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc":
		m.currentScreen = connectionModeScreen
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
			m.inputBuffer = ""
			m.inputMode = ""
		}
	case "backspace":
		if len(m.inputBuffer) > 0 {
			m.inputBuffer = m.inputBuffer[:len(m.inputBuffer)-1]
		}
	default:
		if len(msg.String()) == 1 {
			m.inputBuffer += msg.String()
		}
	}
	return m, nil
}

func (m model) updateResults(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc", "enter":
		m.currentScreen = mainMenuScreen
		m.testResults = nil
		m.message = ""
	}
	return m, nil
}

func (m model) runTests() tea.Cmd {
	return func() tea.Msg {
		if m.mode == remoteMode {
			return m.runRemoteTestsWithProgress()
		}
		return m.runLocalTestsWithProgress()
	}
}

func (m model) runLocalTestsWithProgress() tea.Msg {
	var results []common.TestResult

	_, ipv4, ipv6, err := m.cfg.GetClientAddresses()
	if err != nil {
		return testCompleteMsg{err: fmt.Errorf("failed to resolve server address: %v", err)}
	}

	addresses := []struct {
		label string
		addr  string
	}{
		{"IPv4", ipv4.String()},
	}

	if ipv6.IsValid() && m.cfg.UseIPv6() {
		addresses = append(addresses, struct {
			label string
			addr  string
		}{"IPv6", ipv6.String()})
	}

	completedTests := 0

	for _, a := range addresses {
		if a.addr == "<invalid>" || a.addr == "" {
			continue
		}

		c := client.NewClient(a.addr, m.cfg.TCPPort(), m.cfg.TLSPort(), m.cfg.UDPPort(), m.cfg.QUICPort(), m.cfg.DNSServerPort(), m.cfg.DNSServerIP(), m.cfg.Verbose(), m.cfg.UseTLS(), m.cfg.UseIPv6(), false, true, m.cfg)
		if _, ok := m.selected[5]; ok {
			result, err := c.RunBufferbloatTest(common.BufferbloatTestParams{
				Duration:        m.cfg.BBDuration(),
				BaselineProbeHz: m.cfg.BBProbeHz(),
				LoadBandwidth:   m.cfg.BBLoadBandwidth(),
				LoadPacketSize:  m.cfg.BBLoadPacketSize(),
				ProtoTest:       m.cfg.BBProtoTest(),
				ProtoLoad:       m.cfg.BBProtoLoad(),
				EnablePCAP:      m.cfg.BBPCAP(),
				Uplink:          m.cfg.BBUplink(),
				Downlink:        m.cfg.BBDownlink(),
			})
			if err == nil {
				results = append(results, *result)
			}
			completedTests++
		}

		if _, ok := m.selected[0]; ok {
			sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
			for _, size := range sizes {
				result, err := c.RunTCPTest(common.TCPTestParams{
					Size:       size,
					Parallel:   m.cfg.Parallel(),
					Duration:   m.cfg.Duration(),
					BufferSize: m.cfg.TCPBufferSize(),
				})
				if err == nil {
					results = append(results, *result)
				}
			}
			completedTests++
		}

		if _, ok := m.selected[1]; ok {
			sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
			for _, size := range sizes {
				result, err := c.RunUDPTest(common.UDPTestParams{
					Size:      size,
					Duration:  m.cfg.Duration(),
					Bandwidth: m.cfg.UDPBandwidth(),
				})
				if err == nil {
					results = append(results, *result)
				}
			}
			completedTests++
		}

		if _, ok := m.selected[2]; ok {
			sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
			for _, size := range sizes {
				result, err := c.RunQUICTest(common.QUICTestParams{
					Size:     size,
					Duration: m.cfg.Duration(),
				})
				if err == nil {
					results = append(results, *result)
				}
			}
			completedTests++
		}

		if _, ok := m.selected[3]; ok {
			mtu, err := c.DiscoverMTU()
			if err == nil {
				result := common.TestResult{
					Type: common.MTUTest,
					MTU:  mtu,
				}
				results = append(results, result)
			}
			completedTests++
		}

		if _, ok := m.selected[4]; ok {
			result, err := c.RunDNSTest(common.DNSTestParams{
				Queries:    m.cfg.DNSQueries(),
				Serial:     m.cfg.DNSSerial(),
				Parallel:   m.cfg.DNSParallel(),
				RecordType: m.cfg.DNSRecordType(),
				RecordName: m.cfg.DNSRecordName(),
			})
			if err == nil {
				results = append(results, *result)
			}
			completedTests++
		}
	}

	return testCompleteMsg{results: results}
}

func (m model) runRemoteTestsWithProgress() tea.Msg {
	return m.runRemoteTests()
}

func (m model) runRemoteTests() tea.Msg {
	var results []common.TestResult

	if _, ok := m.selected[0]; ok {
		result, err := m.callRemoteAPI("/api/test/tcp", map[string]interface{}{
			"server-addr":     m.serverAddr,
			"server-tcp-port": m.cfg.TCPPort(),
			"size":            common.SmallTest,
			"parallel":        m.cfg.Parallel(),
			"duration":        m.cfg.Duration(),
			"buffer-size":     m.cfg.TCPBufferSize(),
			"verbose":         m.cfg.Verbose(),
			"use-tls":         m.cfg.UseTLS(),
			"use-ipv6":        m.cfg.UseIPv6(),
		})
		if err == nil && result != nil {
			results = append(results, *result)
		}
	}

	if _, ok := m.selected[1]; ok {
		result, err := m.callRemoteAPI("/api/test/udp", map[string]interface{}{
			"server-addr":     m.serverAddr,
			"server-udp-port": m.cfg.UDPPort(),
			"size":            common.SmallTest,
			"duration":        m.cfg.Duration(),
			"bandwidth":       m.cfg.UDPBandwidth(),
			"verbose":         m.cfg.Verbose(),
			"use-tls":         m.cfg.UseTLS(),
			"use-ipv6":        m.cfg.UseIPv6(),
		})
		if err == nil && result != nil {
			results = append(results, *result)
		}
		if _, ok := m.selected[5]; ok {
			result, err := m.callRemoteAPI("/api/test/bufferbloat", map[string]interface{}{
				"server-addr":      m.serverAddr,
				"server-udp-port":  m.cfg.UDPPort(),
				"server-quic-port": m.cfg.QUICPort(),
				"duration":         m.cfg.BBDuration(),
				"probe-hz":         m.cfg.BBProbeHz(),
				"bandwidth":        m.cfg.BBLoadBandwidth(),
				"packet-size":      m.cfg.BBLoadPacketSize(),
				"proto-test":       m.cfg.BBProtoTest(),
				"proto-load":       m.cfg.BBProtoLoad(),
				"enable-pcap":      m.cfg.BBPCAP(),
				"uplink":           m.cfg.BBUplink(),
				"downlink":         m.cfg.BBDownlink(),
				"verbose":          m.cfg.Verbose(),
				"use-tls":          m.cfg.UseTLS(),
				"use-ipv6":         m.cfg.UseIPv6(),
			})
			if err == nil && result != nil {
				results = append(results, *result)
			}
		}

	}

	if _, ok := m.selected[2]; ok {
		result, err := m.callRemoteAPI("/api/test/quic", map[string]interface{}{
			"server_addr":      m.serverAddr,
			"server_quic_port": m.cfg.QUICPort(),
			"size":             common.SmallTest,
			"duration":         m.cfg.Duration(),
			"verbose":          m.cfg.Verbose(),
			"use_tls":          m.cfg.UseTLS(),
			"use_ipv6":         m.cfg.UseIPv6(),
		})
		if err == nil && result != nil {
			results = append(results, *result)
		}
	}

	if _, ok := m.selected[3]; ok {
		mtuResult, err := m.callRemoteMTU("/api/test/mtu", map[string]interface{}{
			"server_addr": m.serverAddr,
			"server_port": m.cfg.UDPPort(),
			"verbose":     m.cfg.Verbose(),
			"use_tls":     m.cfg.UseTLS(),
			"use_ipv6":    m.cfg.UseIPv6(),
		})
		if err == nil && mtuResult != nil {
			results = append(results, *mtuResult)
		}
	}

	if _, ok := m.selected[4]; ok {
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
		if err == nil && result != nil {
			results = append(results, *result)
		}
	}

	return testCompleteMsg{results: results}
}

func (m model) callRemoteAPI(endpoint string, params map[string]interface{}) (*common.TestResult, error) {
	jsonData, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", m.apiEndpoint+endpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", m.apiKey)

	client := &http.Client{}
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

	req, err := http.NewRequest("POST", m.apiEndpoint+endpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", m.apiKey)

	client := &http.Client{}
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
		case i < 5:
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
		filledWidth := int(overallProgress / 100 * float64(progressBarWidth))
		progressBar := strings.Repeat("█", filledWidth) + strings.Repeat("░", progressBarWidth-filledWidth)
		s += fmt.Sprintf("[%s] %.1f%%\n\n", progressBar, overallProgress)

		if m.currentTest != "" {
			s += fmt.Sprintf("Current Test: %s\n", m.currentTest)
			if m.testProgress > 0 {
				s += fmt.Sprintf("Test Progress: %.1f%%\n", m.testProgress)

				testFilledWidth := int(m.testProgress / 100 * float64(progressBarWidth))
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
		s += fmt.Sprintf("API Key: %s\n\n", strings.Repeat("*", len(m.inputBuffer)))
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

	s += "\n" + helpStyle.Render("Press Enter or Esc to return to main menu")
	return s
}

func (m model) formatResult(result common.TestResult) string {
	var s strings.Builder

	switch result.Type {
	case common.TCPTest:
		s.WriteString(fmt.Sprintf("TCP Test - Duration: %.2fs, Throughput: %s\n",
			result.Duration, common.FormatThroughput(result.MeanThroughput)))
	case common.UDPTest:
		s.WriteString(fmt.Sprintf("UDP Test - Duration: %.2fs, Throughput: %s, Loss: %.2f%%\n",
			result.Duration, common.FormatThroughput(result.MeanThroughput), result.PacketLoss))
	case common.QUICTest:
		s.WriteString(fmt.Sprintf("QUIC Test - Duration: %.2fs, Throughput: %s\n",
			result.Duration, common.FormatThroughput(result.MeanThroughput)))
	case common.MTUTest:
		s.WriteString(fmt.Sprintf("MTU Discovery - Path MTU: %d bytes\n", result.MTU))
	case common.DNSTest:
		s.WriteString(fmt.Sprintf("DNS Test - Mean Latency: %.2fms\n",
			result.MeanLatency))
	case common.BufferbloatTest:
		s.WriteString(fmt.Sprintf("Bufferbloat Test - Baseline: %.2fms, Loaded: %.2fms, Bufferbloat: %.2fms\n",
			result.BaselineLatencyMs, result.DownlinkLoadedLatencyMs, result.BufferbloatMs))
	}

	return s.String()
}

func (m model) formatGroupedResults() string {
	groupedResults := make(map[common.TestType][]common.TestResult)
	for _, result := range m.testResults {
		groupedResults[result.Type] = append(groupedResults[result.Type], result)
	}

	var s strings.Builder

	for testType, results := range groupedResults {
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

func (m model) formatThroughputTable(testType common.TestType, results []common.TestResult) string {
	var s strings.Builder

	sizeGroups := make(map[common.TestSize][]common.TestResult)
	for _, result := range results {
		sizeGroups[result.Size] = append(sizeGroups[result.Size], result)
	}

	s.WriteString(fmt.Sprintf("%-12s %-15s %-15s %-15s %-15s\n", "Size", "Min (Mbps)", "Average (Mbps)", "Max (Mbps)", "Packet Loss (%)"))
	s.WriteString(strings.Repeat("-", 80) + "\n")

	sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
	for _, size := range sizes {
		if sizeResults, exists := sizeGroups[size]; exists && len(sizeResults) > 0 {
			var throughputs []float64
			var packetLosses []float64

			var minThroughput, avgThroughput, maxThroughput float64

			for _, result := range sizeResults {
				{
					branchTaken := result.MinThroughput > 0 && result.MaxThroughput > 0
					if branchTaken {
						minThroughput = result.MinThroughput
						avgThroughput = result.MeanThroughput
						maxThroughput = result.MaxThroughput
						break
					}
					if !branchTaken {
						throughputs = append(throughputs, result.MeanThroughput)
					}
				}
				if testType == common.UDPTest {
					packetLosses = append(packetLosses, result.PacketLoss)
				}
			}

			if minThroughput == 0 && len(throughputs) > 0 {
				minThroughput, avgThroughput, _, maxThroughput = common.CalculateStatistics(throughputs)
			}

			var packetLossStr string
			switch {
			case len(packetLosses) > 0:
				_, avgLoss, _, _ := common.CalculateStatistics(packetLosses)
				packetLossStr = fmt.Sprintf("%.2f", avgLoss)

			default:
				packetLossStr = "N/A"
			}

			s.WriteString(fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f %-15s\n",
				cases.Title(language.Und).String(string(size)), minThroughput, avgThroughput, maxThroughput, packetLossStr))
		}
	}

	return s.String()
}

func (m model) formatLatencyTable(testType common.TestType, results []common.TestResult) string {
	var s strings.Builder

	sizeGroups := make(map[common.TestSize][]common.TestResult)
	for _, result := range results {
		sizeGroups[result.Size] = append(sizeGroups[result.Size], result)
	}

	s.WriteString(fmt.Sprintf("%-12s %-15s %-15s %-15s\n", "Size", "Min (ms)", "Average (ms)", "Max (ms)"))
	s.WriteString(strings.Repeat("-", 60) + "\n")

	sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}
	for _, size := range sizes {
		if sizeResults, exists := sizeGroups[size]; exists && len(sizeResults) > 0 {
			var latencies []float64

			var minLatency, avgLatency, maxLatency float64
			var hasIntervalData bool

			for _, result := range sizeResults {
				{
					branchTaken1 := result.MinLatency > 0 && result.MaxLatency > 0
					if branchTaken1 {
						minLatency = result.MinLatency
						avgLatency = result.MeanLatency
						maxLatency = result.MaxLatency
						hasIntervalData = true
						break
					}
					if !branchTaken1 {
						if result.MeanLatency > 0 {
							latencies = append(latencies, result.MeanLatency)
						}
					}
				}
			}

			if !hasIntervalData && len(latencies) > 0 {
				minLatency, avgLatency, _, maxLatency = common.CalculateStatistics(latencies)
			}

			if hasIntervalData || len(latencies) > 0 {
				s.WriteString(fmt.Sprintf("%-12s %-15.2f %-15.2f %-15.2f\n",
					cases.Title(language.Und).String(string(size)), minLatency, avgLatency, maxLatency))
			}
		}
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
	if len(results) == 0 {
		return ""
	}

	result := results[0]
	var s strings.Builder

	s.WriteString(fmt.Sprintf("%-20s %-12s %-12s %-12s\n", "Metric", "Low Load", "Delta", "High Load"))
	s.WriteString(strings.Repeat("-", 60) + "\n")

	if result.BaselineLatencyMs > 0 && result.DownlinkLoadedLatencyMs > 0 {
		delta := result.DownlinkLoadedLatencyMs - result.BaselineLatencyMs
		s.WriteString(fmt.Sprintf("%-20s %-12.2f %-12.2f %-12.2f\n", "Latency (ms)", result.BaselineLatencyMs, delta, result.DownlinkLoadedLatencyMs))
	}

	if result.BufferbloatMs != 0 {
		s.WriteString(fmt.Sprintf("%-20s %-12s %-12.2f %-12s\n", "Bufferbloat (ms)", "-", result.BufferbloatMs, "-"))
	}

	if result.LoadedThroughputUplinkMbps > 0 {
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

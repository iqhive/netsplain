package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/iqhive/netsplain/pkg/api"
	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/server"
)

// initConfig is a config with every default, then the given values.
func initConfig(t *testing.T, overrides map[string]any) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatal(err)
	}
	for k, v := range overrides {
		if err := cfg.Set(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	return cfg
}

// typeText presses the keys of s one by one.
func typeText(t *testing.T, m model, s string) model {
	t.Helper()
	for _, r := range s {
		m, _ = press(t, m, runesKey(string(r)))
	}
	return m
}

// erase clears a text-entry field that holds s.
func erase(t *testing.T, m model, s string) model {
	t.Helper()
	for range s {
		m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyBackspace})
	}
	return m
}

// runSelected runs the model's selected tests and returns how they ended
// and the headings of their progress reports.
func runSelected(t *testing.T, m model) (testCompleteMsg, []string) {
	t.Helper()
	m.progressCh = make(chan tea.Msg, 1024)
	go m.runTests()()
	var headings []string
	deadline := time.After(60 * time.Second)
	for {
		select {
		case msg := <-m.progressCh:
			if done, ok := msg.(testCompleteMsg); ok {
				return done, headings
			}
			p := msg.(testProgressMsg)
			if p.completedTests > p.totalTests {
				t.Errorf("%s: %d of %d tests completed", p.testName, p.completedTests, p.totalTests)
			}
			if !slices.Contains(headings, p.testName) {
				headings = append(headings, p.testName)
			}
		case <-deadline:
			t.Fatal("the run did not finish")
		}
	}
}

// serverOnOnePort starts a server with TCP and UDP on the same port, as the
// defaults have it.
func serverOnOnePort(t *testing.T) *server.Server {
	t.Helper()
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		s := server.NewServer("127.0.0.1", port, 0, port, 0, false, false, "", "")
		if err := s.Start(); err != nil {
			continue
		}
		t.Cleanup(func() { _ = s.Stop() })
		return s
	}
	t.Fatal("no port is free for both TCP and UDP")
	return nil
}

// The port typed with the server address is the one to test, also after a
// start with --client on another port, and for UDP also when --tcp-port
// names the same port.
func TestTypedPortIsTested(t *testing.T) {
	s := serverOnOnePort(t)
	typed := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort()))

	t.Run("after a start with --client", func(t *testing.T) {
		m := NewModel(initConfig(t, map[string]any{"client": "127.0.0.1:1", "duration": 1, "one-way": true, "use-tcp-fast-open": false}))
		m.currentScreen = serverConfigScreen
		m = erase(t, m, m.serverAddr)
		m = typeText(t, m, typed)
		m.selected = map[int]struct{}{testMTU: {}, testTCP: {}}
		done, _ := runSelected(t, m)
		if done.err != nil || len(done.errors) > 0 || len(done.results) != 4 {
			t.Fatalf("%v, errors %v, %d results; want TCP small, medium and large and the MTU", done.err, done.errors, len(done.results))
		}
	})
	t.Run("with --tcp-port naming it", func(t *testing.T) {
		m := NewModel(initConfig(t, map[string]any{"client": typed, "tcp-port": s.GetTCPPort()}))
		m.selected = map[int]struct{}{testMTU: {}}
		done, _ := runSelected(t, m)
		if done.err != nil || len(done.errors) > 0 || len(done.results) != 1 {
			t.Fatalf("%v, errors %v, %d results; want the MTU over UDP port %d", done.err, done.errors, len(done.results), s.GetTCPPort())
		}
	})
}

// dnsServer answers for a host with an IPv4 and an IPv6 address, and
// counts the queries for each name.
type dnsServer struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	queries map[string]int
}

func startDNSServer(t *testing.T) *dnsServer {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &dnsServer{conn: conn, queries: map[string]int{}}
	served := make(chan struct{})
	go func() {
		defer close(served)
		s.serve()
	}()
	t.Cleanup(func() { conn.Close(); <-served })
	return s
}

func (s *dnsServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		s.mu.Lock()
		s.queries[q.Name.String()]++
		s.mu.Unlock()

		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: hdr.ID, Response: true, Authoritative: true},
			Questions: []dnsmessage.Question{q},
		}
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch q.Type {
		case dnsmessage.TypeA:
			msg.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
		case dnsmessage.TypeAAAA:
			msg.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}}}
		}
		out, err := msg.Pack()
		if err != nil {
			continue
		}
		_, _ = s.conn.WriteToUDP(out, addr)
	}
}

func (s *dnsServer) queriesFor(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries[name]
}

// The DNS test asks --dns-server-ip and not the server under test, so a
// server with two addresses gets one DNS result that belongs to neither.
func TestDNSRunsOnceForTwoAddresses(t *testing.T) {
	dns := startDNSServer(t)
	def := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dns.conn.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = def })

	m := NewModel(initConfig(t, map[string]any{
		"client": "dual.test.", "use-ipv6": true,
		"dns-server-ip": "127.0.0.1", "dns-server-port": dns.conn.LocalAddr().(*net.UDPAddr).Port,
		"dns-record-name": "record.test.", "dns-queries": 3, "dns-serial": 3, "dns-parallel": 0,
	}))
	if _, v4, v6, err := m.cfg.GetAddressesFor(m.serverAddr); err != nil || !v4.IsValid() || !v6.IsValid() {
		t.Fatalf("dual.test. resolves to %v and %v (%v), want both families", v4, v6, err)
	}
	m.selected = map[int]struct{}{testDNS: {}}
	done, headings := runSelected(t, m)
	if done.err != nil || len(done.errors) > 0 || len(done.results) != 1 {
		t.Fatalf("%v, errors %v, %d results; want one", done.err, done.errors, len(done.results))
	}
	if r := done.results[0]; r.Type != common.DNSTest || r.Address != "" {
		t.Errorf("%s result for server address %q; want a DNS result without one", r.Type, r.Address)
	}
	if got := dns.queriesFor("record.test."); got != 3 {
		t.Errorf("%d queries, want the 3 of one run", got)
	}
	if !slices.Equal(headings, []string{"DNS"}) {
		t.Errorf("progress headings %q", headings)
	}
}

// Remote mode asks for the server the API host is to test. Without that it
// tested localhost, which to the API host is itself.
func TestRemoteModeAsksForTheTarget(t *testing.T) {
	m := NewModel(initConfig(t, nil))
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyDown})
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	m = erase(t, m, m.inputBuffer)
	m = typeText(t, m, "http://api.example:5200")
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	m = typeText(t, m, "secret")
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})

	if view := m.View(); m.currentScreen != remoteConfigScreen || !strings.Contains(view, "Target Server: localhost:5201") || strings.Contains(view, "secret") {
		t.Fatalf("after the API key the screen must ask for the target server, starting from the current one:\n%s", view)
	}
	m = erase(t, m, m.inputBuffer)
	m = typeText(t, m, "192.0.2.10:6000")
	if view := m.View(); !strings.Contains(view, "Target Server: 192.0.2.10:6000") {
		t.Errorf("the typed target is not shown:\n%s", view)
	}
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.currentScreen != mainMenuScreen || m.apiEndpoint != "http://api.example:5200" || m.apiKey != "secret" || m.serverAddr != "192.0.2.10:6000" {
		t.Fatalf("screen %v, endpoint %q, key %q, target %q", m.currentScreen, m.apiEndpoint, m.apiKey, m.serverAddr)
	}

	// Configure Remote Settings starts from what is set, and an empty
	// target keeps it.
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.inputBuffer != "192.0.2.10:6000" {
		t.Errorf("the target starts from %q", m.inputBuffer)
	}
	m = erase(t, m, m.inputBuffer)
	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.currentScreen != mainMenuScreen || m.serverAddr != "192.0.2.10:6000" {
		t.Errorf("an empty target: screen %v, target %q", m.currentScreen, m.serverAddr)
	}
}

// Every remote request names the typed server, the port typed with it for
// TCP and UDP, and --one-way where the test has two directions.
func TestRemoteRequestsNameTargetPortAndOneWay(t *testing.T) {
	var mu sync.Mutex
	bodies := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		// The API reads '-' in a key as '_'.
		folded := map[string]any{}
		for k, v := range body {
			folded[strings.ReplaceAll(k, "-", "_")] = v
		}
		mu.Lock()
		bodies[strings.TrimPrefix(r.URL.Path, "/api/test/")] = folded
		mu.Unlock()
		_, _ = w.Write([]byte(`{"mtu":1500}`))
	}))
	defer srv.Close()

	for _, oneWay := range []bool{true, false} {
		m := NewModel(initConfig(t, map[string]any{"one-way": oneWay}))
		m.mode, m.apiEndpoint, m.serverAddr = remoteMode, srv.URL, "[2001:db8::10]:6000"
		for i := range numSelectableTests {
			m.selected[i] = struct{}{}
		}
		if done, _ := runSelected(t, m); done.err != nil || len(done.errors) > 0 {
			t.Fatalf("%v, errors %v", done.err, done.errors)
		}
		mu.Lock()
		for test, want := range map[string]map[string]any{
			"tcp":         {"server_tcp_port": 6000.0, "one_way": oneWay},
			"udp":         {"server_udp_port": 6000.0, "one_way": oneWay},
			"quic":        {"server_quic_port": 5202.0, "one_way": oneWay},
			"mp_quic":     {"server_mp_quic_port": 5203.0, "one_way": oneWay},
			"mtu":         {"server_port": 6000.0},
			"bufferbloat": {"server_tcp_port": 6000.0, "server_udp_port": 6000.0},
		} {
			want["server_addr"] = "2001:db8::10"
			for k, v := range want {
				if got := bodies[test][k]; got != v {
					t.Errorf("--one-way=%v: the %s request has %s = %v, want %v", oneWay, test, k, got, v)
				}
			}
		}
		mu.Unlock()
	}

	m := NewModel(initConfig(t, nil))
	m.mode, m.apiEndpoint, m.serverAddr = remoteMode, srv.URL, "192.0.2.10:port"
	m.selected = map[int]struct{}{testTCP: {}}
	if done, _ := runSelected(t, m); done.err == nil || !strings.Contains(done.err.Error(), "192.0.2.10:port") {
		t.Errorf("a target whose port is not a number: %v", done.err)
	}
}

// --one-way holds through the API and the test it runs: no download leg.
func TestRemoteOneWayRun(t *testing.T) {
	s := serverOnOnePort(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auth.NewAuthManager("test-key", "", 60, "")
	if err != nil {
		t.Fatal(err)
	}
	a := api.NewAPI(keys)
	served := make(chan error, 1)
	go func() { served <- a.StartHTTPServer(l) }()
	t.Cleanup(func() {
		_ = a.StopHTTPServer()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("the API server ended with %v", err)
		}
	})

	m := NewModel(initConfig(t, map[string]any{"duration": 1, "one-way": true, "udp-bandwidth": 1_000_000}))
	m.mode, m.apiEndpoint, m.apiKey = remoteMode, l.Addr().String(), "test-key"
	m.serverAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort()))
	m.selected = map[int]struct{}{testTCP: {}, testUDP: {}}
	done, _ := runSelected(t, m)
	if done.err != nil || len(done.errors) > 0 || len(done.results) != 2 {
		t.Fatalf("%v, errors %v, %d results; want TCP and UDP", done.err, done.errors, len(done.results))
	}
	for _, r := range done.results {
		if r.Download != nil || r.DownloadError != "" {
			t.Errorf("%s ran a download leg (%s) despite --one-way", r.Type, r.DownloadError)
		}
	}
}

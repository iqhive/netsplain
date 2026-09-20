package client

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// legacyProbeListener simulates a ready-only probe endpoint. It answers
// each first line with {"status":"ready"} and records the request.
type legacyProbeListener struct {
	ln       net.Listener
	accepted atomic.Int32
	mu       sync.Mutex
	lines    []string
}

func startLegacyProbeListener(t *testing.T) *legacyProbeListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	l := &legacyProbeListener{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			l.accepted.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				l.mu.Lock()
				l.lines = append(l.lines, line)
				l.mu.Unlock()
				_, _ = conn.Write([]byte("{\"status\":\"ready\"}\n"))
			}()
		}
	}()
	return l
}

func (l *legacyProbeListener) port() int { return l.ln.Addr().(*net.TCPAddr).Port }

func probeCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestProbeFastOpenNewServer(t *testing.T) {
	s, c := startLocalServer(t, "127.0.0.1", true)
	p := c.probeFastOpen(probeCtx(t), "127.0.0.1", s.GetTCPPort())
	if !p.Reachable || p.Error != "" {
		t.Fatalf("probe not reachable: %+v", p)
	}
	if p.Server == nil || p.LegacyServer {
		t.Fatalf("Server=%v LegacyServer=%v, want the server's readiness info", p.Server, p.LegacyServer)
	}
	if p.Server.ProtocolVersion < 1 {
		t.Fatalf("ProtocolVersion = %d", p.Server.ProtocolVersion)
	}
	if len(p.Connections) != 2 {
		t.Fatalf("%d probe connections, want 2", len(p.Connections))
	}
	if got := c.FastOpenProbeFor("127.0.0.1"); got != p {
		t.Fatalf("FastOpenProbeFor did not return the cached probe")
	}
	if again := c.probeFastOpen(probeCtx(t), "127.0.0.1", s.GetTCPPort()); again != p {
		t.Fatalf("second probe was not answered from the cache")
	}
	if isTCPFastOpenSupported() {
		if p.Connections[1].SYNData == nil {
			t.Fatalf("no kernel verdict on Linux: %+v", p.Connections[1])
		}
		if p.Usable != *p.Connections[1].SYNData {
			t.Fatalf("Usable=%v disagrees with the second connection's SYN data", p.Usable)
		}
	}
	summary, _ := DescribeFastOpenReadiness(p)
	if !strings.Contains(summary, "server ") || strings.Contains(summary, "older netsplain server") {
		t.Fatalf("readiness line %q does not describe a new server", summary)
	}
}

// A ready-only reply has no server-info. The probe marks that capability
// as unavailable and verifies that the request asked for it.
func TestProbeFastOpenLegacyServer(t *testing.T) {
	l := startLegacyProbeListener(t)
	c := NewClient("127.0.0.1", l.port(), 0, 0, 0, 53, "", false, false, false, false, true, nil)
	p := c.probeFastOpen(probeCtx(t), "127.0.0.1", l.port())
	if !p.Reachable || !p.LegacyServer || p.Server != nil {
		t.Fatalf("probe = %+v, want a reachable legacy server", p)
	}
	l.mu.Lock()
	lines := append([]string(nil), l.lines...)
	l.mu.Unlock()
	if len(lines) == 0 || !strings.Contains(lines[0], `"type":"probe"`) || !strings.Contains(lines[0], `"want-info":true`) {
		t.Fatalf("probe request lines %q", lines)
	}
	summary, _ := DescribeFastOpenReadiness(p)
	if !strings.Contains(summary, "older netsplain server") {
		t.Fatalf("readiness line %q does not name the older server", summary)
	}
}

// Concurrent callers for one address share a single probe.
func TestProbeFastOpenSingleFlight(t *testing.T) {
	l := startLegacyProbeListener(t)
	c := NewClient("127.0.0.1", l.port(), 0, 0, 0, 53, "", false, false, false, false, true, nil)
	var wg sync.WaitGroup
	probes := make([]*common.FastOpenProbe, 4)
	for i := range probes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			probes[i] = c.probeFastOpen(probeCtx(t), "127.0.0.1", l.port())
		}(i)
	}
	wg.Wait()
	for _, p := range probes[1:] {
		if p != probes[0] {
			t.Fatalf("callers got different probes")
		}
	}
	if n := l.accepted.Load(); n != 2 {
		t.Fatalf("%d connections accepted, want the one probe's 2", n)
	}
}

// A closed port gives an unreachable probe with the error.
func TestProbeFastOpenClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	c := NewClient("127.0.0.1", port, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	p := c.probeFastOpen(probeCtx(t), "127.0.0.1", port)
	if p.Reachable || p.Usable || p.Error == "" {
		t.Fatalf("probe = %+v, want unreachable with an error", p)
	}
	summary, _ := DescribeFastOpenReadiness(p)
	if !strings.Contains(summary, "server probe failed") {
		t.Fatalf("readiness line %q", summary)
	}
}

// With TFO disabled by configuration the readiness check opens no
// connection and is not cached as a probe.
func TestFastOpenReadinessDisabledDoesNoIO(t *testing.T) {
	l := startLegacyProbeListener(t)
	c := NewClient("127.0.0.1", l.port(), 0, 0, 0, 53, "", false, false, false, false, true, cfgUseTFOFalse{})
	p := c.FastOpenReadiness(probeCtx(t), "127.0.0.1")
	if p == nil || p.Usable || p.Error != fastOpenReadinessDisabled || len(p.Connections) != 0 {
		t.Fatalf("probe = %+v, want a disabled, unrun probe", p)
	}
	time.Sleep(50 * time.Millisecond)
	if n := l.accepted.Load(); n != 0 {
		t.Fatalf("%d connections opened while TFO is disabled", n)
	}
	if c.FastOpenProbeFor("127.0.0.1") != nil {
		t.Fatalf("disabled readiness was cached as a probe")
	}
	if summary, _ := DescribeFastOpenReadiness(p); summary != "disabled (--use-tcp-fast-open=false)" {
		t.Fatalf("readiness line %q", summary)
	}
}

func TestDescribeFastOpenReadiness(t *testing.T) {
	yes, no := true, false
	host := common.FastOpenHostInfo{Platform: "linux", Sysctl: 3, ClientEnabled: &yes, ServerEnabled: &yes, BlackholeTimeoutSec: 0}
	server := &common.ServerInfo{ProtocolVersion: 1, FastOpen: host, FastOpenTCPListener: true, FastOpenTLSListener: true, TLSPort: 5202}

	cases := []struct {
		name      string
		probe     *common.FastOpenProbe
		want      string
		wantWarns []string
	}{
		{
			name: "ready",
			probe: &common.FastOpenProbe{Reachable: true, ClientHost: host, Server: server, Connections: []common.FastOpenProbeConn{
				{SYNData: &no, FastOpenClientFail: common.FastOpenFailCookieUnavailable}, {SYNData: &yes},
			}},
			want: "client on (sysctl 3); server ready (protocol 1, sysctl 3, TFO on TCP+TLS listeners); cookie granted; SYN data accepted",
		},
		{
			name: "legacy, no cookie",
			probe: &common.FastOpenProbe{Reachable: true, LegacyServer: true, ClientHost: host, Connections: []common.FastOpenProbeConn{
				{SYNData: &no, FastOpenClientFail: common.FastOpenFailCookieUnavailable}, {SYNData: &no, FastOpenClientFail: common.FastOpenFailCookieUnavailable},
			}},
			want: "client on (sysctl 3); older netsplain server (no readiness info); no cookie granted; SYN data not used",
		},
		{
			name: "SYN data not acknowledged",
			probe: &common.FastOpenProbe{Reachable: true, LegacyServer: true, ClientHost: host, Connections: []common.FastOpenProbeConn{
				{SYNData: &no, FastOpenClientFail: common.FastOpenFailCookieUnavailable}, {SYNData: &no, FastOpenClientFail: common.FastOpenFailDataNotAcked},
			}},
			want: "client on (sysctl 3); older netsplain server (no readiness info); cookie granted; SYN data NOT acknowledged (dropped on the path?)",
		},
		{
			name: "host configuration",
			probe: &common.FastOpenProbe{Reachable: true,
				ClientHost: common.FastOpenHostInfo{Platform: "linux", Sysctl: 2, ClientEnabled: &no, ServerEnabled: &yes},
				Server:     &common.ServerInfo{ProtocolVersion: 1, FastOpen: common.FastOpenHostInfo{Platform: "linux", Sysctl: 1, ClientEnabled: &yes, ServerEnabled: &no}},
			},
			want:      "client OFF (sysctl 2); server NOT accepting TFO (protocol 1, sysctl 1, TFO not enabled on its listeners, no TLS listener); SYN data verdict unavailable on this platform",
			wantWarns: []string{"sysctl -w net.ipv4.tcp_fastopen=3", "on the server: sysctl -w net.ipv4.tcp_fastopen=3"},
		},
		{
			name:  "unsupported",
			probe: &common.FastOpenProbe{Error: fastOpenReadinessUnsupported, ClientHost: common.FastOpenHostInfo{Platform: "windows", Sysctl: -1}},
			want:  "unsupported on this platform (windows); TCP and TLS tests run without it",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, warns := DescribeFastOpenReadiness(tc.probe)
			if got != tc.want {
				t.Fatalf("summary\n got %q\nwant %q", got, tc.want)
			}
			if len(warns) != len(tc.wantWarns) {
				t.Fatalf("warnings %q, want %d", warns, len(tc.wantWarns))
			}
			for i, w := range tc.wantWarns {
				if !strings.Contains(warns[i], w) {
					t.Fatalf("warning %q does not contain %q", warns[i], w)
				}
			}
		})
	}
}

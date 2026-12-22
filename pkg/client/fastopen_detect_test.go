package client

import (
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func boolPtr(b bool) *bool { return &b }

// Synthetic kernel states exercise the detector without captured host data.
var (
	stalledTimeouts             = common.TCPKernelStats{BytesSent: 100000, BytesRetrans: 30000, TotalRTO: 5, SndCwnd: 2, SndSSThresh: 2, MinRTTUs: 20000, SYNData: true}
	stalledRetransmissions      = common.TCPKernelStats{BytesSent: 200000, BytesRetrans: 60000, TotalRTO: 3, SndCwnd: 2, SndSSThresh: 2, MinRTTUs: 40000, SYNData: true}
	healthyKernel               = common.TCPKernelStats{BytesSent: 1000000, SndCwnd: 128, SndSSThresh: 128, MinRTTUs: 20000}
	healthyMinorRetransmissions = common.TCPKernelStats{BytesSent: 1000000, BytesRetrans: 5000, SndCwnd: 64, SndSSThresh: 64, MinRTTUs: 40000}
)

func TestClassifyStreamStall(t *testing.T) {
	cases := []struct {
		name   string
		k      *common.TCPKernelStats
		want   bool
		reason string
	}{
		{"repeated timeouts", &stalledTimeouts, true, "rto-stall: 5 RTOs, 30% retransmitted, cwnd 2/ssthresh 2"},
		{"high retransmission share", &stalledRetransmissions, true, "rto-stall: 3 RTOs, 30% retransmitted, cwnd 2/ssthresh 2"},
		{"healthy", &healthyKernel, false, ""},
		{"minor retransmissions", &healthyMinorRetransmissions, false, ""},
		{"no kernel view", nil, false, ""},

		{"retransmit stall", &common.TCPKernelStats{BytesSent: 100000, BytesRetrans: 30000, TotalRTO: 2, SndCwnd: 10, SndSSThresh: 0x7fffffff}, true, "retransmit-stall: 30% retransmitted, 2 RTOs, cwnd 10"},

		{"one rto", &common.TCPKernelStats{BytesSent: 100000, BytesRetrans: 40000, TotalRTO: 1, SndCwnd: 2}, false, ""},

		{"stall on a kernel without RTO counts", withoutRTOCounts(stalledTimeouts), true, "retransmit-stall: 30% retransmitted, cwnd 2/ssthresh 2 (this kernel does not count RTOs)"},
		{"slower stall on a kernel without RTO counts", withoutRTOCounts(stalledRetransmissions), true, "retransmit-stall: 30% retransmitted, cwnd 2/ssthresh 2 (this kernel does not count RTOs)"},
		{"healthy on a kernel without RTO counts", withoutRTOCounts(healthyMinorRetransmissions), false, ""},
		{"initial slow start on a kernel without RTO counts", withoutRTOCounts(common.TCPKernelStats{BytesSent: 100000, BytesRetrans: 30000, SndCwnd: 4, SndSSThresh: 0x7fffffff}), false, ""},

		{"macOS stall", &common.TCPKernelStats{Source: "TCP_CONNECTION_INFO", NoRTOCounts: true, BytesSent: 100000, BytesRetrans: 30000, TotalRetrans: 21, SndMSS: 1448, SndCwnd: 2, SndSSThresh: 2}, true, "retransmit-stall: 30% retransmitted, cwnd 2/ssthresh 2 (this kernel does not count RTOs)"},
		{"macOS without an MSS to count the windows in", &common.TCPKernelStats{Source: "TCP_CONNECTION_INFO", NoRTOCounts: true, BytesSent: 100000, BytesRetrans: 30000}, false, ""},
		{"macOS sender with a small window before any loss", &common.TCPKernelStats{Source: "TCP_CONNECTION_INFO", NoRTOCounts: true, BytesSent: 3000, SndMSS: 1448, SndCwnd: 2, SndSSThresh: 0x7fffffff}, false, ""},
		{"FreeBSD cannot tell the retransmitted share", &common.TCPKernelStats{Source: "FreeBSD TCP_INFO", NoSYNData: true, NoRTOCounts: true, NoByteCounts: true, TotalRetrans: 500, SndMSS: 1448, SndCwnd: 2, SndSSThresh: 2}, false, ""},
	}
	for _, tc := range cases {
		d := &common.TCPStreamDiag{Kernel: tc.k}
		got, reason := classifyStreamStall(d)
		if got != tc.want || reason != tc.reason {
			t.Errorf("%s: got (%v, %q), want (%v, %q)", tc.name, got, reason, tc.want, tc.reason)
		}
	}
	if s, _ := classifyStreamStall(nil); s {
		t.Error("nil stream classified as stalled")
	}
}

// A stream from a kernel without byte counts is described without a
// retransmitted share or an RTO count rather than with zeros.
func TestDescribeStalledStreamUnknownCounts(t *testing.T) {
	d := common.TCPStreamDiag{UploadMbps: 0.5, Kernel: &common.TCPKernelStats{NoRTOCounts: true, NoByteCounts: true, SndCwnd: 2, SndSSThresh: 2}}
	if got, want := describeStalledStream(d), "stream 0 (tcp): 0.5 Mbps, cwnd 2/ssthresh 2"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// withoutRTOCounts is k as a kernel before Linux 6.7 reports it: no RTO
// counts at all.
func withoutRTOCounts(k common.TCPKernelStats) *common.TCPKernelStats {
	k.TotalRTO, k.TotalRTORecoveries, k.TotalRTOTimeMs = 0, 0, 0
	k.NoRTOCounts = true
	return &k
}

// tfoStream builds a stream fixture: SYN data acknowledged when tfo.
func tfoStream(i int, tfo bool, k common.TCPKernelStats, mbps float64) common.TCPStreamDiag {
	d := common.TCPStreamDiag{Stream: i, FastOpenAttempted: true, SYNData: boolPtr(tfo), Kernel: &k, UploadMbps: mbps}
	if !tfo {
		d.FastOpenAttempted = false
	}
	d.Stalled, d.StallReason = classifyStreamStall(&d)
	return d
}

func TestDetectFastOpenProblems(t *testing.T) {
	clientOn := common.FastOpenHostInfo{Platform: "linux", Sysctl: 3, ClientEnabled: boolPtr(true), ServerEnabled: boolPtr(true), BlackholeTimeoutSec: 0}
	baseline := common.HostCounters{OK: true, Time: time.Now()}
	ready := &common.ServerInfo{ProtocolVersion: 1, FastOpen: clientOn, FastOpenTCPListener: true}
	okConns := []common.FastOpenProbeConn{
		{SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailCookieUnavailable},
		{SYNData: boolPtr(true)},
	}
	probe := func(mut func(p *common.FastOpenProbe)) *common.FastOpenProbe {
		p := &common.FastOpenProbe{Reachable: true, Usable: true, Server: ready, ClientHost: clientOn, Counters: baseline, Connections: okConns}
		if mut != nil {
			mut(p)
		}
		return p
	}
	result := func(streams ...common.TCPStreamDiag) []common.TestResult {
		return []common.TestResult{{Type: common.TCPTest, TCPStreams: streams}}
	}
	stalled := tfoStream(0, true, stalledTimeouts, 0.5)
	stalled.EarlyResponse = true
	healthyTFO := tfoStream(1, true, healthyKernel, 412)
	healthyPlain := tfoStream(2, false, healthyKernel, 620)
	stalledPlain := tfoStream(3, false, stalledRetransmissions, 0.4)

	cases := []struct {
		name     string
		probe    *common.FastOpenProbe
		results  []common.TestResult
		counters common.HostCounters
		// host overrides this host's TFO sysctls (when Platform is set).
		host  common.FastOpenHostInfo
		want  []string // kinds, in order
		check func(t *testing.T, ps []common.DetectedProblem)
	}{
		{name: "healthy", probe: probe(nil), results: result(healthyTFO, healthyPlain)},
		{
			name: "client disabled",
			probe: probe(func(p *common.FastOpenProbe) {
				p.ClientHost = common.FastOpenHostInfo{Platform: "linux", Sysctl: 2, ClientEnabled: boolPtr(false), ServerEnabled: boolPtr(true)}
			}),
			want: []string{common.FastOpenProblemClientDisabled},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				p := ps[0]
				if p.Investigate || p.Severity != common.SeverityWarning || !strings.Contains(p.FixHint, "net.ipv4.tcp_fastopen=3") {
					t.Errorf("client-disabled: %+v", p)
				}
			},
		},
		{
			name: "server disabled",
			probe: probe(func(p *common.FastOpenProbe) {
				p.Server = &common.ServerInfo{FastOpen: common.FastOpenHostInfo{Platform: "linux", Sysctl: 1, ClientEnabled: boolPtr(true), ServerEnabled: boolPtr(false)}, FastOpenTCPListener: true}
				p.Connections = []common.FastOpenProbeConn{{SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailCookieUnavailable}, {SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailCookieUnavailable}}
			}),
			want: []string{common.FastOpenProblemServerDisabled},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				if p := ps[0]; p.Investigate || !strings.Contains(p.FixHint, "on the server: sysctl -w net.ipv4.tcp_fastopen=3") {
					t.Errorf("server-disabled: %+v", p)
				}
			},
		},
		{
			name: "server listener without TFO",
			probe: probe(func(p *common.FastOpenProbe) {
				p.Server = &common.ServerInfo{FastOpen: clientOn, FastOpenTCPListener: false}
			}),
			want: []string{common.FastOpenProblemServerDisabled},
		},
		{
			name: "cookie never granted by a legacy server",
			probe: probe(func(p *common.FastOpenProbe) {
				p.Server, p.LegacyServer, p.Usable = nil, true, false
				p.Connections = []common.FastOpenProbeConn{{SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailCookieUnavailable}, {SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailCookieUnavailable}}
			}),
			want: []string{common.FastOpenProblemCookieNeverGranted},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				p := ps[0]
				if !p.Investigate || p.Severity != common.SeverityWarning || !strings.Contains(strings.Join(p.Evidence, "\n"), "older netsplain") {
					t.Errorf("cookie-never-granted: %+v", p)
				}
			},
		},
		{
			name:  "syn data dropped (fail code)",
			probe: probe(nil),
			results: result(common.TCPStreamDiag{Stream: 0, FastOpenAttempted: true, SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailDataNotAcked, Kernel: &healthyKernel},
				healthyPlain),
			want: []string{common.FastOpenProblemSYNDataDropped},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				p := ps[0]
				if !p.Investigate || p.Severity != common.SeverityWarning || !strings.Contains(p.Evidence[0], "syn-data-not-acked") {
					t.Errorf("syn-data-dropped: %+v", p)
				}
			},
		},
		{
			name:     "syn data counter alone",
			probe:    probe(nil),
			results:  result(healthyTFO),
			counters: common.HostCounters{OK: true, Time: time.Now(), TFOActiveFail: 3},
		},
		{
			name:  "syn data dropped (fail code corroborated by the counter)",
			probe: probe(nil),
			results: result(common.TCPStreamDiag{Stream: 0, FastOpenAttempted: true, SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailSYNRetransmitted, Kernel: &healthyKernel},
				healthyPlain),
			counters: common.HostCounters{OK: true, Time: time.Now(), TFOActiveFail: 3},
			want:     []string{common.FastOpenProblemSYNDataDropped},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				if !strings.Contains(strings.Join(ps[0].Evidence, "\n"), "TCPFastOpenActiveFail +3") {
					t.Errorf("counter evidence: %v", ps[0].Evidence)
				}
			},
		},
		{
			name: "syn data dropped and the TFO probe unreachable",
			probe: probe(func(p *common.FastOpenProbe) {
				p.Reachable, p.Usable, p.Error, p.Server = false, false, "i/o timeout", nil
				p.Connections = []common.FastOpenProbeConn{{Error: "i/o timeout"}}
			}),
			results: result(common.TCPStreamDiag{Stream: 0, FastOpenAttempted: true, SYNData: boolPtr(false), FastOpenClientFail: common.FastOpenFailSYNRetransmitted, Kernel: &healthyKernel}),
			want:    []string{common.FastOpenProblemSYNDataDropped},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				if ps[0].Severity != common.SeverityCritical {
					t.Errorf("want critical, got %+v", ps[0])
				}
			},
		},
		{
			name:     "kernel blackhole",
			probe:    probe(nil),
			results:  result(healthyTFO),
			counters: common.HostCounters{OK: true, Time: time.Now(), TFOBlackhole: 1},
			want:     []string{common.FastOpenProblemKernelBlackhole},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				p := ps[0]
				if !p.Investigate || p.Severity != common.SeverityCritical || !strings.Contains(p.FixHint, "tcp_fastopen_blackhole_timeout_sec") {
					t.Errorf("kernel-blackhole: %+v", p)
				}
			},
		},
		{
			name:    "stall after the handshake",
			probe:   probe(nil),
			results: result(stalled, healthyTFO, healthyPlain),
			want:    []string{common.FastOpenProblemStall},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				p := ps[0]
				if !p.Investigate || p.Severity != common.SeverityCritical {
					t.Errorf("stall: %+v", p)
				}
				want := "stream 0 (tcp, request in SYN, early response): 0.5 Mbps, 30% retransmitted, 5 RTOs, cwnd 2/ssthresh 2"
				if len(p.Evidence) < 2 || p.Evidence[0] != want {
					t.Errorf("stall evidence %q, want first line %q", p.Evidence, want)
				}
				if !strings.Contains(p.Summary, "while plain streams did not") {
					t.Errorf("summary %q should name the plain control", p.Summary)
				}
				if !strings.Contains(p.Evidence[len(p.Evidence)-1], "1 of 2 TFO streams stalled; 0 of 1 plain") {
					t.Errorf("stall summary line %q", p.Evidence[len(p.Evidence)-1])
				}
			},
		},
		{
			name: "stall without plain streams", probe: probe(nil), results: result(stalled), want: []string{common.FastOpenProblemStall},
			check: func(t *testing.T, ps []common.DetectedProblem) {
				if s := ps[0].Summary; strings.Contains(s, "while plain streams did not") || !strings.Contains(s, "no plain streams ran for comparison") {
					t.Errorf("summary %q", s)
				}
			},
		},
		{name: "plain streams also stalled", probe: probe(nil), results: result(stalled, stalledPlain)},
		{
			name:  "stall recorded without classification",
			probe: probe(nil),
			results: result(func() common.TCPStreamDiag {
				d := stalled
				d.Stalled, d.StallReason = false, ""
				return d
			}()),
			want: []string{common.FastOpenProblemStall},
		},
		{
			name:    "no TCP test ran",
			results: []common.TestResult{{Type: common.UDPTest}},
			host:    common.FastOpenHostInfo{Platform: "linux", Sysctl: 2, ClientEnabled: boolPtr(false), ServerEnabled: boolPtr(true)},
		},
		{
			name:    "client disabled without a probe",
			results: result(healthyPlain),
			host:    common.FastOpenHostInfo{Platform: "linux", Sysctl: 2, ClientEnabled: boolPtr(false), ServerEnabled: boolPtr(true)},
			want:    []string{common.FastOpenProblemClientDisabled},
		},
		{
			name: "unreachable server",
			probe: probe(func(p *common.FastOpenProbe) {
				p.Reachable, p.Usable, p.Error = false, false, "connection refused"
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counters := tc.counters
			if !counters.OK {
				counters = baseline
			}
			in := &investigationInput{Address: "203.0.113.5", Probe: tc.probe, Results: tc.results}
			host := clientOn
			if tc.host.Platform != "" {
				host = tc.host
			}
			ps := detectFastOpenProblemsFrom(in, func() common.HostCounters { return counters }, func() common.FastOpenHostInfo { return host })
			var kinds []string
			for _, p := range ps {
				kinds = append(kinds, p.Kind)
				if p.Summary == "" || strings.Contains(p.Summary, "\n") {
					t.Errorf("%s: summary must be one line: %q", p.Kind, p.Summary)
				}
			}
			if strings.Join(kinds, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("kinds %v, want %v", kinds, tc.want)
			}
			if tc.check != nil {
				tc.check(t, ps)
			}
		})
	}
}

// TestDetectFastOpenProblemsGates: nothing is reported when the client was
// told not to use TFO.
func TestDetectFastOpenProblemsGates(t *testing.T) {
	c := NewClient("203.0.113.5", 1, 2, 3, 4, 53, "", false, false, false, false, false, fastOpenOffConfig{})
	in := &investigationInput{Address: "203.0.113.5", Results: []common.TestResult{{TCPStreams: []common.TCPStreamDiag{tfoStream(0, true, stalledTimeouts, 0.5)}}}}
	if ps := detectFastOpenProblems(c, in); len(ps) != 0 {
		t.Fatalf("TFO disabled by config still reported %v", ps)
	}
}

type fastOpenOffConfig struct{}

func (fastOpenOffConfig) RequestUseTCPFastOpen() bool { return false }

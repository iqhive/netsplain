package common

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// tfoSYNOptions builds representative SYN options: MSS, SACK permitted,
// timestamps, NOP, window scale, an eight-byte TFO cookie and padding.
func tfoSYNOptions() []byte {
	opts := []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 10}
	opts = append(opts, 34, 10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 1, 1)
	return opts
}

func tcpSYN(srcPort, dstPort uint16, opts []byte, payload int) []byte {
	h := make([]byte, 20+len(opts))
	binary.BigEndian.PutUint16(h[0:2], srcPort)
	binary.BigEndian.PutUint16(h[2:4], dstPort)
	binary.BigEndian.PutUint32(h[4:8], 0x01020304)
	h[12] = byte((20+len(opts))/4) << 4
	h[13] = 0x02
	binary.BigEndian.PutUint16(h[14:16], 64240)
	copy(h[20:], opts)
	return append(h, make([]byte, payload)...)
}

func TestParseTCPOptionsTFOSYN(t *testing.T) {
	o := ParseTCPOptions(tfoSYNOptions())
	if o.MSS != 1460 || o.WScale != 10 || !o.SACKPermitted || !o.Timestamps {
		t.Fatalf("basic options wrong: %+v", o)
	}
	if !o.FastOpen || o.FastOpenCookieLen != 8 || o.FastOpenExperimental {
		t.Fatalf("TFO option wrong: %+v", o)
	}
	if want := "MSS1460,SACKOK,TS,NOP,WS10,TFO:8,NOP,NOP"; o.Summary != want {
		t.Fatalf("summary %q, want %q", o.Summary, want)
	}
}

func TestParseTCPOptionsCookieRequestExperimentalAndMalformed(t *testing.T) {
	if o := ParseTCPOptions([]byte{34, 2}); !o.FastOpen || o.FastOpenCookieLen != 0 {
		t.Fatalf("cookie request not recognised: %+v", o)
	}
	if o := ParseTCPOptions([]byte{254, 4, 0xF9, 0x89}); !o.FastOpen || !o.FastOpenExperimental {
		t.Fatalf("experimental TFO not recognised: %+v", o)
	}
	if o := ParseTCPOptions([]byte{2, 4, 5}); !o.Malformed {
		t.Fatalf("truncated option not flagged: %+v", o)
	}
	if o := ParseTCPOptions(nil); o.WScale != -1 || o.Summary != "" {
		t.Fatalf("empty options: %+v", o)
	}
}

func TestParseTCPHeaderQuotes(t *testing.T) {
	seg := tcpSYN(41001, 5201, tfoSYNOptions(), 17)
	h, err := ParseTCPHeader(seg)
	if err != nil {
		t.Fatal(err)
	}
	if h.SrcPort != 41001 || h.DstPort != 5201 || h.Flags != 0x02 || h.HeaderLen != 52 || h.PayloadLen != 17 {
		t.Fatalf("full quote: %+v", h)
	}
	if h.Options == nil || !h.Options.FastOpen {
		t.Fatalf("full quote lost TFO option: %+v", h.Options)
	}

	h, err = ParseTCPHeader(seg[:8])
	if err != nil || h.SrcPort != 41001 || h.Options != nil || h.PayloadLen != -1 || h.HeaderLen != 0 {
		t.Fatalf("8-byte quote: %+v err=%v", h, err)
	}
	if _, err := ParseTCPHeader(seg[:7]); err == nil {
		t.Fatal("7 bytes must fail")
	}
	bad := tcpSYN(1, 2, nil, 0)
	bad[12] = 4 << 4
	if _, err := ParseTCPHeader(bad); err == nil {
		t.Fatal("data offset below 20 must fail")
	}
}

func TestParseSavedSYNIPv4(t *testing.T) {
	tcp := tcpSYN(40000, 5201, tfoSYNOptions(), 0)
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[1] = 0x2e<<2 | 0x01
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(tcp)+17))
	ip[8] = 59
	ip[9] = 6
	s, err := ParseSavedSYN(append(ip, tcp...))
	if err != nil {
		t.Fatal(err)
	}
	if s.Family != 4 || s.TTL != 59 || s.InitialTTLGuess != 64 || s.HopsGuess != 5 {
		t.Fatalf("ttl fields: %+v", s)
	}
	if s.DSCP != 0x2e || s.ECN != 1 || s.SrcPort != 40000 || s.PayloadLen != 17 {
		t.Fatalf("fields: %+v", s)
	}
	if s.Options == nil || s.Options.FastOpenCookieLen != 8 {
		t.Fatalf("options: %+v", s.Options)
	}
}

func TestParseSavedSYNIPv6AndRejects(t *testing.T) {
	tcp := tcpSYN(40000, 5201, []byte{2, 4, 0x05, 0xa0}, 0)
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(tcp)+100))
	ip[6] = 6
	ip[7] = 250
	s, err := ParseSavedSYN(append(ip, tcp...))
	if err != nil {
		t.Fatal(err)
	}
	if s.Family != 6 || s.TTL != 250 || s.InitialTTLGuess != 255 || s.PayloadLen != 100 || s.Options.MSS != 1440 {
		t.Fatalf("ipv6: %+v", s)
	}
	ip[6] = 0
	if _, err := ParseSavedSYN(append(ip, tcp...)); err == nil {
		t.Fatal("extension headers must be rejected")
	}
	if _, err := ParseSavedSYN([]byte{0x45}); err == nil {
		t.Fatal("short input must be rejected")
	}
	udp := make([]byte, 40)
	udp[0], udp[9] = 0x45, 17
	if _, err := ParseSavedSYN(udp); err == nil {
		t.Fatal("non-TCP must be rejected")
	}
}

func TestWilsonIntervalMatchesTrialReport(t *testing.T) {
	cases := []struct {
		k, n   int
		lo, hi float64
	}{
		{30, 60, 0.377, 0.623},
		{0, 30, 0, 0.114},
		{10, 10, 0.722, 1},
	}
	for _, c := range cases {
		lo, hi := WilsonInterval(c.k, c.n, z95)
		if math.Abs(lo-c.lo) > 0.0015 || math.Abs(hi-c.hi) > 0.0015 {
			t.Errorf("Wilson(%d/%d) = [%.4f, %.4f], want [%.3f, %.3f]", c.k, c.n, lo, hi, c.lo, c.hi)
		}
	}
	if lo, hi := WilsonInterval(0, 0, z95); lo != 0 || hi != 1 {
		t.Errorf("n=0 should be [0,1], got [%v,%v]", lo, hi)
	}
	r := NewRateEstimate(TFOArmEarly, "", 30, 60)
	if math.Abs(r.Rate-0.5) > 0.001 || r.Lower >= r.Rate || r.Upper <= r.Rate {
		t.Errorf("rate estimate: %+v", r)
	}
}

func TestFisherExactOneSided(t *testing.T) {
	if p := FisherExactOneSided(4, 12, 0, 6); p < 0.05 || p > 0.2 {
		t.Errorf("4/12 vs 0/6: p=%.4f, want ~0.16", p)
	}
	if p := FisherExactOneSided(30, 60, 0, 30); p > 1e-6 {
		t.Errorf("30/60 vs 0/30: p=%.3g, want tiny", p)
	}
	if p := FisherExactOneSided(0, 10, 5, 10); math.Abs(p-1) > 1e-9 {
		t.Errorf("A failing less must give p=1, got %v", p)
	}
	if p := FisherExactOneSided(1, 0, 0, 5); p != 1 {
		t.Errorf("invalid table must give 1, got %v", p)
	}
}

const sampleSNMP = `Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests
Ip: 1 64 224634183 3 4 6096 0 0 135901203 100
Icmp: InMsgs InErrors
Icmp: 10 0
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 10 20 0 0 1 112165382 90000 881 2 5 1122
`

const sampleNetstat = `TcpExt: SyncookiesSent TCPTimeouts TCPFastOpenActive TCPFastOpenActiveFail TCPFastOpenPassive TCPFastOpenPassiveFail TCPFastOpenListenOverflow TCPFastOpenCookieReqd TCPFastOpenBlackhole TCPSynRetrans
TcpExt: 0 215 30 2 91 0 0 4 1 7
IpExt: InNoRoutes
IpExt: 0
`

func TestHostCountersFromProc(t *testing.T) {
	at := time.Unix(1000, 0)
	h := hostCountersFromProc(sampleSNMP, sampleNetstat, at)
	if !h.OK || h.IPInReceives != 224634183 || h.IPInDelivers != 135901203 || h.IPForwDatagrams != 6096 {
		t.Fatalf("ip counters: %+v", h)
	}
	if h.TCPInSegs != 112165382 || h.TCPInCsumErrors != 1122 || h.TCPRetransSegs != 881 {
		t.Fatalf("tcp counters: %+v", h)
	}
	if h.TFOPassive != 91 || h.TFOActiveFail != 2 || h.TFOBlackhole != 1 || h.TCPTimeouts != 215 || h.TCPSynRetrans != 7 {
		t.Fatalf("tcpext counters: %+v", h)
	}
	later := h
	later.Time = at.Add(2 * time.Second)
	later.IPInReceives += 18
	later.IPInDelivers += 17
	d := later.Since(h)
	if d == nil || d.IntervalMs != 2000 || d.IPInReceives != 18 || d.HostDroppedPackets() != 1 {
		t.Fatalf("delta: %+v", d)
	}
	if (HostCounters{}).Since(h) != nil {
		t.Fatal("delta from an unavailable snapshot must be nil")
	}
	if empty := hostCountersFromProc("", "", at); empty.OK {
		t.Fatal("no counters parsed must report OK=false")
	}
}

func TestFastOpenHostInfoFromSysctl(t *testing.T) {
	h := fastOpenHostInfoFromSysctl("linux", "6.8.0", 1, 0)
	if h.ClientEnabled == nil || !*h.ClientEnabled || h.ServerEnabled == nil || *h.ServerEnabled {
		t.Fatalf("sysctl 1: %+v", h)
	}
	if hint := h.ServerFixHint(); !strings.Contains(hint, "net.ipv4.tcp_fastopen=3") {
		t.Fatalf("server hint: %q", hint)
	}
	if h.ClientFixHint() != "" {
		t.Fatal("client enabled must not produce a hint")
	}
	unknown := fastOpenHostInfoFromSysctl("linux", "", -1, -1)
	if unknown.ClientEnabled != nil || unknown.ServerFixHint() != "" {
		t.Fatalf("unknown sysctl: %+v", unknown)
	}
}

func TestParseInvestigateMode(t *testing.T) {
	for in, want := range map[string]InvestigateMode{
		"": InvestigateOff, "off": InvestigateOff, "AUTO": InvestigateAuto, "all": InvestigateAll, "true": InvestigateAll,
	} {
		got, err := ParseInvestigateMode(in)
		if err != nil || got != want {
			t.Errorf("ParseInvestigateMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseInvestigateMode("sometimes"); err == nil {
		t.Error("unknown mode must fail")
	}
}

type investigateConfig struct {
	fakeRequestConfig
	investigate bool
	tfo         bool
}

func (c investigateConfig) RequestInvestigate() bool    { return c.investigate }
func (c investigateConfig) RequestUseTCPFastOpen() bool { return c.tfo }

func TestConfigToTestRequestInvestigateAndNoFastOpen(t *testing.T) {
	tr := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, nil)
	if tr.Investigate != InvestigateOff || tr.NoFastOpen {
		t.Fatalf("no config: investigate=%q noFastOpen=%v", tr.Investigate, tr.NoFastOpen)
	}
	tr = ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, investigateConfig{tfo: true})
	if tr.Investigate != InvestigateAuto || tr.NoFastOpen {
		t.Fatalf("default config: investigate=%q noFastOpen=%v", tr.Investigate, tr.NoFastOpen)
	}
	tr = ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, investigateConfig{investigate: true})
	if tr.Investigate != InvestigateAll || !tr.NoFastOpen {
		t.Fatalf("--investigate --use-tcp-fast-open=false: investigate=%q noFastOpen=%v", tr.Investigate, tr.NoFastOpen)
	}

	if !tr.WithTCPParams(TCPTestParams{Size: LargeTest}).NoFastOpen {
		t.Fatal("WithTCPParams re-enabled TFO over the config")
	}
	tr = ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, nil)
	if !tr.WithTCPParams(TCPTestParams{Size: LargeTest, NoFastOpen: true}).NoFastOpen {
		t.Fatal("params NoFastOpen ignored")
	}
}

func TestDiagnosticsWireCompatibility(t *testing.T) {
	// A ready-only probe reply decodes with no ServerInfo.
	var reply ProbeReply
	if err := json.Unmarshal([]byte(`{"status":"ready"}`), &reply); err != nil || reply.Status != "ready" || reply.ServerInfo != nil {
		t.Fatalf("legacy reply: %+v %v", reply, err)
	}

	b, _ := json.Marshal(ProbeRequest{Type: ProbeTest})
	if string(b) != `{"type":"probe"}` {
		t.Fatalf("legacy probe request changed: %s", b)
	}

	b, _ = json.Marshal(TestResult{Type: TCPTest})
	for _, k := range []string{"tcp_streams", "server_conn", "investigation", "fast_open_streams"} {
		if strings.Contains(string(b), k) {
			t.Errorf("empty result serialised %q", k)
		}
	}
}

func TestServerConnOverIPv4(t *testing.T) {
	for _, tt := range []struct {
		info ServerConnInfo
		want bool
	}{
		{ServerConnInfo{ClientAddr: "192.0.2.1:40000"}, true},
		{ServerConnInfo{ClientAddr: "[::ffff:192.0.2.1]:40000"}, true},
		{ServerConnInfo{ClientAddr: "192.0.2.1"}, true},
		{ServerConnInfo{ClientAddr: "[2001:db8::1]:40000"}, false},
		{ServerConnInfo{ClientAddr: "[fe80::1%eth0]:40000"}, false},
		{ServerConnInfo{}, false},
		// The SYN as it arrived decides.
		{ServerConnInfo{ClientAddr: "[2001:db8::1]:40000", SYN: &SYNInfo{Family: 4}}, true},
		{ServerConnInfo{ClientAddr: "192.0.2.1:40000", SYN: &SYNInfo{Family: 6}}, false},
		{ServerConnInfo{ClientAddr: "192.0.2.1:40000", SYN: &SYNInfo{}}, true},
	} {
		if got := tt.info.OverIPv4(); got != tt.want {
			t.Errorf("client %q, SYN %+v: OverIPv4 = %v, want %v", tt.info.ClientAddr, tt.info.SYN, got, tt.want)
		}
	}
}

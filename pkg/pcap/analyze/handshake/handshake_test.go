package handshake

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

var (
	client  = netip.MustParseAddrPort("192.0.2.5:51234")
	server  = netip.MustParseAddrPort("203.0.113.50:5201")
	nated   = netip.MustParseAddrPort("203.0.113.9:40000")
	client6 = netip.MustParseAddrPort("[2001:db8::5]:51234")
	server6 = netip.MustParseAddrPort("[2001:db8::50]:5201")
)

// port is ap with its port moved up by i, for several connections from
// one client.
func port(ap netip.AddrPort, i int) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr(), ap.Port()+uint16(i))
}

// handshakeRTT runs a handshake whose client ACK leaves rtt after the SYN.
func handshakeRTT(c *analyzetest.Capture, conn *analyzetest.TCPConn, rtt time.Duration, o ...analyzetest.SegOption) {
	conn.SYN(0)
	c.Advance(rtt - 200*time.Microsecond)
	conn.SYNACK(false, o...)
	conn.ACK(true)
}

func analyzeCapture(t *testing.T, c *analyzetest.Capture, opts analyze.Options) (*common.PCAPAnalysis, detail) {
	t.Helper()
	rep := analyzetest.Run(t, c, opts, Factory)
	var d detail
	analyzetest.Detail(t, rep, Name, &d)
	return rep, d
}

func wantKinds(t *testing.T, rep *common.PCAPAnalysis, want ...string) {
	t.Helper()
	got := analyzetest.Kinds(rep)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		var lines []string
		for _, f := range rep.Findings {
			lines = append(lines, string(f.Severity)+" "+f.Kind+": "+f.Summary)
		}
		t.Fatalf("finding kinds %v, want %v\n%s", got, want, strings.Join(lines, "\n"))
	}
}

func finding(t *testing.T, rep *common.PCAPAnalysis, kind string) *common.PCAPFinding {
	t.Helper()
	f := analyzetest.Finding(rep, kind)
	if f == nil {
		t.Fatalf("no %s finding in %v", kind, analyzetest.Kinds(rep))
	}
	return f
}

func contains(t *testing.T, what, s, sub string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Fatalf("%s %q does not contain %q", what, s, sub)
	}
}

func hasEvidence(t *testing.T, f *common.PCAPFinding, sub string) {
	t.Helper()
	for _, e := range f.Evidence {
		if strings.Contains(e, sub) {
			return
		}
	}
	t.Fatalf("%s evidence %q has no line containing %q", f.Kind, f.Evidence, sub)
}

// stripOption removes an option kind from a segment, as a box on the path
// would.
func stripOption(kind layers.TCPOptionKind) analyzetest.SegOption {
	return func(s *analyzetest.Segment) {
		s.TCP.Options = slices.DeleteFunc(slices.Clone(s.TCP.Options), func(o layers.TCPOption) bool { return o.OptionType == kind })
	}
}

// Clean handshakes give no findings and a complete detail; a connection
// already running when the capture started has no handshake and is
// ignored. The VLAN-tagged capture reads the same.
func TestCleanHandshakes(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []analyzetest.Option
	}{
		{"ethernet", nil},
		{"vlan", []analyzetest.Option{analyzetest.WithVLAN(100)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t, tc.opts...)
			mid := analyzetest.NewTCP(c, c, port(client, 100), server, analyzetest.ServerTTL(52))
			mid.Data(false, 1448)
			mid.ACK(true)
			for i := range 3 {
				conn := analyzetest.NewTCP(c, c, port(client, i), server, analyzetest.ServerTTL(52))
				handshakeRTT(c, conn, 20*time.Millisecond)
				conn.Data(true, 1448)
				conn.ACK(false)
				conn.FIN(true)
				conn.FIN(false)
			}
			rep, d := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep)
			if len(d.Servers) != 1 || len(d.Connections) != 3 {
				t.Fatalf("detail: %d servers, %d connections", len(d.Servers), len(d.Connections))
			}
			s := d.Servers[0]
			if s.Server != server.String() || s.ClientSide != "local" || s.Attempts != 3 || s.Completed != 3 || s.SYNRetransmitted != 0 {
				t.Fatalf("server detail %+v", s)
			}
			if s.HandshakeRTTMs == nil || s.HandshakeRTTMs.P50 != 20 {
				t.Fatalf("handshake RTT %+v, want 20 ms", s.HandshakeRTTMs)
			}
			if s.MSSSent[1460] != 3 || s.MSSReceived[1460] != 3 || s.WScaleReceived[7] != 3 {
				t.Fatalf("MSS %v / %v, wscale %v", s.MSSSent, s.MSSReceived, s.WScaleReceived)
			}
			for _, o := range []string{optSACK, optWScale, optTimestamps} {
				if oc := s.Options[o]; oc.Offered != 3 || oc.Answered != 3 {
					t.Fatalf("option %s: %+v", o, oc)
				}
			}
			for _, cd := range d.Connections {
				if cd.Outcome != outcomeCompleted || cd.SYNs != 1 || cd.SYNOptions != "MSS1460,SACKOK,TS,NOP,WS7" {
					t.Fatalf("connection %+v", cd)
				}
			}
			want := "3 connection attempts to 1 server: 3 completed, 0 with a SYN retransmission, 0 unanswered; handshake RTT 20 ms median"
			if got := rep.Analyzers[0].Summary; got != want {
				t.Fatalf("summary %q, want %q", got, want)
			}
		})
	}
}

// A retransmitted SYN is a warning from two connections or 5% of the
// attempts, and its evidence depends on which end captured: at the client
// no SYN-ACK came back in time; at the server, a SYN it did not answer was
// dropped by its own stack.
func TestSYNRetransmitted(t *testing.T) {
	for _, tc := range []struct {
		name        string
		retx, clean int
		serverSide  bool
		sev         common.Severity
		evidence    string
		fix         string
	}{
		{name: "one of one", retx: 1, sev: common.SeverityWarning,
			evidence: "no SYN-ACK reached this host before the retransmission: the SYN was lost on the way to 203.0.113.50:5201 or the SYN-ACK on the way back"},
		{name: "one of thirty", retx: 1, clean: 29, sev: common.SeverityInfo, evidence: "no SYN-ACK reached this host"},
		{name: "two of fifty", retx: 2, clean: 48, sev: common.SeverityWarning, evidence: "no SYN-ACK reached this host"},
		{name: "server side", retx: 1, serverSide: true, sev: common.SeverityWarning,
			evidence: "this host did not answer the first SYN on 1 of them: its own stack dropped it", fix: "listen backlog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			cl, ttl := client, []analyzetest.ConnOption{analyzetest.ServerTTL(52)}
			if tc.serverSide {
				cl, ttl = nated, []analyzetest.ConnOption{analyzetest.ClientTTL(52)}
			}
			for i := range tc.retx + tc.clean {
				conn := analyzetest.NewTCP(c, c, port(cl, i), server, ttl...)
				conn.SYN(0)
				if i < tc.retx {
					c.Advance(time.Second)
					conn.SYN(0)
				}
				conn.SYNACK(false)
				conn.ACK(true)
				conn.Data(true, 1448)
				conn.ACK(false)
			}
			rep, d := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, "syn-retransmitted")
			f := finding(t, rep, "syn-retransmitted")
			if f.Severity != tc.sev {
				t.Fatalf("severity %s, want %s", f.Severity, tc.sev)
			}
			srv := "203.0.113.50:5201"
			if tc.serverSide {
				srv = "this host's port 5201"
			}
			m := tc.retx + tc.clean
			want := strings.Join([]string{strconv.Itoa(tc.retx), "of", strconv.Itoa(m), "connection attempts to", srv,
				"needed a SYN retransmission (each costs at least 1 s): the SYN or the SYN-ACK was lost"}, " ")
			if f.Summary != want {
				t.Fatalf("summary %q, want %q", f.Summary, want)
			}
			hasEvidence(t, f, tc.evidence)
			if tc.fix != "" {
				contains(t, "fix", f.FixHint, tc.fix)
			}
			if d.Servers[0].SYNRetransmitted != tc.retx || d.Connections[0].SYNs != 2 {
				t.Fatalf("detail: %d retransmitted, first connection %+v", d.Servers[0].SYNRetransmitted, d.Connections[0])
			}
		})
	}
}

// A server that resends its SYN-ACK did not get the handshake ACK. At the
// server, an ACK that arrived before the resend means the accept queue was
// full; at the client, an ACK this host sent was lost on the way.
func TestSYNACKRetransmitted(t *testing.T) {
	for _, tc := range []struct {
		name       string
		serverSide bool
		summary    string
		evidence   string
	}{
		{name: "client side", summary: "203.0.113.50:5201 sent its SYN-ACK more than once on 1 connection: this host's handshake ACK did not reach it",
			evidence: "this host acknowledged the first SYN-ACK: the ACK was lost on the way to 203.0.113.50:5201"},
		{name: "server side", serverSide: true, summary: "This host sent its SYN-ACK more than once on 1 connection to port 5201",
			evidence: "the client's ACK reached this host before it resent the SYN-ACK: the accept queue was full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			cl, ttl := client, analyzetest.ServerTTL(52)
			if tc.serverSide {
				cl, ttl = nated, analyzetest.ClientTTL(52)
			}
			conn := analyzetest.NewTCP(c, c, cl, server, ttl)
			conn.SYN(0)
			conn.SYNACK(false)
			conn.ACK(true)
			c.Advance(time.Second)
			conn.SYNACK(false)
			conn.ACK(true)
			rep, _ := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, "synack-retransmitted")
			f := finding(t, rep, "synack-retransmitted")
			contains(t, "summary", f.Summary, tc.summary)
			hasEvidence(t, f, tc.evidence)
			if f.Severity != common.SeverityWarning {
				t.Fatalf("severity %s", f.Severity)
			}
		})
	}
}

// Attempts nobody answered: critical when no attempt to that server port
// got an answer, a warning when others did. An attempt cut off by the end
// of the capture after its only SYN is not called unanswered.
func TestSYNUnanswered(t *testing.T) {
	local := analyze.Options{LocalAddrs: []netip.Addr{client.Addr()}}
	t.Run("all", func(t *testing.T) {
		c := analyzetest.New(t)
		for i := range 3 {
			conn := analyzetest.NewTCP(c, c, port(client, i), server)
			conn.SYN(0)
			c.Advance(time.Second)
			conn.SYN(0)
		}
		rep, d := analyzeCapture(t, c, local)
		f := finding(t, rep, "syn-unanswered")
		if f.Severity != common.SeverityCritical {
			t.Fatalf("severity %s", f.Severity)
		}
		want := "3 connection attempts to 203.0.113.50:5201 got no answer at all (6 SYNs): a firewall drops them or nothing listens on port 5201"
		if f.Summary != want {
			t.Fatalf("summary %q, want %q", f.Summary, want)
		}
		hasEvidence(t, f, "a capture at 203.0.113.50:5201 shows whether the SYNs arrive")
		if d.Servers[0].Unanswered != 3 || d.Connections[0].Outcome != outcomeUnanswered {
			t.Fatalf("detail %+v", d.Servers[0])
		}
	})
	t.Run("some", func(t *testing.T) {
		c := analyzetest.New(t)
		ok := analyzetest.NewTCP(c, c, port(client, 9), server, analyzetest.ServerTTL(52))
		ok.Handshake()
		lost := analyzetest.NewTCP(c, c, client, server)
		lost.SYN(0)
		c.Advance(3 * time.Second)
		ok.Data(true, 100)

		late := analyzetest.NewTCP(c, c, port(client, 1), server)
		late.SYN(0)
		rep, d := analyzeCapture(t, c, analyze.Options{})
		f := finding(t, rep, "syn-unanswered")
		if f.Severity != common.SeverityWarning || f.Counts["connections"] != 1 {
			t.Fatalf("%s %v: %s", f.Severity, f.Counts, f.Summary)
		}
		if d.Servers[0].Unanswered != 1 || d.Connections[1].Outcome != outcomeCaptureEnded {
			t.Fatalf("detail %+v %+v", d.Servers[0], d.Connections)
		}
	})
}

func TestSYNRefused(t *testing.T) {
	c := analyzetest.New(t)
	conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52))
	conn.SYN(0)
	conn.RST(false)
	ok := analyzetest.NewTCP(c, c, port(client, 1), server, analyzetest.ServerTTL(52))
	ok.Handshake()
	rep, d := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep, "syn-refused")
	f := finding(t, rep, "syn-refused")
	want := "203.0.113.50:5201 refused 1 connection with a reset: nothing listens on port 5201, or a firewall rejects them"
	if f.Summary != want || f.Severity != common.SeverityWarning {
		t.Fatalf("%s %q, want %q", f.Severity, f.Summary, want)
	}
	if d.Servers[0].Refused != 1 || d.Connections[0].Outcome != outcomeRefused {
		t.Fatalf("detail %+v", d.Servers[0])
	}
}

// ackSYNData makes a SYN-ACK acknowledge n bytes of SYN data.
func ackSYNData(conn *analyzetest.TCPConn, n uint32) analyzetest.SegOption {
	return func(s *analyzetest.Segment) { s.TCP.Ack = conn.ISN(true) + 1 + n }
}

// TCP Fast Open: cookie requests and grants, SYN data acknowledged fully
// (the 1420 bytes Linux puts in the SYN of a 1495-byte first write, also
// across the sequence-number wrap), not at all or in part, and data SYNs
// lost on the path while plain SYNs get through.
func TestFastOpen(t *testing.T) {
	type tfo = tfoDetail
	for _, tc := range []struct {
		name    string
		build   func(c *analyzetest.Capture)
		kinds   []string
		tfo     tfo
		summary string
	}{
		{name: "cookie granted", build: func(c *analyzetest.Capture) {
			conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52))
			conn.SYN(0, analyzetest.TFOCookie(0))
			conn.SYNACK(false, analyzetest.TFOCookie(8))
			conn.ACK(true)
		}, tfo: tfo{CookieRequests: 1, CookiesGranted: 1}},
		{name: "cookie not granted", build: func(c *analyzetest.Capture) {
			conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52))
			conn.SYN(0, analyzetest.TFOCookie(0))
			conn.SYNACK(false)
			conn.ACK(true)
		}, kinds: []string{"tfo-cookie-not-granted"}, tfo: tfo{CookieRequests: 1},
			summary: "1 SYN asked 203.0.113.50:5201 for a TCP Fast Open cookie and no SYN-ACK carried one: TFO is off on the server, or a box on the path strips TCP option 34"},
		{name: "data acked", build: func(c *analyzetest.Capture) {
			conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52))
			conn.SYN(1420, analyzetest.TFOCookie(8))
			conn.SYNACK(true)
			conn.Data(true, 75)
			conn.ACK(false)
		}, tfo: tfo{DataSYNs: 1, DataAckedFull: 1, SYNDataBytes: map[int]int{1420: 1}}},
		{name: "data acked across the wrap", build: func(c *analyzetest.Capture) {
			conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52), analyzetest.ISNs(0xffffff00, 0xfffffff0))
			conn.SYN(1420, analyzetest.TFOCookie(8))
			conn.SYNACK(true)
			conn.ACK(true)
		}, tfo: tfo{DataSYNs: 1, DataAckedFull: 1, SYNDataBytes: map[int]int{1420: 1}}},
		{name: "data not acked", build: func(c *analyzetest.Capture) {
			conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52))
			conn.SYN(1420, analyzetest.TFOCookie(8))
			conn.SYNACK(false)
			conn.ACK(true)
			conn.Resend(true, 1, 1420)
		}, kinds: []string{"syn-data-not-acked"}, tfo: tfo{DataSYNs: 1, DataNotAcked: 1, SYNDataBytes: map[int]int{1420: 1}},
			summary: "203.0.113.50:5201 acknowledged none of the SYN data on 1 of 1 TCP Fast Open connection (the data then had to follow the handshake): the server refused the cookie, or the data was removed on the way"},
		{name: "data partly acked", build: func(c *analyzetest.Capture) {
			conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ServerTTL(52))
			conn.SYN(1420, analyzetest.TFOCookie(8))
			conn.SYNACK(false, ackSYNData(conn, 500))
			conn.ACK(true)
		}, kinds: []string{"syn-data-not-acked"}, tfo: tfo{DataSYNs: 1, DataAckedPartial: 1, SYNDataBytes: map[int]int{1420: 1}},
			summary: "203.0.113.50:5201 acknowledged only 500 of 1420 bytes of SYN data on 1 of 1 TCP Fast Open connection"},
		{name: "data SYNs lost, plain SYNs pass", build: func(c *analyzetest.Capture) {
			for i := range 3 {
				conn := analyzetest.NewTCP(c, c, port(client, i), server, analyzetest.ServerTTL(52))
				conn.SYN(1420, analyzetest.TFOCookie(8))
				c.Advance(time.Second)

				conn.SYN(0, analyzetest.TFOCookie(8))
				conn.SYNACK(false)
				conn.ACK(true)
				conn.Data(true, 1420)
			}
			for i := range 10 {
				conn := analyzetest.NewTCP(c, c, port(client, 10+i), server, analyzetest.ServerTTL(52))
				conn.Handshake()
			}
		}, kinds: []string{"syn-data-lost", "syn-retransmitted"},
			tfo:     tfo{DataSYNs: 3, DataSYNRetransmitted: 3, SYNDataBytes: map[int]int{1420: 3}},
			summary: "SYNs carrying data (TCP Fast Open) to 203.0.113.50:5201 went unanswered 3 of 3 times against 0 of 10 for plain SYNs: a box on the path drops SYN data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			tc.build(c)
			rep, d := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, tc.kinds...)
			got := d.Servers[0].TFO
			if len(got.SYNDataBytes) == 0 {
				got.SYNDataBytes = nil
			}
			if got.CookieRequests != tc.tfo.CookieRequests || got.CookiesGranted != tc.tfo.CookiesGranted ||
				got.DataSYNs != tc.tfo.DataSYNs || got.DataAckedFull != tc.tfo.DataAckedFull ||
				got.DataAckedPartial != tc.tfo.DataAckedPartial || got.DataNotAcked != tc.tfo.DataNotAcked ||
				got.DataSYNRetransmitted != tc.tfo.DataSYNRetransmitted || !maps.Equal(got.SYNDataBytes, tc.tfo.SYNDataBytes) {
				t.Fatalf("tfo detail %+v, want %+v", got, tc.tfo)
			}
			if tc.summary != "" {
				f := finding(t, rep, tc.kinds[0])
				if tc.kinds[0] == "syn-data-lost" {
					contains(t, "fix", f.FixHint, "--investigate")
				}
				contains(t, "summary", f.Summary, tc.summary)
			}
		})
	}
}

// Options the server did not answer, with what each costs: window scaling
// stripped caps a 20 ms connection at 26.2 Mbit/s; SACK stripped makes
// multiple losses slow to repair.
func TestOptionNotAnswered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		conn    []analyzetest.ConnOption
		synack  []analyzetest.SegOption
		sev     common.Severity
		summary string
	}{
		{name: "wscale", conn: []analyzetest.ConnOption{analyzetest.WScale(7, -1)}, sev: common.SeverityWarning,
			summary: "203.0.113.50:5201 did not answer this host's window scale option on 4 of 4 connections: each connection is limited to 64 KB in flight, 26.2 Mbit/s at the measured 20 ms RTT"},
		{name: "sack", synack: []analyzetest.SegOption{stripOption(layers.TCPOptionKindSACKPermitted)}, sev: common.SeverityWarning,
			summary: "203.0.113.50:5201 did not answer this host's SACK-permitted option on 4 of 4 connections: without SACK, several losses in one window take extra round trips to repair"},
		{name: "timestamps", synack: []analyzetest.SegOption{stripOption(layers.TCPOptionKindTimestamps)}, sev: common.SeverityInfo,
			summary: "203.0.113.50:5201 did not answer this host's TCP timestamps option on 4 of 4 connections"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			for i := range 4 {
				conn := analyzetest.NewTCP(c, c, port(client, i), server, append(tc.conn, analyzetest.ServerTTL(52))...)
				handshakeRTT(c, conn, 20*time.Millisecond, tc.synack...)
			}
			rep, _ := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, "option-not-answered")
			f := finding(t, rep, "option-not-answered")
			if f.Severity != tc.sev {
				t.Fatalf("severity %s", f.Severity)
			}
			contains(t, "summary", f.Summary, tc.summary)
			hasEvidence(t, f, "either 203.0.113.50:5201 has it disabled or a box on the path strips it; a capture at 203.0.113.50:5201 tells which")
		})
	}
}

// At the server, SYNs that arrive without window scaling are reported
// against the client; the server's own answers are not judged.
func TestOptionNotOfferedAtServer(t *testing.T) {
	c := analyzetest.New(t)
	for i := range 3 {
		conn := analyzetest.NewTCP(c, c, port(nated, i), server, analyzetest.ClientTTL(52), analyzetest.WScale(-1, 7))
		conn.Handshake()
		conn.Data(true, 1448)
		conn.ACK(false)
	}
	rep, d := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep, "option-not-offered")
	f := finding(t, rep, "option-not-offered")
	want := "SYNs from 203.0.113.9 arrive without window scale: the client has it off or a box on the path strips it"
	if f.Summary != want || f.Peer != "203.0.113.9" {
		t.Fatalf("summary %q (peer %q), want %q", f.Summary, f.Peer, want)
	}
	hasEvidence(t, f, "limited to 64 KB in flight")
	if d.Servers[0].ClientSide != "remote" {
		t.Fatalf("client side %q", d.Servers[0].ClientSide)
	}
}

// An MSS below what the local interface's MTU gives is a clamp on this
// host. The MTU comes from this host's interfaces, as in a post-run
// analysis.
func TestMSSBelowLocalMTU(t *testing.T) {
	addr, mtu := netip.MustParseAddr("192.0.2.50"), 1500
	analyzetest.HostInterfaces(t, map[string]int{addr.String(): mtu})
	for _, tc := range []struct {
		name string
		mss  int
		want bool
	}{
		{"clamped", mtu - 40 - 100, true},
		{"from the MTU", mtu - 40, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			conn := analyzetest.NewTCP(c, c, netip.AddrPortFrom(addr, 51234), server, analyzetest.ServerTTL(52), analyzetest.MSS(tc.mss, 1460))
			conn.Handshake()
			rep, _ := analyzeCapture(t, c, analyze.Options{UseHostAddrs: true})
			if rep.LocalBy != analyze.LocalByHostInterfaces {
				t.Fatalf("local by %q", rep.LocalBy)
			}
			if !tc.want {
				wantKinds(t, rep)
				return
			}
			wantKinds(t, rep, "mss-below-local-mtu")
			f := finding(t, rep, "mss-below-local-mtu")
			want := "This host announces MSS " + strconv.Itoa(tc.mss) + " to 203.0.113.50:5201 though its interface MTU " + strconv.Itoa(mtu) +
				" allows " + strconv.Itoa(mtu-40) + ": something on this host lowers it, such as an MSS clamp (iptables TCPMSS), a route's advmss or mtu, or a path MTU the kernel cached for this destination"
			if f.Summary != want {
				t.Fatalf("summary %q, want %q", f.Summary, want)
			}
			if !strings.HasPrefix(f.FixHint, "run ip route get 203.0.113.50:") {
				t.Errorf("fix hint %q", f.FixHint)
			}
		})
	}
}

// A peer's reduced MSS is reported with the typical cause of its value,
// and never as certain; 1440 is IPv6's standard and not reduced.
func TestPeerMSSReduced(t *testing.T) {
	for _, tc := range []struct {
		name           string
		client, server netip.AddrPort
		mss            int
		summary, cause string
	}{
		{name: "asa or wireguard", client: client, server: server, mss: 1380,
			summary: "203.0.113.50:5201 announces MSS 1380 where a 1500-byte path gives 1460: packets to it stay at or below 1420 bytes",
			cause:   "typical of the Cisco ASA default MSS clamp or a 1420-byte WireGuard MTU"},
		{name: "pppoe", client: client, server: server, mss: 1452, cause: "typical of PPPoE (MTU 1492)"},
		{name: "other", client: client, server: server, mss: 1300, cause: "a lower MTU at 203.0.113.50:5201 or an MSS clamp on the path"},
		{name: "ipv6 standard", client: client6, server: server6, mss: 1440},
		{name: "ipv6 pppoe", client: client6, server: server6, mss: 1432,
			summary: "[2001:db8::50]:5201 announces MSS 1432 where a 1500-byte path gives 1440: packets to it stay at or below 1492 bytes",
			cause:   "typical of PPPoE (MTU 1492)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			conn := analyzetest.NewTCP(c, c, tc.client, tc.server, analyzetest.ServerTTL(52), analyzetest.MSS(1460, tc.mss))
			conn.Handshake()
			rep, _ := analyzeCapture(t, c, analyze.Options{})
			if tc.cause == "" {
				wantKinds(t, rep)
				return
			}
			wantKinds(t, rep, "peer-mss-reduced")
			f := finding(t, rep, "peer-mss-reduced")
			if tc.summary != "" && f.Summary != tc.summary {
				t.Fatalf("summary %q, want %q", f.Summary, tc.summary)
			}
			hasEvidence(t, f, tc.cause)
			hasEvidence(t, f, "one capture cannot tell")
		})
	}
}

// SYNs of the TTL walks expire on the path on purpose: they are counted as
// probes and nothing else.
func TestProbesExcluded(t *testing.T) {
	c := analyzetest.New(t)
	for i := range 2 {
		conn := analyzetest.NewTCP(c, c, port(client, i), server, analyzetest.ServerTTL(52))
		conn.Handshake()
		conn.Data(true, 1448)
		conn.ACK(false)
	}
	for ttl := uint8(1); ttl <= 3; ttl++ {
		probe := analyzetest.NewTCP(c, c, port(client, 10+int(ttl)), server)
		probe.SYN(0, analyzetest.TTL(ttl))
		c.Advance(time.Second)
		probe.SYN(0, analyzetest.TTL(ttl))
	}
	c.Advance(2 * time.Second)
	rep, d := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep)
	if d.Probes != 3 || len(d.Connections) != 2 || d.Servers[0].Attempts != 2 {
		t.Fatalf("probes %d, connections %d, attempts %d", d.Probes, len(d.Connections), d.Servers[0].Attempts)
	}
	contains(t, "summary", rep.Analyzers[0].Summary, "3 TTL-limited probes left out")
}

// Without a way to tell which end captured, findings name both ends and
// say so.
func TestUnknownLocality(t *testing.T) {
	c := analyzetest.New(t)
	conn := analyzetest.NewTCP(c, c, client, server, analyzetest.WScale(7, -1))
	conn.Handshake()
	rep, d := analyzeCapture(t, c, analyze.Options{})
	if rep.LocalBy != analyze.LocalByUnknown || d.Servers[0].ClientSide != "unknown" {
		t.Fatalf("local by %q, client side %q", rep.LocalBy, d.Servers[0].ClientSide)
	}
	f := finding(t, rep, "option-not-answered")
	contains(t, "summary", f.Summary, "did not answer the client's window scale option")
	hasEvidence(t, f, unknownSide)
}

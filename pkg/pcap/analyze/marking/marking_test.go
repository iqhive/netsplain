package marking

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

var (
	client  = netip.MustParseAddrPort("192.0.2.5:51234")
	server  = netip.MustParseAddrPort("203.0.113.50:5201")
	quicSrv = netip.MustParseAddrPort("203.0.113.50:443")
	client6 = netip.MustParseAddrPort("[2001:db8::5]:51234")
	server6 = netip.MustParseAddrPort("[2001:db8::50]:5201")
)

// TOS bytes: DSCP << 2 | ECN.
const (
	tosNotECT = 0x00
	tosECT1   = 0x01
	tosECT0   = 0x02
	tosCE     = 0x03
	tosAF11   = 10 << 2
	tosAF12   = 12 << 2
)

var (
	ece     = analyzetest.Flags(true, false, false)
	eceCWR  = analyzetest.Flags(true, true, false)
	accECN  = analyzetest.Flags(true, true, true)
	noFlags = analyzetest.Flags(false, false, false)
)

// newConn is a connection from this host (the server's packets arrive
// 12 hops later, so locality comes from the TTLs).
func newConn(c *analyzetest.Capture, cl, srv netip.AddrPort) *analyzetest.TCPConn {
	return analyzetest.NewTCP(c, c, cl, srv, analyzetest.ServerTTL(52))
}

// negotiate runs a classic ECN handshake: a SYN with ECE and CWR, a
// SYN-ACK with ECE.
func negotiate(conn *analyzetest.TCPConn) {
	conn.SYN(0, eceCWR)
	conn.SYNACK(false, ece)
	conn.ACK(true)
}

// download sends n server data packets with tos(i), each acknowledged by
// the client; ack gives the client ACK's options.
func download(conn *analyzetest.TCPConn, n int, tos func(i int) uint8, ack func(i int) []analyzetest.SegOption) {
	for i := range n {
		conn.Data(false, 1448, analyzetest.TOS(tos(i)))
		var o []analyzetest.SegOption
		if ack != nil {
			o = ack(i)
		}
		conn.ACK(true, o...)
	}
}

func always(tos uint8) func(int) uint8 { return func(int) uint8 { return tos } }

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

// The negotiation state follows the SYN's and SYN-ACK's ECN flags,
// classic and AccECN, including a SYN-ACK that mirrors the request.
func TestNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		syn, synack analyzetest.SegOption
		want        string
	}{
		{"classic", eceCWR, ece, negNegotiated},
		{"refused", eceCWR, noFlags, negRefused},
		{"classic reflected", eceCWR, eceCWR, negReflected},
		{"not requested", noFlags, noFlags, negNotRequested},
		{"accecn", accECN, analyzetest.Flags(false, true, false), negAccECN},
		{"accecn answered classic", accECN, ece, negNegotiated},
		{"accecn answered by an ECN-nonce server", accECN, analyzetest.Flags(true, false, true), negNegotiated},
		{"accecn reflected", accECN, accECN, negReflected},
		{"accecn refused", accECN, noFlags, negRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			conn := newConn(c, client, server)
			conn.SYN(0, tc.syn)
			conn.SYNACK(false, tc.synack)
			conn.ACK(true)
			_, d := analyzeCapture(t, c, analyze.Options{})
			if got := d.Flows[0].Negotiation; got != tc.want {
				t.Fatalf("negotiation %q, want %q", got, tc.want)
			}
		})
	}
}

// Classic ECN with ECT(0) data both ways is what should happen: no
// findings, and the summary counts it.
func TestCleanECN(t *testing.T) {
	c := analyzetest.New(t)
	conn := newConn(c, client, server)
	negotiate(conn)
	for range 30 {
		conn.Data(true, 1448, analyzetest.TOS(tosECT0))
		conn.Data(false, 1448, analyzetest.TOS(tosECT0))
	}
	rep, d := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep)
	want := "ECN: 1 of 1 TCP connections negotiated, 0 CE marks received; DSCP received: CS0 100.0%"
	if got := rep.Analyzers[0].Summary; got != want {
		t.Fatalf("summary %q, want %q", got, want)
	}
	dir := d.Flows[0].Directions[1]
	if dir.Sender != "remote" || dir.TCPData == nil || dir.TCPData.ECT0 != 30 || dir.DSCP[0] != 30 || dir.TCPSYN == nil {
		t.Fatalf("server direction %+v", dir)
	}
}

// A negotiated download whose data arrives not-ECT was bleached on the
// way (or the server does not mark).
func TestBleachedDownload(t *testing.T) {
	c := analyzetest.New(t)
	conn := newConn(c, client, server)
	negotiate(conn)
	download(conn, 40, always(tosNotECT), nil)
	rep, _ := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep, "ecn-bleached")
	f := finding(t, rep, "ecn-bleached")
	want := "ECN was negotiated with 203.0.113.50:5201 on 1 connection but 100.0% of its data packets arrived not ECN-capable: a box on the path clears the ECN field (bleaching), or 203.0.113.50:5201 does not mark; a capture at 203.0.113.50:5201 tells which"
	if f.Summary != want || f.Severity != common.SeverityWarning {
		t.Fatalf("%s %q, want %q", f.Severity, f.Summary, want)
	}
}

// CE marks on received ECN-capable data: a warning from 5%, info below.
// The client echoes each with ECE, so none is missing; over IPv6 the
// codepoint is the traffic class's.
func TestCEMarks(t *testing.T) {
	for _, tc := range []struct {
		name           string
		client, server netip.AddrPort
		marks          int
		sev            common.Severity
		summary        string
	}{
		{name: "6%", client: client, server: server, marks: 6, sev: common.SeverityWarning,
			summary: "6.00% of the ECN-capable packets from 203.0.113.50:5201 arrived marked Congestion Experienced (6): a queue on the path towards this host signals congestion with ECN instead of dropping"},
		{name: "2%", client: client, server: server, marks: 2, sev: common.SeverityInfo,
			summary: "2.00% of the ECN-capable packets from 203.0.113.50:5201 arrived marked Congestion Experienced (2)"},
		{name: "ipv6", client: client6, server: server6, marks: 6, sev: common.SeverityWarning,
			summary: "6.00% of the ECN-capable packets from [2001:db8::50]:5201 arrived marked Congestion Experienced (6)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			conn := newConn(c, tc.client, tc.server)
			negotiate(conn)
			marked := func(i int) bool { return i < 10*tc.marks && i%10 == 5 }
			download(conn, 100, func(i int) uint8 {
				if marked(i) {
					return tosCE
				}
				return tosECT0
			}, func(i int) []analyzetest.SegOption {
				if marked(i) {
					return []analyzetest.SegOption{ece}
				}
				return nil
			})
			rep, d := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, "ecn-ce-marked")
			f := finding(t, rep, "ecn-ce-marked")
			if f.Severity != tc.sev {
				t.Fatalf("severity %s", f.Severity)
			}
			contains(t, "summary", f.Summary, tc.summary)
			if dir := d.Flows[0].Directions[1]; dir.CEEchoed != int64(tc.marks) || dir.CENotEchoed != 0 {
				t.Fatalf("echo: %d echoed, %d not", dir.CEEchoed, dir.CENotEchoed)
			}
		})
	}
}

// This host must echo CE marks it receives (ECE on its next ACKs); as the
// sender, ECE on the server's ACKs says a queue on the way marked its
// packets.
func TestECEEcho(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		c := analyzetest.New(t)
		conn := newConn(c, client, server)
		negotiate(conn)
		conn.Data(false, 1448, analyzetest.TOS(tosCE))
		for range 4 {
			c.Advance(400 * time.Millisecond)
			conn.ACK(true)
		}
		conn.Data(false, 1448, analyzetest.TOS(tosCE))
		conn.ACK(true, ece)
		rep, _ := analyzeCapture(t, c, analyze.Options{})
		wantKinds(t, rep, "ecn-echo-missing", "ecn-ce-marked")
		f := finding(t, rep, "ecn-echo-missing")
		want := "This host did not echo 1 of 2 CE marks from 203.0.113.50:5201 (no ECE on its ACKs): its TCP stack ignores ECN feedback"
		if f.Summary != want || f.Severity != common.SeverityWarning {
			t.Fatalf("%s %q, want %q", f.Severity, f.Summary, want)
		}
	})
	t.Run("a late echo within a second", func(t *testing.T) {
		c := analyzetest.New(t)
		conn := newConn(c, client, server)
		negotiate(conn)
		conn.Data(false, 1448, analyzetest.TOS(tosCE))
		for range 4 {
			conn.ACK(true)
		}
		conn.ACK(true, ece)
		rep, d := analyzeCapture(t, c, analyze.Options{})
		wantKinds(t, rep, "ecn-ce-marked")
		if dir := d.Flows[0].Directions[1]; dir.CEEchoed != 1 {
			t.Fatalf("echoed %d", dir.CEEchoed)
		}
	})
	t.Run("received", func(t *testing.T) {
		c := analyzetest.New(t)
		conn := newConn(c, client, server)
		negotiate(conn)
		for i := range 30 {
			conn.Data(true, 1448, analyzetest.TOS(tosECT0))
			switch {
			case i%10 == 9:
				conn.ACK(false, ece)

			default:
				conn.ACK(false)
			}
		}
		rep, _ := analyzeCapture(t, c, analyze.Options{})
		wantKinds(t, rep, "ecn-ece-received")
		f := finding(t, rep, "ecn-ece-received")
		want := "203.0.113.50:5201 echoed congestion (ECE) on 3 ACKs: a queue between this host and 203.0.113.50:5201 marked this host's packets CE"
		if f.Summary != want || f.Severity != common.SeverityInfo {
			t.Fatalf("%s %q, want %q", f.Severity, f.Summary, want)
		}
	})
}

// A SYN-ACK with both ECE and CWR mirrors the request: ECN stays off.
func TestReflectedSYNACK(t *testing.T) {
	c := analyzetest.New(t)
	for i := range 2 {
		conn := newConn(c, netip.AddrPortFrom(client.Addr(), client.Port()+uint16(i)), server)
		conn.SYN(0, eceCWR)
		conn.SYNACK(false, eceCWR)
		conn.ACK(true)
	}
	rep, _ := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep, "ecn-negotiation-reflected")
	f := finding(t, rep, "ecn-negotiation-reflected")
	want := "SYN-ACKs from 203.0.113.50:5201 set both ECE and CWR on 2 connections: a box on the path reflects the ECN bits instead of negotiating, so ECN stays off"
	if f.Summary != want || f.Severity != common.SeverityWarning {
		t.Fatalf("%s %q, want %q", f.Severity, f.Summary, want)
	}
}

// ECN codepoints on a connection that never negotiated ECN come from a box
// rewriting the TOS byte; CE on most packets is that too, not congestion.
func TestECNOnNonNegotiated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		n       int
		tos     func(i int) uint8
		kind    string
		summary string
	}{
		{name: "some CE", n: 30, tos: func(i int) uint8 {
			if i%3 == 0 {
				return tosCE
			}
			return tosNotECT
		}, kind: "ecn-ce-on-not-ect",
			summary: "Packets from 203.0.113.50:5201 arrive with the ECN field set (CE on 10 packets) on a connection that never negotiated ECN: a box rewrites the whole TOS byte"},
		{name: "ECT(0)", n: 30, tos: always(tosECT0), kind: "ecn-ce-on-not-ect",
			summary: "(ECT(0) on 30 packets)"},
		{name: "mostly CE", n: 60, tos: func(i int) uint8 {
			if i%3 != 0 {
				return tosCE
			}
			return tosNotECT
		}, kind: "ecn-high-ce",
			summary: "CE marks on 66.7% of the packets from 203.0.113.50:5201: this looks like a box rewriting the TOS byte rather than congestion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			conn := newConn(c, client, server)
			conn.Handshake()
			download(conn, tc.n, tc.tos, nil)
			rep, d := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, tc.kind)
			contains(t, "summary", finding(t, rep, tc.kind).Summary, tc.summary)
			if d.Flows[0].Negotiation != negNotRequested {
				t.Fatalf("negotiation %q", d.Flows[0].Negotiation)
			}
		})
	}
}

// Classic ECN senders use ECT(0); ECT(1) on a share of them was remarked
// or is L4S.
func TestECT1Remarked(t *testing.T) {
	c := analyzetest.New(t)
	conn := newConn(c, client, server)
	negotiate(conn)
	download(conn, 30, func(i int) uint8 {
		if i%6 == 0 {
			return tosECT1
		}
		return tosECT0
	}, nil)
	rep, _ := analyzeCapture(t, c, analyze.Options{})
	wantKinds(t, rep, "ecn-ect1-remarked")
	f := finding(t, rep, "ecn-ect1-remarked")
	want := "16.7% of 203.0.113.50:5201's ECN-capable packets arrived as ECT(1) though classic ECN sends ECT(0): remarked on the path, or 203.0.113.50:5201 uses L4S"
	if f.Summary != want || f.Severity != common.SeverityInfo {
		t.Fatalf("%s %q, want %q", f.Severity, f.Summary, want)
	}
}

// quicPacket is the leading bytes of a QUIC version 1 datagram: a long
// header for the first, short headers after.
func quicPacket(first bool) []byte {
	if first {
		return []byte{0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	}
	return []byte{0x41, 1, 2, 3, 4, 5, 6, 7, 8}
}

// QUIC sends its first packets ECN-capable and stops when its validation
// fails; a netsplain UDP stream doing the same is not QUIC and is not
// judged.
func TestQUICECNFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		quic bool
		want []string
	}{
		{"quic", true, []string{"quic-ecn-disabled"}},
		{"not quic", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			cl := netip.AddrPortFrom(client.Addr(), 50000)
			for i := range 40 {
				tos := uint8(tosNotECT)
				if i < 10 {
					tos = tosECT0
				}
				payload := analyzetest.UDPStamp(uint32(i), c.Now(), 1200)
				if tc.quic {
					payload = quicPacket(i == 0)
				}
				c.UDP(cl, quicSrv, payload, 1200, analyzetest.TOS(tos))
				c.UDP(quicSrv, cl, quicPacket(false), 1200, analyzetest.TTL(52))
				c.Advance(time.Millisecond)
			}
			rep, d := analyzeCapture(t, c, analyze.Options{})
			wantKinds(t, rep, tc.want...)
			if !tc.quic {
				return
			}
			f := finding(t, rep, "quic-ecn-disabled")
			want := "This host stopped sending ECN-capable packets to 203.0.113.50:443 after 10 packets: QUIC's ECN validation failed, usually because the path bleaches ECN or 203.0.113.50:443 does not report it"
			if f.Summary != want || !d.Flows[0].QUIC {
				t.Fatalf("summary %q (quic %v), want %q", f.Summary, d.Flows[0].QUIC, want)
			}
			contains(t, "analyzer summary", rep.Analyzers[0].Summary, "UDP ECT sent/received 10/0")
		})
	}
}

// DSCP alternating between two values inside one TCP connection is a
// policer re-marking; one change of the sender's own setting is not, and
// UDP flows are exempt (the QoS test varies DSCP per packet).
func TestDSCPVaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		build   func(c *analyzetest.Capture)
		summary string
	}{
		{name: "policer", build: func(c *analyzetest.Capture) {
			conn := newConn(c, client, server)
			conn.Handshake()
			download(conn, 100, func(i int) uint8 {
				if i%10 < 7 {
					return tosAF11
				}
				return tosAF12
			}, nil)
		}, summary: "Packets of one connection from 203.0.113.50:5201 arrived with DSCP AF11 (70.0%) and AF12 (30.0%): a policer on the path re-marks part of the traffic (e.g. AF11 to AF12)"},
		{name: "one change", build: func(c *analyzetest.Capture) {
			conn := newConn(c, client, server)
			conn.Handshake()
			download(conn, 100, func(i int) uint8 {
				if i < 50 {
					return tosAF11
				}
				return tosNotECT
			}, nil)
		}},
		{name: "udp qos", build: func(c *analyzetest.Capture) {
			cl := netip.AddrPortFrom(client.Addr(), 50000)
			for i := range 200 {
				dscp := uint8(common.MajorDSCPValues[i%len(common.MajorDSCPValues)])
				c.UDP(cl, server, analyzetest.UDPStamp(uint32(i), c.Now(), 1200), 1200, analyzetest.TOS(dscp<<2))
				c.UDP(server, cl, analyzetest.UDPStamp(uint32(i), c.Now(), 1200), 1200, analyzetest.TOS(dscp<<2), analyzetest.TTL(52))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			tc.build(c)
			rep, _ := analyzeCapture(t, c, analyze.Options{})
			if tc.summary == "" {
				wantKinds(t, rep)
				return
			}
			wantKinds(t, rep, "dscp-varies-in-flow")
			f := finding(t, rep, "dscp-varies-in-flow")
			if f.Summary != tc.summary || f.Severity != common.SeverityWarning {
				t.Fatalf("%s %q, want %q", f.Severity, f.Summary, tc.summary)
			}
		})
	}
}

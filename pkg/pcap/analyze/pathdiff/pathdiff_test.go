package pathdiff

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

var (
	client4  = netip.MustParseAddrPort("192.0.2.5:51234")
	server4  = netip.MustParseAddrPort("203.0.113.50:5201")
	nat4     = netip.MustParseAddr("203.0.113.7")
	client6  = netip.MustParseAddrPort("[2001:db8:1::5]:51234")
	server6  = netip.MustParseAddrPort("[2001:db8:2::50]:5201")
	udpLocal = netip.MustParseAddrPort("192.0.2.5:40000")
	udpSrv   = netip.MustParseAddrPort("203.0.113.50:5202")
)

const ef = 46 << 2

// transfer runs a whole upload: handshake, n segments of size bytes with
// an ACK after every second, and both FINs.
func transfer(conn *analyzetest.TCPConn, n, size int, o ...analyzetest.SegOption) {
	conn.Handshake()
	for i := range n {
		conn.Data(true, size, o...)
		if i%2 == 1 {
			conn.ACK(false)
		}
	}
	conn.ACK(false)
	conn.FIN(true)
	conn.FIN(false)
	conn.ACK(true)
}

func finding(t *testing.T, rep *common.PCAPAnalysis, kind string) *common.PCAPFinding {
	t.Helper()
	f := analyzetest.Finding(rep, kind)
	if f == nil {
		t.Fatalf("no %s finding; got %v\nsummary: %s", kind, analyzetest.Kinds(rep), rep.Analyzers[len(rep.Analyzers)-1].Summary)
	}
	return f
}

func wantSummary(t *testing.T, f *common.PCAPFinding, sev common.Severity, parts ...string) {
	t.Helper()
	if f.Severity != sev {
		t.Errorf("%s: severity %s, want %s (%s)", f.Kind, f.Severity, sev, f.Summary)
	}
	for _, p := range parts {
		if !strings.Contains(f.Summary, p) {
			t.Errorf("%s summary %q lacks %q", f.Kind, f.Summary, p)
		}
	}
}

func near(got *float64, want, tol float64) bool { return got != nil && math.Abs(*got-want) <= tol }

func TestPathDiff(t *testing.T) {
	for _, tc := range []struct {
		name     string
		v6       bool
		peerOpts []analyzetest.Option
		build    func(tp *tap)
		absent   []string
		check    func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON)
	}{
		{
			name:     "identical path except TTL and NAT",
			peerOpts: []analyzetest.Option{analyzetest.WithVLAN(100)},
			build: func(tp *tap) {
				tp.nat = nat4
				transfer(tp.tcp(client4, server4, analyzetest.ClientTOS(ef), analyzetest.ServerTOS(ef)), 40, 1448)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				for _, f := range rep.Findings {
					if f.Severity.Rank() > common.SeverityInfo.Rank() {
						t.Errorf("unexpected %s %s: %s", f.Severity, f.Kind, f.Summary)
					}
				}
				wantSummary(t, finding(t, rep, "path-nat"), common.SeverityInfo,
					"192.0.2.5:51234 appears as 203.0.113.7:51234 at the peer capture: NAT between the captures (1 flow)")
				wantSummary(t, finding(t, rep, "path-dscp-unchanged"), common.SeverityInfo, "in both directions", "values 46")
				if !near(d.ClockOffsetMs, 1500, 0.5) || !near(d.MinRTTMs, 10, 0.5) {
					t.Errorf("clock offset %v ms, min RTT %v ms; want 1500 and 10", d.ClockOffsetMs, d.MinRTTMs)
				}
				m := d.Matched[0]
				if m.Match != matchISN || !m.Strong || m.NAT == nil || m.NAT.Peer != "203.0.113.7:51234" {
					t.Errorf("match %+v", m)
				}
				for _, dj := range m.Directions {
					if dj.Hops == nil || dj.Hops.Mode != 3 || dj.Hops.Min != 3 || dj.Hops.Max != 3 {
						t.Errorf("direction from %s: hops %+v, want 3", dj.From, dj.Hops)
					}
				}
				if l := m.Directions[0]; l.LostBytes == nil || *l.LostBytes != 0 || *l.SentBytes != 40*1448 {
					t.Errorf("upload accounting: sent %v lost %v", l.SentBytes, l.LostBytes)
				}
				if !strings.Contains(rep.Analyzers[0].Summary, "forward 3 hops, reverse 3") {
					t.Errorf("summary %q", rep.Analyzers[0].Summary)
				}
			},
		},
		{
			name: "MSS clamped from 1460 to 1380",
			build: func(tp *tap) {
				tp.mss = func(dir, v int) int {
					if dir == 0 {
						return min(v, 1380)
					}
					return v
				}
				transfer(tp.tcp(client4, server4), 4, 1368)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-mss-clamped")
				wantSummary(t, f, common.SeverityInfo,
					"A box between the capture and the peer capture rewrote the MSS of 1 SYN from this host to 203.0.113.50 from 1460 to 1380: MSS clamping")
				if !slices.ContainsFunc(f.Evidence, func(e string) bool { return strings.Contains(e, "packets of at most 1420 bytes") }) {
					t.Errorf("evidence %q", f.Evidence)
				}
				if df := d.Matched[0].SYNDiff; df == nil || !slices.Equal(df.MSS, []int{1460, 1380}) {
					t.Errorf("syn diff %+v", df)
				}
			},
		},
		{
			name: "SACK-permitted stripped from the SYN",
			build: func(tp *tap) {
				tp.strip = func(dir int, k layers.TCPOptionKind) bool { return dir == 0 && k == layers.TCPOptionKindSACKPermitted }
				transfer(tp.tcp(client4, server4), 4, 1448)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				wantSummary(t, finding(t, rep, "path-option-stripped"), common.SeverityWarning,
					"SACK-permitted was removed from 1 of 1 SYNs between the two captures")
				if df := d.Matched[0].SYNDiff; df == nil || !slices.Equal(df.Removed, []string{optSACK}) {
					t.Errorf("syn diff %+v", df)
				}
			},
		},
		{
			name:   "TFO SYN data 1420 removed on the path",
			absent: []string{"path-tcp-loss", "path-option-stripped"},
			build: func(tp *tap) {
				tp.synData = func(int) int { return 0 }
				conn := tp.tcp(client4, server4)
				conn.SYN(1420, analyzetest.TFOCookie(8))
				conn.SYNACK(false)
				conn.ACK(true)
				conn.Resend(true, 1, 1420)
				conn.ACK(false)
				conn.FIN(true)
				conn.FIN(false)
				conn.ACK(true)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-syn-data-altered")
				wantSummary(t, f, common.SeverityWarning, "The SYN data of 1 connection (1420 bytes) was removed between the two captures")
				if !slices.ContainsFunc(f.Evidence, func(e string) bool {
					return strings.Contains(e, "the capture shows what the kernel put in the SYN (after its own SYN-data limit)")
				}) {
					t.Errorf("evidence %q", f.Evidence)
				}
				if df := d.Matched[0].SYNDiff; df == nil || !slices.Equal(df.SYNData, []int{1420, 0}) {
					t.Errorf("syn diff %+v", df)
				}
			},
		},
		{
			name:   "TFO SYN data cut to 1420 by the kernel arrives intact",
			absent: []string{"path-syn-data-altered", "path-option-stripped", "path-tcp-loss"},
			build: func(tp *tap) {
				conn := tp.tcp(client4, server4)
				conn.SYN(1420, analyzetest.TFOCookie(8))
				conn.SYNACK(true)
				conn.ACK(true)
				conn.Data(true, 1495-1420)
				conn.ACK(false)
				conn.FIN(true)
				conn.FIN(false)
				conn.ACK(true)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				if df := d.Matched[0].SYNDiff; df != nil {
					t.Errorf("syn diff %+v for an intact SYN", df)
				}
			},
		},
		{
			name:   "DSCP 46 re-marked to 0",
			absent: []string{"path-dscp-unchanged"},
			build: func(tp *tap) {
				tp.tos = func(dir int, tos uint8) uint8 {
					if dir == 0 {
						return tos & 3
					}
					return tos
				}
				transfer(tp.tcp(client4, server4, analyzetest.ClientTOS(ef)), 40, 1448)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-dscp-remarked")
				wantSummary(t, f, common.SeverityWarning, "DSCP 46 was re-marked to 0 on ", "packets from this host to 203.0.113.50 between the two captures")
				if f.Counts["remarked"] != f.Counts["compared"] || f.Counts["remarked"] < 40 {
					t.Errorf("counts %v", f.Counts)
				}
			},
		},
		{
			name: "ECN ECT(0) bleached",
			build: func(tp *tap) {
				tp.tos = func(dir int, tos uint8) uint8 {
					if dir == 0 {
						return tos &^ 3
					}
					return tos
				}
				transfer(tp.tcp(client4, server4), 40, 1448, analyzetest.TOS(2))
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				wantSummary(t, finding(t, rep, "path-ecn-bleached"), common.SeverityWarning,
					"ECN ECT(0) was cleared to Not-ECT on 100.0% of the packets from this host to 203.0.113.50 between the two captures")
				if n := d.Matched[0].Directions[0].ECNMap["ect0>not-ect"]; n != 40 {
					t.Errorf("ecn map %v", d.Matched[0].Directions[0].ECNMap)
				}
			},
		},
		{
			name:   "CE marking on 3% of the packets",
			absent: []string{"path-ecn-bleached", "path-ecn-remarked"},
			build: func(tp *tap) {
				n := 0
				tp.tos = func(dir int, tos uint8) uint8 {
					if dir == 0 && tos&3 == 2 {
						if n++; n%33 == 0 {
							return tos | 3
						}
					}
					return tos
				}
				transfer(tp.tcp(client4, server4), 330, 1448, analyzetest.TOS(2))
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-ce-marked")
				wantSummary(t, f, common.SeverityInfo,
					"3.03% of the ECN-capable packets from this host to 203.0.113.50 were marked CE between the two captures: congestion with AQM on that stretch")
				if f.Counts["ce"] != 10 {
					t.Errorf("counts %v", f.Counts)
				}
			},
		},
		{
			name: "2% TCP loss with retransmissions and a spurious one",
			build: func(tp *tap) {
				dropping := false
				tp.drop = func(dir int, s analyzetest.Segment) bool { return dir == 0 && dropping }
				conn := tp.tcp(client4, server4, analyzetest.ISNs(0xfffff000, 0x7fff0000))
				conn.Handshake()
				var lost []uint32
				for i := range 500 {
					dropping = i%50 == 25
					rel := conn.Data(true, 1448)
					dropping = false
					if i%50 == 25 {
						lost = append(lost, rel)
					}
					switch {
					case i%50 == 49:
						for _, r := range lost {
							conn.Resend(true, r, 1448)
						}
						lost = nil
						conn.AckTo(false, conn.Next(true))
					case i%2 == 1 && len(lost) == 0:
						conn.ACK(false)
					}
				}
				conn.Resend(true, conn.Next(true)-1448, 1448)
				conn.ACK(false)
				conn.FIN(true)
				conn.FIN(false)
				conn.ACK(true)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-tcp-loss")
				wantSummary(t, f, common.SeverityWarning,
					"1.96% of the bytes this host sent towards 203.0.113.50 were lost between the two captures (14 KB of 723 KB, 1 connection)")
				up := d.Matched[0].Directions[0]
				if up.LostBytes == nil || *up.LostBytes != 10*1448 || *up.SpuriousBytes != 1448 || *up.SenderRetransBytes != 11*1448 || *up.SentBytes != 511*1448 {
					t.Errorf("accounting sent %v lost %v spurious %v retrans %v", *up.SentBytes, *up.LostBytes, *up.SpuriousBytes, *up.SenderRetransBytes)
				}
				if !slices.ContainsFunc(f.Evidence, func(e string) bool {
					return strings.Contains(e, "203.0.113.50 received 1.4 KB twice: 9.09% of the retransmissions were unnecessary")
				}) {
					t.Errorf("evidence %q", f.Evidence)
				}
			},
		},
		{
			name:   "sender capture missing packets",
			absent: []string{"path-tcp-loss"},
			build: func(tp *tap) {
				n := 0
				tp.miss = func(dir int, s analyzetest.Segment) bool {
					if dir == 0 && s.PayloadLen > 0 {
						n++
						return n%20 == 0
					}
					return false
				}
				transfer(tp.tcp(client4, server4), 200, 1448)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				wantSummary(t, finding(t, rep, "sender-capture-incomplete"), common.SeverityInfo,
					"The capture lacks at least 13 KB of what this host sent towards 203.0.113.50 on 1 connection")
				if !d.Matched[0].Directions[0].SenderIncomplete {
					t.Errorf("direction %+v", d.Matched[0].Directions[0])
				}
			},
		},
		{
			name:  "sequence randomisation with SACK rewritten",
			build: func(tp *tap) { seqRandomised(tp, false) },
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-seq-rewritten")
				wantSummary(t, f, common.SeverityInfo,
					"A box between the captures shifts TCP sequence numbers by 1073741824 (this host to 203.0.113.50): sequence randomisation by a firewall")
				m := d.Matched[0]
				if m.Match != matchTSval || m.SACKRewritten == nil || !*m.SACKRewritten {
					t.Errorf("match %s, sack rewritten %v", m.Match, m.SACKRewritten)
				}
				if up := m.Directions[0]; up.LostBytes == nil || *up.LostBytes != 1448 {
					t.Errorf("lost %v across the shift, want one segment", up.LostBytes)
				}
			},
		},
		{
			name:  "sequence randomisation without SACK rewrite",
			build: func(tp *tap) { seqRandomised(tp, true) },
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				wantSummary(t, finding(t, rep, "path-seq-rewritten"), common.SeverityCritical,
					"shifts TCP sequence numbers by 1073741824 (this host to 203.0.113.50) and does not rewrite SACK blocks, which breaks SACK recovery")
				if s := d.Matched[0].SACKRewritten; s == nil || *s {
					t.Errorf("sack rewritten %v", s)
				}
			},
		},
		{
			name: "UDP stamped stream with 1% loss and a delay ramp",
			build: func(tp *tap) {
				tp.nat = nat4
				start := tp.local.Now()
				i := 0
				tp.drop = func(dir int, s analyzetest.Segment) bool { return dir == 0 && i%95 == 47 }
				tp.ramp = func(dir int, sent time.Time) time.Duration {
					return time.Duration(float64(150*time.Millisecond) * float64(sent.Sub(start)) / float64(4*time.Second))
				}
				for i = range 4000 {
					tp.udp(udpLocal, udpSrv, analyzetest.UDPStamp(uint32(i), tp.local.Now(), 1200), 1200, 0)
					tp.local.Advance(time.Millisecond)
				}
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-udp-loss")
				wantSummary(t, f, common.SeverityWarning, "of the UDP datagrams this host sent towards 203.0.113.50 (", "did not reach the peer capture: lost between the two captures")
				if share := float64(f.Counts["lost"]) / float64(f.Counts["sent"]); share < 0.0100 || share > 0.0110 || f.Counts["sent"] < 3000 {
					t.Errorf("lost %d of %d", f.Counts["lost"], f.Counts["sent"])
				}
				q := finding(t, rep, "path-queueing")
				wantSummary(t, q, common.SeverityWarning, "Datagrams from this host to 203.0.113.50 spent up to 150 ms (95th percentile 14")
				if !d.ClockOneWay || d.Matched[0].Match != matchUDP || d.Matched[0].NAT == nil {
					t.Errorf("one-way clock %v, match %+v", d.ClockOneWay, d.Matched[0])
				}
			},
		},
		{
			name:   "QUIC-like random payloads matched by key",
			absent: []string{"path-udp-loss", "path-queueing"},
			build: func(tp *tap) {
				tp.nat = nat4
				rng := rand.New(rand.NewPCG(1, 2))
				random := func() []byte {
					b := make([]byte, 48)
					for i := range b {
						b[i] = byte(rng.Uint32())
					}
					return b
				}
				for range 300 {
					tp.udp(udpLocal, udpSrv, random(), 1200, 0)
					tp.local.Advance(2 * time.Millisecond)
					tp.udp(udpSrv, udpLocal, random(), 1000, 0)
					tp.local.Advance(2 * time.Millisecond)
				}
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				if len(d.Matched) != 1 || d.Matched[0].Match != matchUDP {
					t.Fatalf("matched %+v", d.Matched)
				}
				if d.ClockOneWay || !near(d.ClockOffsetMs, 1500, 0.5) || !near(d.MinRTTMs, 10, 0.5) {
					t.Errorf("clock offset %v (one way %v), min RTT %v", d.ClockOffsetMs, d.ClockOneWay, d.MinRTTMs)
				}
				for _, dj := range d.Matched[0].Directions {
					if dj.UDP == nil || dj.UDP.Matched != 300 || dj.UDP.Lost != 0 {
						t.Errorf("direction from %s: %+v", dj.From, dj.UDP)
					}
				}
			},
		},
		{
			name:   "GSO batch on the sender",
			absent: []string{"path-udp-loss"},
			build: func(tp *tap) {
				n := uint32(0)
				tp.split = func(s analyzetest.Segment) []analyzetest.Segment {
					if s.PayloadLen <= 1472 {
						return []analyzetest.Segment{s}
					}
					var out []analyzetest.Segment
					for off := 0; off < s.PayloadLen; off += 1472 {
						p := cloneSeg(s)
						p.PayloadLen = min(1472, s.PayloadLen-off)
						if off > 0 {
							n++
							p.Payload = binary.BigEndian.AppendUint32(make([]byte, 16, 20), n)
						}
						out = append(out, p)
					}
					return out
				}
				for i := range 100 {
					tp.udp(udpLocal, udpSrv, analyzetest.UDPStamp(uint32(i), tp.local.Now(), 4*1472), 4*1472, 0)
					tp.local.Advance(time.Millisecond)
				}
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				if len(d.Matched) != 1 {
					t.Fatalf("matched %+v", d.Matched)
				}
				u := d.Matched[0].Directions[0].UDP
				if u == nil || !u.GSO || u.Matched != 100 {
					t.Errorf("udp %+v", u)
				}
			},
		},
		{
			name:   "captures overlapping only partly",
			absent: []string{"path-tcp-loss", "sender-capture-incomplete"},
			build: func(tp *tap) {
				start := tp.local.Now()
				tp.localWin = [2]time.Time{{}, start.Add(20 * time.Second)}
				tp.peerWin = [2]time.Time{start.Add(12*time.Second + tp.offset), {}}
				conn := tp.tcp(client4, server4)
				conn.Handshake()
				for i := range 600 {
					conn.Data(true, 1448)
					if i%2 == 1 {
						conn.ACK(false)
					}
					tp.local.Advance(44 * time.Millisecond)
				}
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				wantSummary(t, finding(t, rep, "capture-overlap"), common.SeverityInfo,
					"The two captures share 8 s of 20 s and 1 matched flow: the comparison covers only that")
				m := d.Matched[0]
				if m.Match != matchData {
					t.Errorf("match %s, want %s", m.Match, matchData)
				}
				if up := m.Directions[0]; up.LostBytes == nil || *up.LostBytes != 0 || *up.SentBytes < 100*1448 {
					t.Errorf("upload accounting sent %v lost %v", up.SentBytes, up.LostBytes)
				}
			},
		},
		{
			name:   "retransmissions after the server capture stopped",
			absent: []string{"path-tcp-loss", "sender-capture-incomplete"},
			build: func(tp *tap) {
				conn := tp.tcp(client4, server4)
				conn.Handshake()
				var tail []uint32
				for i := range 200 {
					rel := conn.Data(true, 1448)
					switch {
					case i >= 190:
						tail = append(tail, rel)
					case i%2 == 1:
						conn.ACK(false)
					}
				}
				tp.local.Advance(20 * time.Millisecond)
				tp.peerWin = [2]time.Time{{}, tp.local.Now().Add(tp.offset)}
				tp.local.Advance(300 * time.Millisecond)
				for _, rel := range tail {
					conn.Resend(true, rel, 1448)
				}
				conn.ACK(false)
				conn.FIN(true)
				conn.FIN(false)
				conn.ACK(true)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				up := d.Matched[0].Directions[0]
				if up.LostBytes == nil || up.SentBytes == nil {
					t.Fatalf("no upload accounting")
				}
				if *up.LostBytes != 0 || *up.SentBytes != 200*1448 {
					t.Errorf("upload accounting sent %d lost %d", *up.SentBytes, *up.LostBytes)
				}
			},
		},
		{
			name: "no flow in both captures",
			build: func(tp *tap) {
				transfer(analyzetest.NewTCP(tp.local, tp.local, client4, server4), 4, 1448)
				transfer(analyzetest.NewTCP(tp.peer, tp.peer, netip.MustParseAddrPort("198.51.100.9:40000"), server4,
					analyzetest.ISNs(0x12345678, 0x9abcdef0), analyzetest.Timestamps(false)), 4, 1448)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				wantSummary(t, finding(t, rep, "capture-overlap"), common.SeverityWarning,
					"No flow appears in both captures: check that they are of the same run and window")
				if len(d.UnmatchedLocal) != 1 || len(d.UnmatchedPeer) != 1 || d.UnmatchedLocal[0].PathEvidence {
					t.Errorf("unmatched %+v / %+v", d.UnmatchedLocal, d.UnmatchedPeer)
				}
			},
		},
		{
			name: "IPv6 MSS clamped below 1280",
			v6:   true,
			build: func(tp *tap) {
				tp.mss = func(dir, v int) int {
					if dir == 0 {
						return min(v, 1200)
					}
					return v
				}
				transfer(tp.tcp(client6, server6), 10, 1188)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-mss-clamped")
				wantSummary(t, f, common.SeverityWarning, "rewrote the MSS of 1 SYN from this host to 2001:db8:2::50 from 1440 to 1200")
				if !slices.ContainsFunc(f.Evidence, func(e string) bool { return strings.Contains(e, "packets of at most 1260 bytes") }) {
					t.Errorf("evidence %q", f.Evidence)
				}
				if dj := d.Matched[0].Directions; len(dj) != 2 || dj[0].Hops.Mode != 3 || dj[1].Hops.Mode != 3 {
					t.Errorf("directions %+v", dj)
				}
			},
		},
		{
			name: "SYNs lost between the captures",
			build: func(tp *tap) {
				transfer(tp.tcp(client4, server4), 2, 1448)
				drops := 0
				tp.drop = func(dir int, s analyzetest.Segment) bool {
					if dir == 0 && s.TCP != nil && s.TCP.SYN && drops > 0 {
						drops--
						return true
					}
					return false
				}
				drops = 1
				c1 := tp.tcp(netip.MustParseAddrPort("192.0.2.5:51300"), server4, analyzetest.ISNs(111, 222))
				c1.SYN(0)
				tp.local.Advance(time.Second)
				c1.SYN(0)
				c1.SYNACK(false)
				c1.ACK(true)
				drops = 2
				c2 := tp.tcp(netip.MustParseAddrPort("192.0.2.5:51301"), server4, analyzetest.ISNs(333, 444))
				c2.SYN(0)
				tp.local.Advance(time.Second)
				c2.SYN(0)
				tp.local.Advance(2 * time.Second)
				c1.Data(true, 1448)
				c1.ACK(false)
			},
			check: func(t *testing.T, rep *common.PCAPAnalysis, d *detailJSON) {
				f := finding(t, rep, "path-syn-lost")
				wantSummary(t, f, common.SeverityWarning,
					"3 SYNs this host sent never reached the peer capture while it was capturing: dropped between the two captures")
				if f.Counts["connections"] != 2 {
					t.Errorf("counts %v", f.Counts)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := client4.Addr(), server4.Addr()
			if tc.v6 {
				client, server = client6.Addr(), server6.Addr()
			}
			tp := newTap(t, client, server, tc.peerOpts...)
			tc.build(tp)
			rep, d := tp.run()
			for _, k := range tc.absent {
				if f := analyzetest.Finding(rep, k); f != nil {
					t.Errorf("unexpected %s: %s", k, f.Summary)
				}
			}
			tc.check(t, rep, d)
		})
	}
}

// seqRandomised uploads through a box that shifts the client's sequence
// numbers; one segment is lost between the captures, and the server SACKs
// what arrived after it until the retransmission fills the hole.
func seqRandomised(tp *tap, sackRaw bool) {
	tp.seqOff, tp.sackRaw = 1<<30, sackRaw
	dropping := false
	tp.drop = func(dir int, s analyzetest.Segment) bool { return dir == 0 && dropping }
	conn := tp.tcp(client4, server4)
	conn.Handshake()
	var hole uint32
	for i := range 100 {
		dropping = i == 50
		rel := conn.Data(true, 1448)
		dropping = false
		switch {
		case i == 50:
			hole = rel
		case i > 50 && i < 60:
			conn.AckTo(false, hole, analyzetest.SACK([2]uint32{hole + 1448, conn.Next(true)}))
		case i == 60:
			conn.Resend(true, hole, 1448)
			conn.ACK(false)
		case i%2 == 1:
			conn.ACK(false)
		}
	}
	conn.ACK(false)
	conn.FIN(true)
	conn.FIN(false)
	conn.ACK(true)
}

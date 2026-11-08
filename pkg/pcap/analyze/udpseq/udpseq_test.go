package udpseq_test

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/udpseq"
)

var (
	client4 = netip.MustParseAddrPort("192.0.2.5:40000")
	server4 = netip.MustParseAddrPort("203.0.113.50:5201")
	client6 = netip.MustParseAddrPort("[2001:db8::5]:40000")
	server6 = netip.MustParseAddrPort("[2001:db8::50]:5201")
)

const size = 1200

// offset is the sender's clock offset from the capture's: it must cancel.
const offset = 37 * time.Millisecond

// stream writes stamped datagrams from src to dst, one per millisecond, in
// the order of seqs; delay gives each one's extra delay before the capture
// point.
func stream(c *analyzetest.Capture, src, dst netip.AddrPort, seqs []uint32, delay func(i int) time.Duration) {
	for i, seq := range seqs {
		d := time.Duration(0)
		if delay != nil {
			d = delay(i)
		}
		c.UDP(src, dst, analyzetest.UDPStamp(seq, c.Now().Add(-offset-d), size), size)
		c.Advance(time.Millisecond)
	}
}

// seqs is 0..n-1 without the ones drop rejects.
func seqs(n int, drop func(seq int) bool) []uint32 {
	var out []uint32
	for i := range n {
		if drop == nil || !drop(i) {
			out = append(out, uint32(i))
		}
	}
	return out
}

// end writes the server's End record (three times, as the server does).
func end(c *analyzetest.Capture, sent uint32) {
	for range 3 {
		rec := common.BuildUDPDownloadEnd(common.UDPDownloadEnd{PacketsSent: sent, BytesSent: uint64(sent) * size})
		c.UDP(server4, client4, rec, len(rec))
		c.Advance(200 * time.Millisecond)
	}
}

func TestUDPSeq(t *testing.T) {
	for _, tc := range []struct {
		name   string
		local  netip.Addr
		build  func(c *analyzetest.Capture)
		kinds  []string
		checks func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail)
	}{
		{
			name: "clean download",
			build: func(c *analyzetest.Capture) {
				stream(c, server4, client4, seqs(1000, nil), nil)
				end(c, 1000)
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				s := det.Streams[0]
				if s.From != "server" || s.Sender != "remote" || s.Expected != 1000 || s.Received != 1000 || s.Missing != 0 ||
					s.BoundedBy != "end-record" || s.DelayMs.Base != 37 || s.DelayMs.P95 != 0 {
					t.Errorf("stream %+v", s)
				}
			},
		},
		{
			name: "2% of the download missing",
			build: func(c *analyzetest.Capture) {
				stream(c, server4, client4, seqs(1000, func(i int) bool { return i%50 == 25 }), nil)
				end(c, 1000)
			},
			kinds: []string{udpseq.KindUpstreamLoss},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				f := analyzetest.Finding(rep, udpseq.KindUpstreamLoss)
				if f.Severity != common.SeverityWarning || f.Peer != server4.String() ||
					!strings.HasPrefix(f.Summary, "2.00% of the UDP datagrams 203.0.113.50:5201 sent to this host (20 of 1000) never reached it") {
					t.Errorf("finding %+v", f)
				}
				if s := rep.Analyzers[0].Summary; s != "1 UDP test stream, 980 datagrams received; 2.00% missing from 203.0.113.50:5201" {
					t.Errorf("summary %q", s)
				}
			},
		},
		{
			name: "tail loss counted through the End record",
			build: func(c *analyzetest.Capture) {
				stream(c, server4, client4, seqs(970, nil), nil)
				end(c, 1000)
			},
			kinds: []string{udpseq.KindUpstreamLoss},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				if s := det.Streams[0]; s.Missing != 30 || s.LastSeq != 999 || s.BoundedBy != "end-record" {
					t.Errorf("stream %+v", s)
				}
				f := analyzetest.Finding(rep, udpseq.KindUpstreamLoss)
				if f.Severity != common.SeverityWarning || !strings.Contains(f.Evidence[0], "datagrams lost at the end are included") {
					t.Errorf("finding %+v", f)
				}
			},
		},
		{
			name: "upload gaps are not path loss",
			build: func(c *analyzetest.Capture) {
				stream(c, client4, server4, seqs(495, func(i int) bool { return i%100 == 50 }), nil)
				c.UDP(client4, server4, common.NewUDPControlPacket(500, 0), common.UDPControlPacketLen)
			},
			kinds: []string{udpseq.KindSentGaps},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				f := analyzetest.Finding(rep, udpseq.KindSentGaps)
				if f.Severity != common.SeverityInfo || !strings.HasPrefix(f.Summary, "10 datagrams this host stamped for 203.0.113.50:5201 are missing from the capture") {
					t.Errorf("finding %+v", f)
				}
				if s := det.Streams[0]; s.Sender != "local" || s.BoundedBy != "control" || s.Expected != 500 {
					t.Errorf("stream %+v", s)
				}
			},
		},
		{
			name: "reordering",
			build: func(c *analyzetest.Capture) {
				order := seqs(1000, nil)
				for i := 100; i < 1000; i += 100 {
					order[i-3], order[i-2], order[i-1], order[i] = order[i], order[i-3], order[i-2], order[i-1]
				}
				stream(c, server4, client4, order, nil)
			},
			kinds: []string{udpseq.KindReordered},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				f := analyzetest.Finding(rep, udpseq.KindReordered)
				if f.Severity != common.SeverityInfo || f.Summary != "2.70% of 203.0.113.50:5201's datagrams to this host arrived out of order (up to 3 positions)." {
					t.Errorf("finding %+v", f)
				}
				if s := det.Streams[0]; s.Reordered != 27 || s.Missing != 0 || s.Duplicates != 0 {
					t.Errorf("stream %+v", s)
				}
			},
		},
		{
			name: "duplicates",
			build: func(c *analyzetest.Capture) {
				order := seqs(500, nil)
				for i := 400; i > 0; i -= 100 {
					order = slices.Insert(order, i, order[i-1])
				}
				stream(c, server4, client4, order, nil)
			},
			kinds: []string{udpseq.KindDuplicated},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				f := analyzetest.Finding(rep, udpseq.KindDuplicated)
				if f.Summary != "4 datagrams from 203.0.113.50:5201 arrived twice: the path duplicates packets." {
					t.Errorf("finding %+v", f)
				}
				if s := det.Streams[0]; s.Duplicates != 4 || s.Received != 500 || s.Reordered != 0 {
					t.Errorf("stream %+v", s)
				}
			},
		},
		{
			name: "queue building from 1 to 150 ms",
			build: func(c *analyzetest.Capture) {
				stream(c, server4, client4, seqs(1000, nil), func(i int) time.Duration {
					return time.Millisecond + time.Duration(i)*149*time.Millisecond/999
				})
			},
			kinds: []string{udpseq.KindQueueing},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				f := analyzetest.Finding(rep, udpseq.KindQueueing)
				if f.Severity != common.SeverityWarning || f.Summary != "Datagrams from 203.0.113.50:5201 took up to 149 ms (95th percentile 142 ms) longer than the flow's fastest: a queue between the sender's application and this host (the sender's socket buffer or qdisc, or the path) fills under load." ||
					!strings.HasPrefix(f.Evidence[0], "delays are this capture's time minus 203.0.113.50:5201's send stamp;") ||
					f.Counts["p95_ms"] != 142 || f.Counts["max_ms"] != 149 {
					t.Errorf("finding %+v", f)
				}
				if s := det.Streams[0]; s.DelayMs.Base != 38 || s.DelayMs.Max != 149 {
					t.Errorf("stream delays %+v", s.DelayMs)
				}
			},
		},
		{
			name: "sequence restart starts a second stream",
			build: func(c *analyzetest.Capture) {
				stream(c, server4, client4, seqs(1100, nil), nil)
				stream(c, server4, client4, seqs(500, func(i int) bool { return i == 3 }), nil)
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				if len(det.Streams) != 2 || det.Streams[0].Expected != 1100 || det.Streams[0].Instance != 1 ||
					det.Streams[1].Expected != 500 || det.Streams[1].Missing != 1 || det.Streams[1].Instance != 2 {
					t.Errorf("streams %+v", det.Streams)
				}

				if len(rep.Findings) != 0 {
					t.Errorf("findings %+v", rep.Findings)
				}
			},
		},
		{
			name: "control packets and QUIC are not streams",
			build: func(c *analyzetest.Capture) {
				rng := rand.New(rand.NewPCG(1, 2))
				for range 100 {
					quic := make([]byte, 64)
					for i := range quic {
						quic[i] = byte(rng.UintN(256))
					}
					quic[0] = 0x40 | quic[0]&0x3f
					c.UDP(client4, netip.MustParseAddrPort("203.0.113.50:443"), quic, 1350)
					c.Advance(time.Millisecond)
				}
				for range 30 {
					c.UDP(client4, server4, common.NewUDPControlPacket(1000, 0), common.UDPControlPacketLen)
				}
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				if len(det.Streams) != 0 || det.Short != 0 {
					t.Errorf("detail %+v", det)
				}
			},
		},
		{
			name:  "IPv6 download with loss",
			local: client6.Addr(),
			build: func(c *analyzetest.Capture) {
				stream(c, server6, client6, seqs(1000, func(i int) bool { return i%20 == 7 }), nil)
			},
			kinds: []string{udpseq.KindUpstreamLoss},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det udpseq.Detail) {
				f := analyzetest.Finding(rep, udpseq.KindUpstreamLoss)
				if f.Severity != common.SeverityCritical || f.Peer != server6.String() ||
					!strings.HasPrefix(f.Summary, "5.00% of the UDP datagrams [2001:db8::50]:5201 sent to this host (50 of 1000)") ||
					!strings.Contains(f.Evidence[0], "not counted") {
					t.Errorf("finding %+v", f)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			tc.build(c)
			local := tc.local
			if !local.IsValid() {
				local = client4.Addr()
			}
			rep := analyzetest.Run(t, c, analyze.Options{LocalAddrs: []netip.Addr{local}}, udpseq.Factory)
			if got := analyzetest.Kinds(rep); !slices.Equal(got, tc.kinds) {
				t.Errorf("finding kinds %v, want %v", got, tc.kinds)
				for _, f := range rep.Findings {
					t.Logf("%s %s: %s %q", f.Severity, f.Kind, f.Summary, f.Evidence)
				}
			}
			var det udpseq.Detail
			analyzetest.Detail(t, rep, udpseq.Name, &det)
			tc.checks(t, rep, det)
		})
	}
}

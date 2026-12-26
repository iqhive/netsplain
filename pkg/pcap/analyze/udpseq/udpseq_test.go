package udpseq_test

import (
	"math/rand/v2"
	"net/netip"
	"runtime"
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

// Anyone can send a captured port datagrams with the stamp's flags and any
// sequence number. What the analyzer holds must follow the datagrams it was
// given, not the numbers written in them.
func TestForgedSequenceNumbersCostNoMemory(t *testing.T) {
	const (
		pairs   = 300
		farAway = 1<<24 - 1
		// Two datagrams' worth of numbers this far apart would fill a 2 MB
		// bitmap, 600 MB for all of them.
		limit = 32 << 20
	)
	for _, tc := range []struct {
		name  string
		build func(c *analyzetest.Capture)
	}{
		{"one flow that restarts", func(c *analyzetest.Capture) {
			for range pairs {
				stream(c, client4, server4, []uint32{0, farAway}, nil)
			}
		}},
		{"a source port each", func(c *analyzetest.Capture) {
			for i := range pairs {
				stream(c, netip.AddrPortFrom(client4.Addr(), uint16(20000+i)), server4, []uint32{0, farAway}, nil)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t)
			tc.build(c)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			rep := analyzetest.Run(t, c, analyze.Options{LocalAddrs: []netip.Addr{server4.Addr()}}, udpseq.Factory)
			runtime.ReadMemStats(&after)
			if used := after.TotalAlloc - before.TotalAlloc; used > limit {
				t.Errorf("analyzing %d datagrams allocated %d MB, want at most %d MB", 2*pairs, used>>20, limit>>20)
			}
			var det udpseq.Detail
			analyzetest.Detail(t, rep, udpseq.Name, &det)
			if det.Short != pairs || len(det.Streams) != 0 {
				t.Errorf("%d short streams and %d judged, want %d and none", det.Short, len(det.Streams), pairs)
			}
		})
	}
}

// Streams too short to judge still count: as short streams, and in the
// numbering of the ones that follow on the same flow.
func TestShortStreamsKeepTheirPlace(t *testing.T) {
	c := analyzetest.New(t)
	stream(c, server4, client4, []uint32{0, 2000}, nil)
	stream(c, server4, client4, seqs(1100, func(i int) bool { return i < 5 }), nil)
	stream(c, server4, client4, []uint32{0, 2000}, nil)
	stream(c, server4, client4, seqs(500, nil), nil)
	rep := analyzetest.Run(t, c, analyze.Options{LocalAddrs: []netip.Addr{client4.Addr()}}, udpseq.Factory)
	var det udpseq.Detail
	analyzetest.Detail(t, rep, udpseq.Name, &det)
	if det.Short != 2 || len(det.Streams) != 2 {
		t.Fatalf("%d short streams and %d judged, want 2 and 2", det.Short, len(det.Streams))
	}
	// A restarted stream began in view, so its missing first numbers were
	// lost.
	if a := det.Streams[0]; a.Instance != 2 || a.FirstSeq != 0 || a.Missing != 5 || a.Received != 1095 {
		t.Errorf("first judged stream %+v, want instance 2 with 5 of 1100 missing", a)
	}
	if b := det.Streams[1]; b.Instance != 4 || b.Expected != 500 || b.Missing != 0 {
		t.Errorf("second judged stream %+v, want instance 4 with 500 of 500", b)
	}
}

// Numbers far apart are still told apart, repeats of them still found, and
// one beyond the span a stream may cover is left out and marks the stream.
func TestSequenceNumbersFarApart(t *testing.T) {
	const span = 1 << 24
	order := []uint32{1 << 20}
	for i := range uint32(30) {
		order = append(order, 1<<20+i*400_000+1)
	}
	order = append(order, 1<<20+400_001, 1<<20-64, 1<<20-64, 1<<20+span)
	c := analyzetest.New(t)
	stream(c, server4, client4, order, nil)
	rep := analyzetest.Run(t, c, analyze.Options{LocalAddrs: []netip.Addr{client4.Addr()}}, udpseq.Factory)
	var det udpseq.Detail
	analyzetest.Detail(t, rep, udpseq.Name, &det)
	if len(det.Streams) != 1 {
		t.Fatalf("%d streams, want 1", len(det.Streams))
	}
	s := det.Streams[0]
	if s.Received != 32 || s.Duplicates != 2 || s.Reordered != 1 || s.FirstSeq != 1<<20-64 || s.LastSeq != 1<<20+29*400_000+1 || !s.Lossy {
		t.Errorf("stream %+v, want 32 received, 2 duplicates, 1 reordered, and the number past the span left out", s)
	}
}

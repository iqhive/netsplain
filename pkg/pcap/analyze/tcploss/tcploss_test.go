package tcploss_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/tcploss"
)

var (
	client4 = netip.MustParseAddrPort("192.0.2.5:51234")
	server4 = netip.MustParseAddrPort("203.0.113.50:5201")
	client6 = netip.MustParseAddrPort("[2001:db8::5]:51234")
	server6 = netip.MustParseAddrPort("[2001:db8::50]:5201")
)

const (
	seg = 1448
	rtt = 20 * time.Millisecond
)

// handshake opens conn with an RTT of about rtt as seen from the client.
func handshake(c *analyzetest.Capture, conn *analyzetest.TCPConn, synData int, o ...analyzetest.SegOption) {
	conn.SYN(synData, o...)
	c.Advance(rtt)
	conn.SYNACK(synData > 0)
	conn.ACK(true)
}

// send writes n full segments from one side, the other acking every
// second one, and returns the relative sequence of each.
func send(conn *analyzetest.TCPConn, fromClient bool, n int) []uint32 {
	rels := make([]uint32, 0, n)
	for i := range n {
		rels = append(rels, conn.Data(fromClient, seg))
		if i%2 == 1 {
			conn.ACK(!fromClient)
		}
	}
	return rels
}

// burst writes n full segments from one side without ACKs from the other.
func burst(conn *analyzetest.TCPConn, fromClient bool, n int) []uint32 {
	rels := make([]uint32, 0, n)
	for range n {
		rels = append(rels, conn.Data(fromClient, seg))
	}
	return rels
}

// recoverFast has the receiver report rel missing with three duplicate
// ACKs carrying SACK for what followed, and the sender resend it.
func recoverFast(conn *analyzetest.TCPConn, fromClient bool, rel uint32) {
	next := conn.Next(fromClient)
	conn.AckTo(!fromClient, rel)
	for range 3 {
		conn.AckTo(!fromClient, rel, analyzetest.SACK([2]uint32{rel + seg, next}))
	}
	conn.Resend(fromClient, rel, seg)
	conn.AckTo(!fromClient, next)
}

// holdBack is a path that delays one data segment: the original arrives
// late with its own TSval, behind segments sent after it.
type holdBack struct {
	c    *analyzetest.Capture
	seq  uint32
	held *analyzetest.Segment
}

func (h *holdBack) Write(s analyzetest.Segment) {
	if h.held == nil && s.TCP != nil && s.TCP.Seq == h.seq && s.PayloadLen > 0 {
		h.held = &s
		return
	}
	h.c.Write(s)
}

func (h *holdBack) release() {
	s := *h.held
	s.Time = h.c.Now()
	h.c.Write(s)
}

// tailLoss sends one flight on a 150 ms path whose last segment's ACK is
// late, so the sender probes it after 2*RTT + 2 ms, as Linux's tail-loss
// probe does. With rto the probe gets no answer either and the timer
// resends the segment once more, an RTO after the probe.
func tailLoss(c *analyzetest.Capture, rto bool) {
	const long = 150 * time.Millisecond
	conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.Step(10*time.Microsecond))
	conn.SYN(0)
	c.Advance(long)
	conn.SYNACK(false)
	conn.ACK(true)
	rels := burst(conn, true, 10)
	c.Advance(long)
	conn.AckTo(false, rels[9])
	c.Advance(long + 2*time.Millisecond)
	conn.Resend(true, rels[9], seg)
	if rto {
		c.Advance(400 * time.Millisecond)
		conn.Resend(true, rels[9], seg)
	}
	c.Advance(long)
	conn.AckTo(false, conn.Next(true))
}

// hostDrop is a download in which this host's stack drops a segment the
// capture saw arrive, twice: its ACKs stop below the segment while they
// SACK what followed, and the server resends it. With dsack this host
// reports the resent copy as a duplicate instead, so it had kept the
// segment after all.
func hostDrop(c *analyzetest.Capture, dsack bool) {
	conn := analyzetest.NewTCP(c, c, client4, server4)
	handshake(c, conn, 0)
	for range 2 {
		send(conn, false, 40)
		rel := conn.Data(false, seg)
		for range 3 {
			conn.Data(false, seg)
			conn.AckTo(true, rel, analyzetest.SACK([2]uint32{rel + seg, conn.Next(false)}))
		}
		c.Advance(rtt)
		conn.Resend(false, rel, seg)
		switch {
		case dsack:
			conn.ACK(true, analyzetest.SACK([2]uint32{rel, rel + seg}))

		default:
			conn.ACK(true)
		}
	}
}

func dir(t *testing.T, fd tcploss.FlowDetail, from string) tcploss.DirectionDetail {
	t.Helper()
	for _, d := range fd.Directions {
		if d.From == from {
			return d
		}
	}
	t.Fatalf("no %s direction in %+v", from, fd)
	return tcploss.DirectionDetail{}
}

func TestTCPLoss(t *testing.T) {
	local4 := []netip.Addr{client4.Addr()}
	for _, tc := range []struct {
		name   string
		opts   []analyzetest.Option
		local  []netip.Addr
		build  func(c *analyzetest.Capture)
		kinds  []string // exactly these finding kinds, in report order
		checks func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail)
	}{
		{
			name: "clean upload",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				send(conn, true, 200)
				conn.ACK(false)
				conn.FIN(true)
				conn.FIN(false)
				conn.ACK(true)
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				fd := det.Flows[0]
				if fd.RTTSource != "handshake" || fd.RTTMs < 20 || fd.RTTMs > 21 || !fd.Handshake || !fd.WScaleKnown || fd.MSS != 1460 || fd.SegmentBytes != seg {
					t.Errorf("flow %+v", fd)
				}
				up := dir(t, fd, "client")
				if up.DataBytes != 200*seg || up.RetransBytes != 0 || up.Holes != 0 || up.Sender != "local" || !up.FIN {
					t.Errorf("upload %+v", up)
				}
				if s := rep.Analyzers[0].Summary; !strings.Contains(s, "1 TCP connection,") || !strings.Contains(s, "retransmitted 0.00% (this host)") || !strings.Contains(s, "RTT 20.") {
					t.Errorf("summary %q", s)
				}
			},
		},
		{
			name: "2% upload loss recovered by fast retransmit",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				for range 2 {
					rels := burst(conn, true, 50)
					recoverFast(conn, true, rels[10])
				}
			},
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindRetransmissions)
				if f.Severity != common.SeverityWarning || f.Peer != server4.String() ||
					!strings.HasPrefix(f.Summary, "This host retransmitted 2.00% of the bytes it sent to 203.0.113.50:5201 (2.83 KB of 141.41 KB, about 2 segments) on 1 connection") {
					t.Errorf("finding %+v", f)
				}
				if !strings.HasPrefix(f.Evidence[0], "2 fast retransmissions") || !strings.Contains(f.Evidence[len(f.Evidence)-1], "--analyze-pcap-peer") {
					t.Errorf("evidence %q", f.Evidence)
				}
				up := dir(t, det.Flows[0], "client")
				if up.RetransPackets != 2 || up.FastRetrans != 2 || up.RetransMSSSegmentsEst != 2 || up.DupACKRuns != 2 || up.MaxDupACKRun != 3 || up.SACKAcks != 6 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "RTO after 300 ms of silence",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				rels := burst(conn, true, 10)
				conn.AckTo(false, rels[9])
				c.Advance(300 * time.Millisecond)
				conn.Resend(true, rels[9], seg)
				conn.ACK(false)
			},
			kinds: []string{tcploss.KindRetransmissions, tcploss.KindRTOStalls},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindRTOStalls)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "1 retransmission timeout stalled 1 connection to 203.0.113.50:5201 for 300 ms in total") {
					t.Errorf("finding %+v", f)
				}
				up := dir(t, det.Flows[0], "client")
				if up.RTORetrans != 1 || up.RTOEvents != 1 || up.FastRetrans != 0 || up.RTOStallMs < 300 || up.RTOStallMs > 301 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name:  "tail-loss probe on a 150 ms path is not an RTO",
			build: func(c *analyzetest.Capture) { tailLoss(c, false) },
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if up := dir(t, det.Flows[0], "client"); up.ProbeRetrans != 1 || up.RTORetrans != 0 || up.RTOEvents != 0 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "tail-loss probe on a loaded path is not an RTO",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.Step(10*time.Microsecond))
				handshake(c, conn, 0)
				rels := burst(conn, true, 10)
				c.Advance(150 * time.Millisecond)
				conn.AckTo(false, rels[5])
				c.Advance(300 * time.Millisecond)
				conn.Resend(true, rels[9], seg)
				c.Advance(150 * time.Millisecond)
				conn.AckTo(false, conn.Next(true))
			},
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if up := dir(t, det.Flows[0], "client"); up.ProbeRetrans != 1 || up.RTORetrans != 0 || up.RTOEvents != 0 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name:  "RTO after a tail-loss probe on a 150 ms path",
			build: func(c *analyzetest.Capture) { tailLoss(c, true) },
			kinds: []string{tcploss.KindRetransmissions, tcploss.KindRTOStalls},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindRTOStalls)
				if !strings.HasPrefix(f.Summary, "1 retransmission timeout stalled 1 connection to 203.0.113.50:5201 for 400 ms in total") {
					t.Errorf("finding %+v", f)
				}
				if up := dir(t, det.Flows[0], "client"); up.ProbeRetrans != 1 || up.RTORetrans != 1 || up.RTOEvents != 1 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "SACK blocks in another sequence space are not D-SACKs",
			build: func(c *analyzetest.Capture) {
				const off = 0x90000000
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				for range 2 {
					rels := burst(conn, true, 50)
					lost, next := rels[10], conn.Next(true)
					conn.AckTo(false, lost)
					for range 3 {
						conn.AckTo(false, lost, analyzetest.SACK([2]uint32{lost + seg + off, next + off}))
					}
					conn.Resend(true, lost, seg)
					conn.AckTo(false, next)
				}
			},
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindRetransmissions)
				if f.Severity != common.SeverityWarning || f.Counts["dsack_bytes"] != 0 ||
					!slices.ContainsFunc(f.Evidence, func(e string) bool {
						return strings.HasPrefix(e, "6 of 6 SACK blocks from 203.0.113.50:5201 lay outside the bytes sent")
					}) {
					t.Errorf("finding %+v", f)
				}
				if up := dir(t, det.Flows[0], "client"); up.DSACKBytes != 0 || up.SACKBlocksInvalid != 6 || up.FastRetrans != 2 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "a few spurious retransmissions in a long upload are no finding",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				for range 10 {
					send(conn, true, 1200)
					first := conn.Data(true, seg)
					conn.Resend(true, first, seg)
					conn.ACK(false)
					conn.ACK(false, analyzetest.SACK([2]uint32{first, first + seg}))
				}
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if up := dir(t, det.Flows[0], "client"); up.DSACKBytes != 10*seg || up.RetransBytes != 10*seg {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "D-SACK shows the retransmissions were spurious",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				for range 20 {
					first := conn.Data(true, seg)
					for range 4 {
						conn.Data(true, seg)
					}

					c.Advance(300 * time.Millisecond)
					conn.Resend(true, first, seg)
					conn.ACK(false)
					conn.ACK(false, analyzetest.SACK([2]uint32{first, first + seg}))
				}
			},

			kinds: []string{tcploss.KindRTOStalls, tcploss.KindSpurious},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindSpurious)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "100.0% of this host's retransmissions to 203.0.113.50:5201 were unnecessary") {
					t.Errorf("finding %+v", f)
				}
				r := analyzetest.Finding(rep, tcploss.KindRTOStalls)
				if !strings.Contains(strings.Join(r.Evidence, "\n"), "D-SACK") {
					t.Errorf("RTO evidence %q", r.Evidence)
				}
				if up := dir(t, det.Flows[0], "client"); up.DSACKBytes != 20*seg || up.RTORetrans != 20 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "download gap filled after an RTT is upstream loss",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				burst(conn, false, 20)
				lost := conn.Lose(false, seg)
				burst(conn, false, 29)
				next := conn.Next(false)
				for range 3 {
					conn.AckTo(true, lost, analyzetest.SACK([2]uint32{lost + seg, next}))
				}
				c.Advance(rtt)
				conn.Resend(false, lost, seg)
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindUpstreamLoss},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindUpstreamLoss)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "2.00% of the bytes 203.0.113.50:5201 sent to this host were lost before reaching it (1.41 KB in 1 gap later filled by retransmissions) on 1 connection") {
					t.Errorf("finding %+v", f)
				}
				down := dir(t, det.Flows[0], "server")
				if down.Sender != "remote" || down.Holes != 1 || down.FilledLateBytes != seg || down.FilledReordered != 0 || down.RetransBytes != seg || down.FastRetrans != 1 || down.DuplicateBytesReceived != 0 {
					t.Errorf("download %+v", down)
				}
				if s := rep.Analyzers[0].Summary; !strings.Contains(s, "2.00% lost upstream") {
					t.Errorf("summary %q", s)
				}
			},
		},
		{
			name: "gap filled within a quarter RTT is reordering",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.Timestamps(false))
				handshake(c, conn, 0)
				burst(conn, false, 20)
				late := conn.Lose(false, seg)
				burst(conn, false, 29)
				c.Advance(rtt / 4)
				conn.Resend(false, late, seg)
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindReordering},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindReordering)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "2.00% of 203.0.113.50:5201's data segments to this host arrived out of order (about 1 segment, the original after later ones, not a retransmission)") {
					t.Errorf("finding %+v", f)
				}
				if down := dir(t, det.Flows[0], "server"); down.FilledReordered != 1 || down.FilledLateBytes != 0 || down.RetransBytes != 0 {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name: "reordering under GRO is counted per segment",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.Timestamps(false))
				handshake(c, conn, 0)
				for range 10 {
					conn.Data(false, 44*1460)
				}
				late := conn.Lose(false, 1460)
				for range 10 {
					conn.Data(false, 44*1460)
				}
				c.Advance(rtt / 4)
				conn.Resend(false, late, 1460)
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindReordering},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindReordering)
				if f.Severity != common.SeverityInfo || f.Counts["data_segments_est"] != 881 ||
					!strings.HasPrefix(f.Summary, "0.11% of 203.0.113.50:5201's data segments to this host arrived out of order") {
					t.Errorf("finding %+v", f)
				}
			},
		},
		{
			name: "original delayed by two RTTs is reordering, not loss",
			build: func(c *analyzetest.Capture) {
				hb := &holdBack{c: c}
				conn := analyzetest.NewTCP(hb, c, client4, server4)
				handshake(c, conn, 0)
				burst(conn, false, 20)
				delayed := conn.Next(false)
				hb.seq = conn.ISN(false) + delayed
				burst(conn, false, 30)
				next := conn.Next(false)
				for range 3 {
					conn.AckTo(true, delayed, analyzetest.SACK([2]uint32{delayed + seg, next}))
				}
				c.Advance(2 * rtt)
				hb.release()
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindReordering},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if down := dir(t, det.Flows[0], "server"); down.FilledReordered != 1 || down.FilledLateBytes != 0 || down.RetransBytes != 0 || down.DataBytes != 50*seg {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name: "original arriving after its retransmission is reordering, not loss",
			build: func(c *analyzetest.Capture) {
				hb := &holdBack{c: c}
				conn := analyzetest.NewTCP(hb, c, client4, server4)
				handshake(c, conn, 0)
				burst(conn, false, 20)
				delayed := conn.Next(false)
				hb.seq = conn.ISN(false) + delayed
				burst(conn, false, 30)
				next := conn.Next(false)
				for range 3 {
					conn.AckTo(true, delayed, analyzetest.SACK([2]uint32{delayed + seg, next}))
				}
				c.Advance(rtt)
				conn.Resend(false, delayed, seg)
				conn.ACK(true)
				c.Advance(rtt / 2)
				hb.release()
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindReordering, tcploss.KindSpurious},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				down := dir(t, det.Flows[0], "server")
				if down.FilledLateBytes != 0 || down.FilledReordered != 1 || down.RetransBytes != seg || down.DuplicateBytesReceived != seg {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name:  "segment this host dropped after the capture point",
			build: func(c *analyzetest.Capture) { hostDrop(c, false) },
			kinds: []string{tcploss.KindDroppedHere},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindDroppedHere)
				if f.Severity != common.SeverityWarning ||
					!strings.HasPrefix(f.Summary, "This host dropped 2.83 KB (2.27%) of what 203.0.113.50:5201 sent it after the capture saw it arrive, in 2 ranges on 1 connection") ||
					!strings.Contains(f.FixHint, "TcpExtTCPRcvQDrop") {
					t.Errorf("finding %+v", f)
				}
				if down := dir(t, det.Flows[0], "server"); down.DroppedAfterCaptureBytes != 2*seg || down.DuplicateBytesReceived != 2*seg || down.FastRetrans != 2 {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name:  "a copy this host D-SACKs was a spurious retransmission",
			build: func(c *analyzetest.Capture) { hostDrop(c, true) },
			kinds: []string{tcploss.KindSpurious},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if down := dir(t, det.Flows[0], "server"); down.DroppedAfterCaptureBytes != 0 || down.DuplicateBytesReceived != 2*seg || down.DSACKBytes != 2*seg {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name: "gap the local receiver acknowledged is a capture gap",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				burst(conn, false, 20)
				conn.Lose(false, seg)
				burst(conn, false, 29)
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindCaptureGaps},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindCaptureGaps)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "The capture missed 1.41 KB in 1 gap that the receiver acknowledged") {
					t.Errorf("finding %+v", f)
				}
				if down := dir(t, det.Flows[0], "server"); down.CaptureMissedBytes != seg || down.FilledLateBytes != 0 || down.UnfilledBytes != 0 {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name: "BIG TCP super-segments leave no gaps",
			opts: []analyzetest.Option{analyzetest.WithSnapLen(262144)},
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				for range 10 {
					conn.Data(false, 100_000)
					conn.ACK(true)
				}
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if down := dir(t, det.Flows[0], "server"); down.DataBytes != 1_000_000 || down.CaptureMissedBytes != 0 {
					t.Errorf("download %+v, want 1000000 bytes and none missed", down)
				}
			},
		},
		{
			name: "zero-window episode",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				send(conn, false, 20)
				conn.ACK(true, analyzetest.Window(0))
				c.Advance(150 * time.Millisecond)
				conn.ACK(true)
				send(conn, false, 20)
			},
			kinds: []string{tcploss.KindZeroWindow},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindZeroWindow)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "This host advertised a zero receive window once on 1 connection, 150 ms in total") {
					t.Errorf("finding %+v", f)
				}
				if down := dir(t, det.Flows[0], "server"); down.ZeroWindowEvents != 1 || down.ZeroWindowMs < 150 || down.ZeroWindowMs > 151 {
					t.Errorf("download %+v", down)
				}
			},
		},
		{
			name: "upload limited by a 12.5 KB window (scale 7)",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				for range 60 {
					for range 9 {
						conn.Data(true, seg)
					}
					c.Advance(10 * time.Millisecond)
					conn.ACK(false, analyzetest.Window(100))
				}
			},
			kinds: []string{tcploss.KindWindowLimited},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindWindowLimited)
				if f.Severity != common.SeverityWarning || !strings.HasPrefix(f.Summary, "Sending to 203.0.113.50:5201 was limited by its receive window 9") {
					t.Errorf("finding %+v", f)
				}
				up := dir(t, det.Flows[0], "client")
				if up.WindowLimitedPct < 90 || up.WindowLimitedMs < 590 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "retransmission across the sequence wrap",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.ISNs(0xFFFFF000, 5000))
				handshake(c, conn, 0)
				rels := burst(conn, true, 10)

				recoverFast(conn, true, rels[2])
				conn.FIN(true)
				conn.FIN(false)
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				up := dir(t, det.Flows[0], "client")
				if up.DataBytes != 10*seg || up.RetransBytes != seg || up.Holes != 0 || up.CaptureMissedBytes != 0 || up.FastRetrans != 1 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "connection that started before the capture",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)

				for range 10 {
					conn.Data(true, seg)
					c.Advance(rtt)
					conn.ACK(false)
				}
				rels := burst(conn, true, 5)
				next := conn.Next(true)
				c.Advance(rtt)
				conn.AckTo(false, rels[1])
				for range 3 {
					conn.AckTo(false, rels[1], analyzetest.SACK([2]uint32{rels[2], next}))
				}
				conn.Resend(true, rels[1], seg)
				c.Advance(rtt)
				conn.AckTo(false, next)
			},
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				fd := det.Flows[0]
				if fd.Handshake || fd.WScaleKnown || fd.RTTSource != "timestamps" || fd.RTTMs < 19 || fd.RTTMs > 22 || !fd.MSSAssumed || fd.MSS != 1460 {
					t.Errorf("flow %+v", fd)
				}
				up := dir(t, fd, "client")
				if up.DataBytes != 15*seg || up.RetransBytes != seg || up.FastRetrans != 1 || up.Holes != 0 || up.WindowLimitedMs != 0 {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "TFO SYN data the server declined is resent, not retransmitted",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				conn.SYN(1000, analyzetest.TFOCookie(8))
				c.Advance(rtt)
				conn.SYNACK(false)
				conn.ACK(true)
				conn.Resend(true, 1, 1000)
				send(conn, true, 20)
				conn.ACK(false)
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				up := dir(t, det.Flows[0], "client")
				if up.TFOSYNDataResentBytes != 1000 || up.RetransBytes != 0 || up.RetransPackets != 0 || up.DataBytes != 1000+20*seg {
					t.Errorf("upload %+v", up)
				}
			},
		},
		{
			name: "reset injected with the wrong TTL",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.ServerTTL(52))
				handshake(c, conn, 0)
				send(conn, false, 10)
				conn.RST(false, analyzetest.TTL(61))
			},
			kinds: []string{tcploss.KindResetInjected},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindResetInjected)
				if f.Severity != common.SeverityCritical ||
					f.Summary != "A reset on tcp 192.0.2.5:51234>203.0.113.50:5201 claimed to come from 203.0.113.50:5201 but arrived with TTL 61 while 203.0.113.50:5201's packets arrive with TTL 52: a box on the path (about 9 hops closer) injected it." {
					t.Errorf("finding %+v", f)
				}
				rs := det.Flows[0].Resets
				if len(rs) != 1 || rs[0].From != "server" || rs[0].Phase != "data" || !rs[0].Injected || rs[0].ExpectedTTL != 52 {
					t.Errorf("resets %+v", rs)
				}
			},
		},
		{
			name: "investigation trial is excluded",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 200, analyzetest.Prefix([]byte(common.TrialRequestPrefix)))
				rels := burst(conn, true, 20)
				recoverFast(conn, true, rels[3])
				conn.RST(true)
			},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				if det.Excluded["investigation trial"] != 1 || det.Totals.Connections != 0 || len(det.Flows) != 1 || det.Flows[0].Excluded != "investigation trial" || !det.Flows[0].Trial {
					t.Errorf("detail %+v", det)
				}
			},
		},
		{
			name:  "IPv6 download over VLAN",
			opts:  []analyzetest.Option{analyzetest.WithVLAN(100)},
			local: []netip.Addr{client6.Addr()},
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client6, server6)
				handshake(c, conn, 0)
				burst(conn, false, 20)
				lost := conn.Lose(false, 1428)
				for range 29 {
					conn.Data(false, 1428)
				}
				next := conn.Next(false)
				for range 3 {
					conn.AckTo(true, lost, analyzetest.SACK([2]uint32{lost + 1428, next}))
				}
				c.Advance(rtt)
				conn.Resend(false, lost, 1428)
				conn.ACK(true)
			},
			kinds: []string{tcploss.KindUpstreamLoss},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				f := analyzetest.Finding(rep, tcploss.KindUpstreamLoss)
				if f.Peer != server6.String() || !strings.Contains(f.Summary, "[2001:db8::50]:5201 sent to this host") {
					t.Errorf("finding %+v", f)
				}
				fd := det.Flows[0]
				if down := dir(t, fd, "server"); fd.MSS != 1440 || fd.SegmentBytes != 1428 || down.FilledLateBytes != 1428 || down.DataBytes != 20*seg+30*1428 {
					t.Errorf("flow %+v", fd)
				}
			},
		},
		{
			name: "64 KB TSO segment and one MSS retransmission",
			build: func(c *analyzetest.Capture) {
				conn := analyzetest.NewTCP(c, c, client4, server4)
				handshake(c, conn, 0)
				conn.Data(true, 65483)
				recoverFast(conn, true, 1)
			},
			kinds: []string{tcploss.KindRetransmissions},
			checks: func(t *testing.T, rep *common.PCAPAnalysis, det tcploss.Detail) {
				up := dir(t, det.Flows[0], "client")
				if up.DataBytes != 65483 || up.DataPackets != 1 || up.RetransBytes != seg || up.RetransMSSSegmentsEst != 1 {
					t.Errorf("upload %+v", up)
				}
				f := analyzetest.Finding(rep, tcploss.KindRetransmissions)
				if !strings.HasPrefix(f.Summary, "This host retransmitted 2.21% of the bytes") {
					t.Errorf("finding %+v", f)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t, tc.opts...)
			tc.build(c)
			local := tc.local
			if local == nil {
				local = local4
			}
			rep := analyzetest.Run(t, c, analyze.Options{LocalAddrs: local}, tcploss.Factory)
			if got := analyzetest.Kinds(rep); !slices.Equal(got, tc.kinds) {
				t.Errorf("finding kinds %v, want %v", got, tc.kinds)
				for _, f := range rep.Findings {
					t.Logf("%s %s: %s %q", f.Severity, f.Kind, f.Summary, f.Evidence)
				}
			}
			var det tcploss.Detail
			analyzetest.Detail(t, rep, tcploss.Name, &det)
			if len(det.Flows) == 0 {
				t.Fatalf("no flows in the detail")
			}
			if tc.checks != nil {
				tc.checks(t, rep, det)
			}
		})
	}
}

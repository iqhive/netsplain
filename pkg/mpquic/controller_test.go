package mpquic

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	mpq "github.com/qoke/mp-quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

func byteCount(n uint64) *mpq.ByteCount { b := mpq.ByteCount(n); return &b }

// The wrapper keeps each path's highest window and bytes in flight until a
// leg boundary resets them; the controller itself keeps only the latest.
func TestStatsControllerPeaks(t *testing.T) {
	ctrl, err := newController(common.MPQUICSchedulerRoundRobin)
	if err != nil {
		t.Fatal(err)
	}
	// The connection registers paths with its controller after validation.
	const id = mpq.PathID(0)
	ctrl.RegisterPath(mpq.PathInfo{
		ID:         id,
		LocalAddr:  &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 40000},
		RemoteAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 5203},
	})
	ctrl.UpdatePathState(id, mpq.PathStateUpdate{CongestionWindow: byteCount(100_000), BytesInFlight: byteCount(60_000)})
	ctrl.UpdatePathState(id, mpq.PathStateUpdate{CongestionWindow: byteCount(40_000), BytesInFlight: byteCount(0)})

	rtt := 5 * time.Millisecond
	ctrl.UpdatePathState(id, mpq.PathStateUpdate{SmoothedRTT: &rtt})

	paths := controllerPaths(ctrl, nil, false)
	if len(paths) != 1 {
		t.Fatalf("paths %+v", paths)
	}
	p := paths[0]
	if p.cwnd != 40_000 || p.inFlight != 0 || p.peakCwnd != 100_000 || p.peakInFlight != 60_000 || p.srtt != rtt {
		t.Fatalf("end and peak figures %+v", p)
	}
	if p.local != ap("10.0.0.1:40000") || p.remote != ap("192.0.2.10:5203") {
		t.Errorf("tuple %+v", p)
	}

	if again := controllerPaths(ctrl, nil, true)[0]; again.peakCwnd != 100_000 {
		t.Errorf("peak lost before the boundary: %+v", again)
	}
	next := controllerPaths(ctrl, nil, false)[0]
	if next.peakCwnd != 40_000 || next.peakInFlight != 0 {
		t.Errorf("after a boundary the peak restarts from the latest values: %+v", next)
	}
	ctrl.UpdatePathState(id, mpq.PathStateUpdate{CongestionWindow: byteCount(50_000), BytesInFlight: byteCount(10_000)})
	if p := controllerPaths(ctrl, nil, false)[0]; p.peakCwnd != 50_000 || p.peakInFlight != 10_000 {
		t.Errorf("new leg's peak %+v", p)
	}
	if controllerPaths(nil, nil, true) != nil {
		t.Error("no controller, no paths")
	}
}

// The upload leg's window is the client's (its controller); the download
// leg's is the server's (its matched flow), and none is claimed when the
// server's counters could not be matched.
func TestBuildLegPathsWindow(t *testing.T) {
	tuples, from, to, server := statsFixture()
	to.paths[0].cwnd, to.paths[0].inFlight, to.paths[0].peakCwnd, to.paths[0].peakInFlight = 30_000, 1_000, 90_000, 80_000
	server[0].CwndBytes, server[0].BytesInFlight, server[0].PeakCwndBytes, server[0].PeakBytesInFlight = 70_000, 0, 200_000, 150_000

	up := buildLegPaths(common.DirectionUpload, from, to, tuples, server, 2, time.Time{})
	if p := up[0]; p.CwndBytes != 30_000 || p.BytesInFlight != 1_000 || p.PeakCwndBytes != 90_000 || p.PeakBytesInFlight != 80_000 {
		t.Errorf("upload window must be the client's: %+v", p)
	}
	if p := up[1]; p.CwndBytes != 0 || p.PeakCwndBytes != 0 {
		t.Errorf("a path without figures reports none: %+v", p)
	}

	down := buildLegPaths(common.DirectionDownload, from, to, tuples, server, 2, time.Time{})
	if p := down[0]; p.CwndBytes != 70_000 || p.BytesInFlight != 0 || p.PeakCwndBytes != 200_000 || p.PeakBytesInFlight != 150_000 {
		t.Errorf("download window must be the server's: %+v", p)
	}

	for i := range server {
		server[i].Remote = "203.0.113.9:6" + server[i].Remote[len(server[i].Remote)-4:]
		server[i].PathID = nil
	}
	nat := buildLegPaths(common.DirectionDownload, from, to, tuples, server, 2, time.Time{})
	if p := nat[0]; p.CwndBytes != 0 || p.PeakCwndBytes != 0 {
		t.Errorf("unmatched download path must not borrow the client's window: %+v", p)
	}
}

// The server's per-tuple report carries its controller's window for the
// path using the tuple.
func TestLegFlowsWindow(t *testing.T) {
	s, err := listenSocket("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local := netip.MustParseAddr("192.0.2.10")
	r0 := ap("10.0.1.1:40000")
	to := Snapshot{
		flows: map[flowKey]flowCount{{local, r0}: {txPackets: 10, rxPackets: 5}},
		paths: []pathStat{{id: 0, remote: r0, cwnd: 64_000, inFlight: 2_000, peakCwnd: 128_000, peakInFlight: 120_000}},
	}
	flows := legFlows(s, Snapshot{}, to)
	if len(flows) != 1 {
		t.Fatalf("flows %+v", flows)
	}
	if f := flows[0]; f.CwndBytes != 64_000 || f.BytesInFlight != 2_000 || f.PeakCwndBytes != 128_000 || f.PeakBytesInFlight != 120_000 {
		t.Errorf("flow window %+v", f)
	}
}

// Through the fork: a transfer leaves path 0 with a congestion window in
// the client's leg snapshot, with its peak at least the end sample. This
// is what proves the fork's observer reaches the wrapper's
// UpdatePathState (it looks the method up on the controller it was given).
func TestCongestionWindowThroughFork(t *testing.T) {
	l := startEchoListener(t, "127.0.0.1:0")
	c := dialTest(t, listenerAddr(l, "127.0.0.1"))
	if !c.Negotiated() {
		t.Fatal("multipath not negotiated")
	}
	msg := strings.Repeat("window ", 150_000)
	if got := echo(t, c, msg); len(got) != len(msg) {
		t.Fatalf("echoed %d bytes, want %d", len(got), len(msg))
	}
	snap := c.legSnapshot()
	if len(snap.paths) == 0 {
		t.Fatal("no controller paths")
	}
	p := snap.paths[0]
	if p.cwnd == 0 || p.peakCwnd < p.cwnd || p.peakInFlight == 0 {
		t.Fatalf("path 0 window not captured: %+v", p)
	}

	if next := controllerPaths(c.ctrl, c.conn.Paths(), false)[0]; next.peakCwnd > max(next.cwnd, p.cwnd) {
		t.Errorf("peak survived the leg boundary: %+v (end %d)", next, p.cwnd)
	}
}

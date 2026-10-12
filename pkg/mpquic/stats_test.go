package mpquic

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// Two client paths, the server's flows for both in the server's view
// (remote = client tuple), one leg each way.
func statsFixture() (tuples []pathStat, from, to Snapshot, server []common.MPQUICFlow) {
	srv := ap("192.0.2.10:5203")
	p0 := pathStat{id: 0, local: ap("10.0.0.1:40000"), remote: srv}
	p1 := pathStat{id: 1, local: ap("10.0.1.1:40000"), remote: srv}
	tuples = []pathStat{p0, p1}
	k0 := flowKey{local: p0.local.Addr(), remote: srv}
	k1 := flowKey{local: p1.local.Addr(), remote: srv}
	from = Snapshot{flows: map[flowKey]flowCount{
		k0: {txPackets: 10, txBytes: 10_000, rxPackets: 5, rxBytes: 500},
	}}
	t0 := time.Unix(100, 0)
	to = Snapshot{
		flows: map[flowKey]flowCount{
			k0: {txPackets: 1010, txBytes: 1_010_000, rxPackets: 505, rxBytes: 50_500, firstTx: t0.Add(time.Millisecond).UnixNano(), firstRx: t0.Add(2 * time.Millisecond).UnixNano()},
			k1: {txPackets: 3000, txBytes: 3_000_000, rxPackets: 1500, rxBytes: 150_000, firstTx: t0.Add(30 * time.Millisecond).UnixNano(), firstRx: t0.Add(31 * time.Millisecond).UnixNano()},
		},
		paths: []pathStat{
			{id: 0, local: p0.local, remote: srv, lost: 4, srtt: 10 * time.Millisecond, rttvar: time.Millisecond},
			{id: 1, local: p1.local, remote: srv, lost: 40, srtt: 40 * time.Millisecond, rttvar: 4 * time.Millisecond},
		},
	}
	id0, id1 := uint32(0), uint32(1)
	server = []common.MPQUICFlow{
		{Local: "192.0.2.10:5203", Remote: "10.0.0.1:40000", TxPackets: 500, TxBytes: 50_000, RxPackets: 998, RxBytes: 998_000, PathID: &id0, DeclaredLost: 1, SRTTMs: 11},
		{Local: "192.0.2.10:5203", Remote: "10.0.1.1:40000", TxPackets: 1500, TxBytes: 150_000, RxPackets: 3000, RxBytes: 3_000_000, PathID: &id1, DeclaredLost: 2, SRTTMs: 41},
	}
	return tuples, from, to, server
}

func TestBuildLegPathsUpload(t *testing.T) {
	tuples, from, to, server := statsFixture()
	paths := buildLegPaths(common.DirectionUpload, from, to, tuples, server, 2, time.Unix(100, 0))
	if len(paths) != 2 {
		t.Fatalf("paths = %+v", paths)
	}
	p0, p1 := paths[0], paths[1]
	if p0.PacketsSent != 1000 || p0.BytesSent != 1_000_000 || p0.PacketsReceived != 998 || p0.BytesReceived != 998_000 {
		t.Errorf("path 0 counts %+v", p0)
	}
	if !p0.PeerMatched || p0.RealLost != 2 || p0.DeclaredLost != 4 || p0.SRTTMs != 10 || p0.RTTVarMs != 1 {
		t.Errorf("path 0 loss/rtt %+v", p0)
	}
	if p1.RealLost != 0 || p1.DeclaredLost != 40 || p1.SRTTMs != 40 {
		t.Errorf("path 1 %+v", p1)
	}

	if math.Abs(p0.Mbps-4) > 1e-9 || math.Abs(p1.Mbps-12) > 1e-9 {
		t.Errorf("rates %v %v", p0.Mbps, p1.Mbps)
	}
	if math.Abs(p0.SharePct-25) > 1e-9 || math.Abs(p1.SharePct-75) > 1e-9 {
		t.Errorf("shares %v %v", p0.SharePct, p1.SharePct)
	}
	if p0.UpMs != 2 || p1.UpMs != 31 {
		t.Errorf("bring-up %v %v, want 2 and 31 ms", p0.UpMs, p1.UpMs)
	}
	if p0.Local != "10.0.0.1:40000" || p0.Remote != "192.0.2.10:5203" || p1.ID != 1 {
		t.Errorf("tuples %+v %+v", p0, p1)
	}
}

func TestBuildLegPathsDownload(t *testing.T) {
	tuples, from, to, server := statsFixture()
	paths := buildLegPaths(common.DirectionDownload, from, to, tuples, server, 1, time.Time{})
	p0 := paths[0]

	if p0.PacketsSent != 500 || p0.PacketsReceived != 500 || p0.BytesReceived != 50_000 || p0.DeclaredLost != 1 || p0.SRTTMs != 11 {
		t.Errorf("path 0 %+v", p0)
	}
	if p0.RealLost != 0 || !p0.PeerMatched || p0.UpMs != 0 {
		t.Errorf("path 0 %+v", p0)
	}
	if math.Abs(p0.Mbps-0.4) > 1e-9 {
		t.Errorf("rate %v, want the client's received bytes", p0.Mbps)
	}
}

// Shared path IDs match counters across NAT. Without a tag, path ID or
// matching tuple, remote counters stay unknown and no real loss is claimed.
func TestBuildLegPathsUnmatched(t *testing.T) {
	tuples, from, to, server := statsFixture()
	for i := range server {
		server[i].Remote = "203.0.113.9:6" + server[i].Remote[len(server[i].Remote)-4:]
	}
	for _, p := range buildLegPaths(common.DirectionUpload, from, to, tuples, server, 2, time.Time{}) {
		if !p.PeerMatched || p.PacketsReceived == 0 {
			t.Errorf("path %d not matched by its path ID: %+v", p.ID, p)
		}
	}
	for i := range server {
		server[i].PathID = nil
	}
	paths := buildLegPaths(common.DirectionUpload, from, to, tuples, server, 2, time.Time{})
	for _, p := range paths {
		if p.PeerMatched || p.PacketsReceived != 0 || p.RealLost != 0 || p.Mbps == 0 || p.PacketsSent == 0 {
			t.Errorf("unmatched path %+v", p)
		}
	}
}

// A path registered with the wildcard address sums every tuple towards
// its remote.
func TestTupleFlowWildcard(t *testing.T) {
	_, _, to, _ := statsFixture()
	w := pathStat{local: ap("0.0.0.0:40000"), remote: ap("192.0.2.10:5203")}
	f := tupleFlow(to, w)
	if f.txPackets != 4010 || f.rxPackets != 2005 {
		t.Fatalf("wildcard sum %+v", f)
	}
}

// alignFixture is a bidirectional run on one path, in cumulative client
// counters: the client's upload result came after the server had begun the
// download, so the client saw download packets during its upload window,
// and kept acknowledging into the download window. downMark and downEnd
// are the client's counters at the download leg's Mark and end.
func alignFixture(downMark, downEnd flowCount) (*Legs, string, string) {
	srv, cli := "192.0.2.10:5203", "10.0.0.1:40000"
	k := tupleKey(cli, srv)
	upEnd := flowCount{txPackets: 1030, rxPackets: 540}
	l := &Legs{recs: []legRecord{
		{dir: common.DirectionUpload,
			from: map[string]flowCount{}, mark: map[string]flowCount{k: upEnd}, end: map[string]flowCount{k: upEnd},
			server: []common.MPQUICFlow{{Local: srv, Remote: cli, RxPackets: 1000, TxPackets: 500}}},
		{dir: common.DirectionDownload,
			from: map[string]flowCount{k: upEnd}, mark: map[string]flowCount{k: downMark}, end: map[string]flowCount{k: downEnd},
			server: []common.MPQUICFlow{{Local: srv, Remote: cli, RxPackets: 500, TxPackets: 5000}}},
	}}
	return l, cli, srv
}

// Align re-splits the counts at the server's boundary.
func TestLegsAlign(t *testing.T) {
	end := flowCount{txPackets: 1500, rxPackets: 5500}
	l, cli, srv := alignFixture(end, end)
	up := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsSent: 1030, PacketsReceived: 1000, PeerMatched: true, RealLost: 30}}
	down := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsSent: 5000, PacketsReceived: 4960, PeerMatched: true, RealLost: 40}}
	l.Align(up, down)

	if up[0].PacketsSent != 1000 || up[0].RealLost != 0 {
		t.Errorf("upload after align %+v", up[0])
	}

	if down[0].PacketsReceived != 5000 || down[0].RealLost != 0 {
		t.Errorf("download after align %+v", down[0])
	}

	nat := []common.MPQUICPath{{Local: "10.9.9.9:1", Remote: srv, PacketsSent: 7}}
	l.Align(nat, nil)
	if nat[0].PacketsSent != 7 {
		t.Errorf("unmatched path changed: %+v", nat[0])
	}
	p := common.MPQUICPath{PacketsSent: 5, PacketsReceived: 6}
	if realLost(&p) != 0 {
		t.Error("negative real loss")
	}
}

// The final cut: after the server's last snapshot the client still
// receives its download result frame and acknowledges it. Without the
// download leg's Mark those read as a packet lost on the upload and one
// more received than sent on the download; within the Mark..end bracket
// they are the boundary, and only a shortfall beyond it is loss.
func TestLegsAlignFinalBoundary(t *testing.T) {
	mark := flowCount{txPackets: 1499, rxPackets: 5498}
	end := flowCount{txPackets: 1502, rxPackets: 5501}
	align := func(mark, end flowCount) (common.MPQUICPath, common.MPQUICPath) {
		l, cli, srv := alignFixture(mark, end)
		up := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsReceived: 1000, PeerMatched: true}}
		down := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsSent: 5000, PeerMatched: true}}
		l.Align(up, down)
		return up[0], down[0]
	}
	up, down := align(end, end)
	if up.PacketsSent != 1002 || up.RealLost != 2 || down.PacketsReceived != 5001 {
		t.Fatalf("without a Mark the boundary packets count: up %+v down %+v", up, down)
	}
	up, down = align(mark, end)
	if up.PacketsSent != 1000 || up.RealLost != 0 || down.PacketsReceived != 5000 || down.RealLost != 0 {
		t.Errorf("with a Mark: up %+v down %+v, want 1000/0 and 5000/0", up, down)
	}

	l, cli, srv := alignFixture(mark, end)
	l.recs[1].server[0].RxPackets = 489
	lossy := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsReceived: 1000, PeerMatched: true}}
	l.Align(lossy, nil)
	if lossy[0].PacketsSent != 1010 || lossy[0].RealLost != 10 {
		t.Errorf("lossy upload %+v, want 1010 sent and 10 lost", lossy[0])
	}
}

// A one-way run's only leg is cut the same way by Leg itself.
func TestSettleLegOneWay(t *testing.T) {
	srv, cli := "192.0.2.10:5203", "10.0.0.1:40000"
	k := tupleKey(cli, srv)
	rec := legRecord{dir: common.DirectionUpload,
		from:   map[string]flowCount{},
		mark:   map[string]flowCount{k: {txPackets: 1000, txBytes: 1_000_000}},
		end:    map[string]flowCount{k: {txPackets: 1001, txBytes: 1_000_050}},
		server: []common.MPQUICFlow{{Local: srv, Remote: cli, RxPackets: 1000, RxBytes: 1_000_000}}}
	paths := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsSent: 1001, BytesSent: 1_000_050, PacketsReceived: 1000, BytesReceived: 1_000_000, PeerMatched: true, RealLost: 1}}
	settleLeg(paths, rec)
	if p := paths[0]; p.PacketsSent != 1000 || p.BytesSent != 1_000_000 || p.RealLost != 0 {
		t.Errorf("settled upload %+v, want the acknowledgement after the server's cut left out", p)
	}

	rec.server[0].RxPackets = 990
	paths[0].PacketsReceived = 990
	settleLeg(paths, rec)
	if p := paths[0]; p.PacketsSent != 1000 || p.RealLost != 10 {
		t.Errorf("lossy upload %+v, want 1000 sent and 10 lost", p)
	}

	down := legRecord{dir: common.DirectionDownload,
		from:   map[string]flowCount{k: {rxPackets: 100}},
		mark:   map[string]flowCount{k: {rxPackets: 5100}},
		end:    map[string]flowCount{k: {rxPackets: 5102}},
		server: []common.MPQUICFlow{{Local: srv, Remote: cli, TxPackets: 5000}}}
	dp := []common.MPQUICPath{{Local: cli, Remote: srv, PacketsSent: 5000, PacketsReceived: 5002, PeerMatched: true}}
	settleLeg(dp, down)
	if dp[0].PacketsReceived != 5000 || dp[0].RealLost != 0 {
		t.Errorf("settled download %+v, want 5000 received", dp[0])
	}
}

// legFlows reports the leg's deltas of tuples that moved, with the path
// matched by remote, in a stable order.
func TestLegFlows(t *testing.T) {
	s, err := listenSocket("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local := netip.MustParseAddr("192.0.2.10")
	r0, r1, idle := ap("10.0.1.1:40000"), ap("10.0.0.1:40000"), ap("10.0.2.1:40000")
	from := Snapshot{
		flows: map[flowKey]flowCount{{local, r0}: {txPackets: 1, rxPackets: 2}, {local, idle}: {rxPackets: 3}},
		paths: []pathStat{{id: 1, remote: r0, lost: 2}},
	}
	to := Snapshot{
		flows: map[flowKey]flowCount{{local, r0}: {txPackets: 11, txBytes: 100, rxPackets: 22}, {local, r1}: {rxPackets: 1}, {local, idle}: {rxPackets: 3}},
		paths: []pathStat{{id: 0, remote: r1, srtt: time.Millisecond}, {id: 1, remote: r0, lost: 7, srtt: 2 * time.Millisecond, rttvar: time.Millisecond}},
	}
	flows := legFlows(s, from, to)
	if len(flows) != 2 {
		t.Fatalf("flows %+v, want the two that moved", flows)
	}
	port := s.port
	if flows[0].Remote != r1.String() || flows[1].Remote != r0.String() || flows[0].Local != netip.AddrPortFrom(local, port).String() {
		t.Fatalf("order/tuples %+v", flows)
	}
	f := flows[1]
	if f.TxPackets != 10 || f.RxPackets != 20 || f.TxBytes != 100 || f.PathID == nil || *f.PathID != 1 || f.DeclaredLost != 5 || f.SRTTMs != 2 || f.RTTVarMs != 1 {
		t.Errorf("flow %+v", f)
	}
	if delta(3, 5) != 3 {
		t.Error("a swept and recreated counter must count from zero")
	}
}

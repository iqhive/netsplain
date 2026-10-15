package mpquic

import (
	"net"
	"net/netip"
	"sort"
	"time"

	mpq "github.com/qoke/mp-quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

// pathStat is one controller path's statistics at a moment. local and
// remote are unmapped; local may be unspecified when the fork registered
// the path with the socket's wildcard address. cwnd and inFlight are the
// path's latest congestion window and bytes in flight (0 before its first
// ack-eliciting packet); peakCwnd and peakInFlight their highest values
// since the previous leg boundary.
type pathStat struct {
	id                     uint32
	local, remote          netip.AddrPort
	packetsSent            uint64
	bytesSent              uint64
	lost                   uint64
	srtt, rttvar           time.Duration
	cwnd, inFlight         uint64
	peakCwnd, peakInFlight uint64
}

// Snapshot is one moment's counters of a connection: the socket counters
// of its tuples and its controller's paths (in path-ID order).
type Snapshot struct {
	at    time.Time
	flows map[flowKey]flowCount
	paths []pathStat
}

// path returns the controller path with id.
func (s Snapshot) path(id uint32) (pathStat, bool) {
	for _, p := range s.paths {
		if p.id == id {
			return p, true
		}
	}
	return pathStat{}, false
}

// pathByTuple returns the controller path using the tuple local <- r: the
// one whose addresses are both the tuple's, else the one whose remote is r
// (a path whose local address is not known).
func (s Snapshot) pathByTuple(local netip.Addr, r netip.AddrPort) (pathStat, bool) {
	var byRemote pathStat
	var found bool
	for _, p := range s.paths {
		if p.remote != r {
			continue
		}
		if p.local.Addr() == local {
			return p, true
		}
		if !found {
			byRemote, found = p, true
		}
	}
	return byRemote, found
}

// controllerPaths combines current per-path controller statistics with the
// wrapper's congestion peaks. resetPeaks starts a new reporting period.
// Addresses come from the connection's current paths, then registered paths.
// Path IDs are shared by both endpoints.
func controllerPaths(ctrl *statsController, conns []mpq.PathInfo, resetPeaks bool) []pathStat {
	if ctrl == nil {
		return nil
	}
	stats := ctrl.GetStatistics()
	peaks := ctrl.peaksSince(resetPeaks)
	out := make([]pathStat, 0, len(stats))
	for id, st := range stats {
		pk := peaks[id]
		ps := pathStat{
			id:           uint32(id),
			packetsSent:  st.PacketsSent,
			bytesSent:    uint64(st.BytesSent),
			lost:         st.PacketsLost,
			srtt:         st.SmoothedRTT,
			rttvar:       st.RTTVar,
			cwnd:         uint64(st.CongestionWindow),
			inFlight:     uint64(st.BytesInFlight),
			peakCwnd:     max(pk.cwnd, uint64(st.CongestionWindow)),
			peakInFlight: max(pk.inFlight, uint64(st.BytesInFlight)),
		}
		info, ok := pathInfo(conns, id)
		if !ok {
			info, ok = ctrl.registered(id)
		}
		if ok {
			ps.local = addrPortOf(info.LocalAddr)
			ps.remote = addrPortOf(info.RemoteAddr)
		}
		out = append(out, ps)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// pathInfo returns the path with id from a connection's path list.
func pathInfo(paths []mpq.PathInfo, id mpq.PathID) (mpq.PathInfo, bool) {
	for _, p := range paths {
		if p.ID == id {
			return p, true
		}
	}
	return mpq.PathInfo{}, false
}

// addrPortOf converts a path address to a normalised AddrPort (invalid
// when it is not a UDP address).
func addrPortOf(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.UDPAddr:
		return unmapAP(v.AddrPort())
	case nil:
		return netip.AddrPort{}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return unmapAP(ap)
}

// delta is a - b for a cumulative counter. A counter below its baseline
// was swept and recreated, so it counts from zero again.
func delta(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return a - b
}

func (c flowCount) sub(b flowCount) flowCount {
	return flowCount{
		txPackets: delta(c.txPackets, b.txPackets),
		txBytes:   delta(c.txBytes, b.txBytes),
		rxPackets: delta(c.rxPackets, b.rxPackets),
		rxBytes:   delta(c.rxBytes, b.rxBytes),
		firstTx:   c.firstTx,
		firstRx:   c.firstRx,
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// parseTuple parses an ip:port of a peer's report, normalised.
func parseTuple(s string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return unmapAP(ap), true
}

// matchServerFlow matches counters using path tags, then the shared path ID,
// then an exact reversed tuple. Multiple tagged tuples for one path are
// combined so NAT rebinding does not discard traffic counters.
func matchServerFlow(flows []common.MPQUICFlow, id uint32, local, remote netip.AddrPort) (common.MPQUICFlow, bool) {
	var tagged, byID []common.MPQUICFlow
	for _, f := range flows {
		if cl, ok := parseTuple(f.ClientLocal); ok && cl == local {
			tagged = append(tagged, f)
		}
		if f.PathID != nil && *f.PathID == id {
			byID = append(byID, f)
		}
	}
	if len(tagged) > 0 {
		return mergeFlows(tagged), true
	}
	if len(byID) > 0 {
		return mergeFlows(byID), true
	}
	for _, f := range flows {
		fl, ok1 := parseTuple(f.Local)
		fr, ok2 := parseTuple(f.Remote)
		if ok1 && ok2 && fr == local && fl == remote {
			return f, true
		}
	}
	return common.MPQUICFlow{}, false
}

// mergeFlows adds up the counters of several server flows of one client
// path; the path figures (ID, RTT, congestion) are those of the flow that
// carried the most packets, and declared loss is added once per server
// path.
func mergeFlows(flows []common.MPQUICFlow) common.MPQUICFlow {
	if len(flows) == 1 {
		return flows[0]
	}
	best := 0
	for i, f := range flows {
		b := flows[best]
		if f.TxPackets+f.RxPackets > b.TxPackets+b.RxPackets {
			best = i
		}
	}
	out := flows[best]
	out.TxPackets, out.TxBytes, out.RxPackets, out.RxBytes, out.DeclaredLost = 0, 0, 0, 0, 0
	seen := map[uint32]bool{}
	for _, f := range flows {
		out.TxPackets += f.TxPackets
		out.TxBytes += f.TxBytes
		out.RxPackets += f.RxPackets
		out.RxBytes += f.RxBytes
		if f.PathID != nil {
			if seen[*f.PathID] {
				continue
			}
			seen[*f.PathID] = true
		}
		out.DeclaredLost += f.DeclaredLost
	}
	return out
}

// buildLegPaths assembles one leg's per-path report on the client from its
// own snapshots (from, to), the server's per-tuple report of the same leg,
// and the client tuples (in path-ID order). On upload the client is the
// sender: "Sent" figures are its socket counters and controller, "Received"
// the matched server flow. On download the roles swap. Rate and share come
// from the client's own bytes over seconds (the leg's duration), so they
// exist even when the server's counters cannot be matched (NAT).
func buildLegPaths(dir common.Direction, from, to Snapshot, tuples []pathStat, serverFlows []common.MPQUICFlow, seconds float64, dialStart time.Time) []common.MPQUICPath {
	out := make([]common.MPQUICPath, 0, len(tuples))
	var total uint64
	mine := make([]uint64, 0, len(tuples))
	for _, t := range tuples {
		cur, base := tupleFlow(to, t), tupleFlow(from, t)
		cf := cur.sub(base)
		p := common.MPQUICPath{ID: t.id, Local: t.local.String(), Remote: t.remote.String()}
		sf, matched := matchServerFlow(serverFlows, t.id, t.local, t.remote)
		var own uint64
		switch {
		case dir == common.DirectionDownload:
			p.PacketsReceived, p.BytesReceived = cf.rxPackets, cf.rxBytes
			if matched {
				p.PacketsSent, p.BytesSent = sf.TxPackets, sf.TxBytes
				p.DeclaredLost, p.SRTTMs, p.RTTVarMs = sf.DeclaredLost, sf.SRTTMs, sf.RTTVarMs
				p.CwndBytes, p.BytesInFlight = sf.CwndBytes, sf.BytesInFlight
				p.PeakCwndBytes, p.PeakBytesInFlight = sf.PeakCwndBytes, sf.PeakBytesInFlight
			}
			own = cf.rxBytes

		default:
			p.PacketsSent, p.BytesSent = cf.txPackets, cf.txBytes
			if cp, ok := to.path(t.id); ok {
				fp, _ := from.path(t.id)
				p.DeclaredLost = delta(cp.lost, fp.lost)
				p.SRTTMs, p.RTTVarMs = ms(cp.srtt), ms(cp.rttvar)
				p.CwndBytes, p.BytesInFlight = cp.cwnd, cp.inFlight
				p.PeakCwndBytes, p.PeakBytesInFlight = cp.peakCwnd, cp.peakInFlight
			}
			if matched {
				p.PacketsReceived, p.BytesReceived = sf.RxPackets, sf.RxBytes
			}
			own = cf.txBytes
		}
		if matched {
			p.PeerMatched = true
			p.RealLost = realLost(&p)
		}
		if seconds > 0 {
			p.Mbps = common.BytesToMbps(int64(own), seconds)
		}
		if cur.firstTx != 0 && cur.firstRx != 0 && !dialStart.IsZero() {
			up := max(cur.firstTx, cur.firstRx) - dialStart.UnixNano()
			p.UpMs = max(float64(up)/float64(time.Millisecond), 0)
		}
		total += own
		mine = append(mine, own)
		out = append(out, p)
	}
	if total > 0 {
		for i := range out {
			out[i].SharePct = float64(mine[i]) / float64(total) * 100
		}
	}
	return out
}

// tupleFlow returns the socket counters of path t. A path registered with
// the wildcard address (a socket left to the routing table) is every
// counted tuple towards its remote.
func tupleFlow(s Snapshot, t pathStat) flowCount {
	if t.local.Addr().IsValid() && !t.local.Addr().IsUnspecified() {
		return s.flows[flowKey{local: t.local.Addr(), remote: t.remote}]
	}
	var sum flowCount
	for k, f := range s.flows {
		if k.remote != t.remote {
			continue
		}
		sum.txPackets += f.txPackets
		sum.txBytes += f.txBytes
		sum.rxPackets += f.rxPackets
		sum.rxBytes += f.rxBytes
		if sum.firstTx == 0 || (f.firstTx != 0 && f.firstTx < sum.firstTx) {
			sum.firstTx = f.firstTx
		}
		if sum.firstRx == 0 || (f.firstRx != 0 && f.firstRx < sum.firstRx) {
			sum.firstRx = f.firstRx
		}
	}
	return sum
}

// legFlows is a host's per-tuple report of one leg: the socket counter
// deltas of every tuple that carried something, with the controller's
// figures of the path using the tuple (pathByTuple).
func legFlows(sock *socket, from, to Snapshot) []common.MPQUICFlow {
	out := make([]common.MPQUICFlow, 0, len(to.flows))
	for k, cur := range to.flows {
		d := cur.sub(from.flows[k])
		if d.txPackets == 0 && d.rxPackets == 0 {
			continue
		}
		f := common.MPQUICFlow{
			Local:     sock.localString(k.local),
			Remote:    k.remote.String(),
			TxPackets: d.txPackets,
			TxBytes:   d.txBytes,
			RxPackets: d.rxPackets,
			RxBytes:   d.rxBytes,
		}
		if p, ok := to.pathByTuple(k.local, k.remote); ok {
			id := p.id
			f.PathID = &id
			prev, _ := from.path(id)
			f.DeclaredLost = delta(p.lost, prev.lost)
			f.SRTTMs, f.RTTVarMs = ms(p.srtt), ms(p.rttvar)
			f.CwndBytes, f.BytesInFlight = p.cwnd, p.inFlight
			f.PeakCwndBytes, f.PeakBytesInFlight = p.peakCwnd, p.peakInFlight
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Local != out[j].Local {
			return out[i].Local < out[j].Local
		}
		return out[i].Remote < out[j].Remote
	})
	return out
}

// Legs builds the per-path reports of one throughput test's legs on a
// ClientConn (see ClientConn.Legs).
//
// The two ends cut a leg at different moments: the server snapshots its
// counters right before it writes the leg's result frame, the client once
// it has read that frame. Packets that cross in between (the result frame
// itself, the client's acknowledgement of it, and in a bidirectional run
// the first download packets and their acknowledgements) would otherwise
// count on one end and not the other, and show up as loss, or as more
// packets received than sent. Mark records the client's counters when it
// has finished its own side of a leg (sent its end marker or result
// frame), which is before the server's snapshot; the leg's end is after
// it. The client's count at the server's cut lies between the two, so a
// server count inside that bracket is taken as the client's own figure,
// and only a difference beyond it is reported as loss.
type Legs struct {
	c    *ClientConn
	prev Snapshot
	mark Snapshot // the current leg's Mark (zero when not called)
	recs []legRecord
}

// legRecord keeps what Align needs of a finished leg: the client's
// cumulative counters per path (by tupleKey) where the leg began (the
// previous leg's end), at its Mark (the end when there was none) and at
// its end, and the server's report of the leg.
type legRecord struct {
	dir             common.Direction
	from, mark, end map[string]flowCount
	server          []common.MPQUICFlow
}

func tupleKey(local, remote string) string { return local + "|" + remote }

// Mark records the client's counters once it has finished its own side of
// the current leg (upload: its end marker written; download: its result
// frame written), before it waits for the server's result frame.
func (l *Legs) Mark() { l.mark = l.c.Snapshot() }

// Leg ends a leg: it snapshots the connection and returns the leg's paths
// (see buildLegPaths) from the counters since the previous leg (or the
// connection's start), the server's per-tuple report of the leg and its
// duration in seconds. The counts compared with the server's are cut at the
// server's boundary as if this were the last leg (a one-way run, or a
// download leg that then failed); Align redoes that for a bidirectional
// run.
func (l *Legs) Leg(dir common.Direction, serverFlows []common.MPQUICFlow, seconds float64) []common.MPQUICPath {
	now := l.c.legSnapshot()
	mark := l.mark
	if mark.at.IsZero() {
		mark = now
	}
	l.mark = Snapshot{}
	tuples := l.c.tuples(now)
	paths := buildLegPaths(dir, l.prev, now, tuples, serverFlows, seconds, l.c.dialStart)
	rec := legRecord{dir: dir, server: serverFlows,
		from: map[string]flowCount{}, mark: map[string]flowCount{}, end: map[string]flowCount{}}
	for _, t := range tuples {
		k := tupleKey(t.local.String(), t.remote.String())
		rec.from[k], rec.mark[k], rec.end[k] = tupleFlow(l.prev, t), tupleFlow(mark, t), tupleFlow(now, t)
	}
	settleLeg(paths, rec)
	l.recs = append(l.recs, rec)
	l.prev = now
	return paths
}

// settleLeg cuts one leg's client counts that are compared with the
// server's (packets and bytes sent on upload, received on download) at
// the server's boundary: within the client's count between the leg's Mark
// and its end, the server's own figure. Unmatched paths (NAT) keep the
// client's counts.
func settleLeg(paths []common.MPQUICPath, rec legRecord) {
	for i := range paths {
		p := &paths[i]
		sf, ok := rec.serverFlow(p)
		if !ok {
			continue
		}
		k := tupleKey(p.Local, p.Remote)
		from, mark, end := rec.from[k], rec.mark[k], rec.end[k]
		switch {
		case rec.dir == common.DirectionUpload:
			p.PacketsSent = within(sf.RxPackets, delta(mark.txPackets, from.txPackets), delta(end.txPackets, from.txPackets))
			p.BytesSent = within(sf.RxBytes, delta(mark.txBytes, from.txBytes), delta(end.txBytes, from.txBytes))

		default:
			p.PacketsReceived = within(sf.TxPackets, delta(mark.rxPackets, from.rxPackets), delta(end.rxPackets, from.rxPackets))
			p.BytesReceived = within(sf.TxBytes, delta(mark.rxBytes, from.rxBytes), delta(end.rxBytes, from.rxBytes))
		}
		p.RealLost = realLost(p)
	}
}

// serverFlow returns the server's flow of the leg for a peer-matched path.
func (r *legRecord) serverFlow(p *common.MPQUICPath) (common.MPQUICFlow, bool) {
	local, ok1 := parseTuple(p.Local)
	remote, ok2 := parseTuple(p.Remote)
	if !p.PeerMatched || !ok1 || !ok2 {
		return common.MPQUICFlow{}, false
	}
	return matchServerFlow(r.server, p.ID, local, remote)
}

// Align re-splits a bidirectional run's per-path packet and byte counts at
// the server's leg boundaries. The server starts the download right after
// its upload snapshot while the client only takes its own once it has read
// the upload result, so tens of packets fall on different legs at the two
// ends. Each figure compared with the server's is therefore taken over the
// whole connection, cut at the server's final snapshot (bracketed by the
// download leg's Mark and end, see Legs), less what the server counted in
// the other leg: the upload's packets sent are the client's sends up to
// that cut less those the server received in its download leg, and the
// download's packets received are the client's receipts up to that cut
// less those the server sent in its upload leg. Real loss then spans the
// whole connection in the leg's sending direction. Rates and shares keep
// the client's own per-leg bytes. Unmatched paths (NAT) are left as they
// are.
func (l *Legs) Align(up, down []common.MPQUICPath) {
	var upRec, downRec *legRecord
	for i := range l.recs {
		switch l.recs[i].dir {
		case common.DirectionUpload:
			upRec = &l.recs[i]
		case common.DirectionDownload:
			downRec = &l.recs[i]
		}
	}
	if upRec == nil || downRec == nil {
		return
	}
	for i := range up {
		p := &up[i]
		usf, ok1 := upRec.serverFlow(p)
		dsf, ok2 := downRec.serverFlow(p)
		if !ok1 || !ok2 {
			continue
		}
		k := tupleKey(p.Local, p.Remote)
		mark, end := downRec.mark[k], downRec.end[k]
		p.PacketsSent = minus0(within(usf.RxPackets+dsf.RxPackets, mark.txPackets, end.txPackets), dsf.RxPackets)
		p.BytesSent = minus0(within(usf.RxBytes+dsf.RxBytes, mark.txBytes, end.txBytes), dsf.RxBytes)
		p.RealLost = realLost(p)
	}
	for i := range down {
		p := &down[i]
		usf, ok1 := upRec.serverFlow(p)
		dsf, ok2 := downRec.serverFlow(p)
		if !ok1 || !ok2 {
			continue
		}
		k := tupleKey(p.Local, p.Remote)
		mark, end := downRec.mark[k], downRec.end[k]
		p.PacketsReceived = minus0(within(usf.TxPackets+dsf.TxPackets, mark.rxPackets, end.rxPackets), usf.TxPackets)
		p.BytesReceived = minus0(within(usf.TxBytes+dsf.TxBytes, mark.rxBytes, end.rxBytes), usf.TxBytes)
		p.RealLost = realLost(p)
	}
}

// realLost is packets sent minus packets received, floored at zero: with
// both counts cut at the same boundary, more received than sent is a
// counting artefact, never loss.
func realLost(p *common.MPQUICPath) int64 {
	return max(int64(p.PacketsSent)-int64(p.PacketsReceived), 0)
}

// within returns v limited to [lo, hi] (hi wins if they cross).
func within(v, lo, hi uint64) uint64 {
	return min(max(v, lo), hi)
}

// minus0 returns a - b, floored at zero.
func minus0(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// Package tcploss analyzes TCP sequence ranges, loss, and recovery.
package tcploss

import (
	"sort"
	"time"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// recovery says which kind of loss recovery a direction is in, so the
// retransmissions that follow the first one of an episode are counted
// with it (after an RTO, Linux resends the rest of the flight without
// waiting again).
type recovery uint8

const (
	recoveryNone recovery = iota
	recoveryFast
	recoveryRTO
)

// hole is a sequence range the capture has not seen yet, above the
// receiver's cumulative ACK.
type hole struct {
	start, end uint64
	opened     time.Time
	// tsOpen is the TSval of the segment that jumped ahead and opened the
	// hole (tsOK when it carried one).
	tsOpen uint32
	tsOK   bool
	// late is set once a late fill was counted for the hole, so its
	// remaining parts do not count it again.
	late bool
}

// A lateFill tracks a filled hole while its original segment can still arrive.
type lateFill struct {
	start, end     uint64
	tsOpen, fillTS uint32
	gap            bool
	at             time.Time
}

// segTS is a segment's TSval, when it carries one.
type segTS struct {
	val uint32
	ok  bool
}

type dirState struct {
	unwrap   analyze.SeqUnwrapper
	isnKnown bool
	isn      uint64

	base    bool
	synData int64

	tfoLo, tfoHi uint64

	hiEnd        uint64
	holes        []hole
	holesDropped int64

	dataPkts, dataBytes int64
	retxPkts, retxBytes int64
	fast, rto, probe    int64
	rtoEvents           int64
	rtoStall            time.Duration
	rec                 recovery
	recoverEnd          uint64

	dupArrivalBytes, spuriousAtSend int64

	holesOpened, holeBytes                int64
	filledReorder, filledReorderBytes     int64
	filledLate, filledLateBytes, lateGaps int64
	rttUnknownFills                       bool
	lateFills                             []lateFill

	ackedUnseen, ackedUnseenGaps int64

	hiAck            uint64
	ackKnown         bool
	lastWin          uint16
	winKnown         bool
	dupRunLen        int
	dupRuns3         int64
	maxDupRun        int
	sackAcks         int64
	dsackBytes       int64
	sackSinceAdvance bool

	rwnd, maxRwnd int64
	rwndKnown     bool
	zeroOpen      bool
	zeroSince     time.Time
	zeroEvents    int64
	zeroTotal     time.Duration

	winLimited, active      time.Duration
	limited                 bool
	firstDataTs, lastDataTs time.Time
	keepalives, winProbes   int64
	tfoResentBytes          int64

	tsMax segTS
	fin   bool

	ttls map[uint8]int64
}

func (ds *dirState) init() { ds.ttls = make(map[uint8]int64, 2) }

// outstanding reports whether the sender has data the receiver has not
// acknowledged.
func (ds *dirState) outstanding() bool { return ds.base && ds.ackKnown && ds.hiEnd > ds.hiAck }

// newData accounts the sequence range [from, to) above hiEnd, opening a
// hole for any part the capture skipped.
func (ds *dirState) newData(from, to uint64, ts time.Time, tsv segTS) {
	if from > ds.hiEnd {
		ds.openHole(ds.hiEnd, from, ts, tsv)
	}
	ds.dataBytes += int64(to - ds.hiEnd)
	ds.dataPkts++
	ds.hiEnd = to
}

func (ds *dirState) openHole(start, end uint64, ts time.Time, tsv segTS) {
	if len(ds.holes) >= maxHoles {
		ds.holes = append(ds.holes[:0], ds.holes[1:]...)
		ds.holesDropped++
	}
	ds.holes = append(ds.holes, hole{start: start, end: end, opened: ts, tsOpen: tsv.val, tsOK: tsv.ok})
	ds.holesOpened++
	ds.holeBytes += int64(end - start)
}

func (ds *dirState) fill(lo, hi uint64, ts time.Time, rtt time.Duration, tsv segTS) (reorder, late uint64) {
	i := sort.Search(len(ds.holes), func(k int) bool { return ds.holes[k].end > lo })
	for i < len(ds.holes) && ds.holes[i].start < hi {
		h := ds.holes[i]
		s, e := max(h.start, lo), min(h.end, hi)
		n := e - s
		isLate, unknown := retransmitted(&h, ts, rtt, tsv, ds.tsMax)
		switch {
		case isLate:
			late += n
			if !h.late {
				ds.lateGaps++
			}
			ds.rttUnknownFills = ds.rttUnknownFills || unknown
			if h.tsOK && tsv.ok {
				ds.noteLateFill(lateFill{start: s, end: e, tsOpen: h.tsOpen, fillTS: tsv.val, gap: !h.late, at: ts})
			}

		default:
			reorder += n
		}
		var rest []hole
		if h.start < s {
			l := h
			l.end, l.late = s, h.late || isLate
			rest = append(rest, l)
		}
		if e < h.end {
			r := h
			r.start, r.late = e, h.late || isLate
			rest = append(rest, r)
		}
		ds.holes = append(ds.holes[:i], append(rest, ds.holes[i+1:]...)...)
		i += len(rest)
	}
	return reorder, late
}
func (ds *dirState) noteLateFill(f lateFill) {
	if len(ds.lateFills) >= maxHoles {
		ds.lateFills = append(ds.lateFills[:0], ds.lateFills[1:]...)
	}
	ds.lateFills = append(ds.lateFills, f)
}

// unlate moves matching bytes from inferred loss to reordering.
func (ds *dirState) unlate(lo, hi uint64, ts time.Time, tsv segTS) (bytes uint64, gaps int64) {
	n := 0
	for n < len(ds.lateFills) && ts.Sub(ds.lateFills[n].at) > lateFillHorizon {
		n++
	}
	if n > 0 {
		ds.lateFills = append(ds.lateFills[:0], ds.lateFills[n:]...)
	}
	if !tsv.ok {
		return 0, 0
	}
	original := func(f lateFill) bool {
		return f.start < hi && lo < f.end && int32(tsv.val-f.tsOpen) <= 0 && int32(tsv.val-f.fillTS) < 0
	}
	first := -1
	for i, f := range ds.lateFills {
		if original(f) {
			first = i
			break
		}
	}
	if first < 0 {
		return 0, 0
	}
	kept := make([]lateFill, first, len(ds.lateFills)+1)
	copy(kept, ds.lateFills[:first])
	for _, f := range ds.lateFills[first:] {
		if !original(f) {
			kept = append(kept, f)
			continue
		}
		s, e := max(f.start, lo), min(f.end, hi)
		bytes += e - s
		if f.start < s {
			l := f
			l.end = s
			kept = append(kept, l)
		}
		if e < f.end {
			r := f
			r.start, r.gap = e, f.gap && f.start >= s
			kept = append(kept, r)
		}
		if f.gap && f.start >= s && f.end <= e {
			gaps++
		}
	}
	ds.lateFills = kept
	return bytes, gaps
}

// retransmitted tells a retransmission filling hole h from the delayed
// original. TCP timestamps decide when both segments carry one: the
// original was sent before the segment that jumped ahead, so its TSval is
// not newer, while a retransmission is sent at least an RTT later, after
// the loss was noticed, and carries a newer one. A timestamp clock ticks
// every millisecond or so, which at high rates covers dozens of segments,
// so an original often shares the TSval of the segment that overtook it;
// it is still the original when the sender's clock had visibly moved on
// (tsMax, the newest TSval seen from it, is newer), since a retransmission
// would carry that newer time, provided the RTT spans a tick. Otherwise
// the fill delay decides: a retransmission cannot reach the capture point
// sooner than one RTT after the segment that revealed the hole, since the
// receiver's duplicate ACKs must reach the sender first. Deep reordering
// on a multipath or link-aggregated path easily exceeds half an RTT, so a
// shorter bound would count it as loss. unknown is set when nothing
// applies (no timestamps, RTT unknown) and the fill counts as a
// retransmission.
func retransmitted(h *hole, ts time.Time, rtt time.Duration, tsv, tsMax segTS) (late, unknown bool) {
	if h.tsOK && tsv.ok {
		switch d := int32(tsv.val - h.tsOpen); {
		case d != 0:
			return d > 0, false
		case rtt >= tsTick && tsMax.ok && int32(tsMax.val-tsv.val) > 0:
			return false, false
		}
	}
	if rtt <= 0 {
		return true, true
	}
	return ts.Sub(h.opened) >= rtt, false
}

func (ds *dirState) advance(ack uint64, ts time.Time) {
	ds.ackKnown = true
	ds.hiAck = ack
	ds.dupRunLen = 0
	ds.sackSinceAdvance = false
	if ds.rec != recoveryNone && ack >= ds.recoverEnd {
		ds.rec = recoveryNone
	}
	if ds.tfoHi > 0 {
		switch {
		case ack >= ds.tfoHi:
			ds.tfoLo, ds.tfoHi = 0, 0

		case ack > ds.tfoLo:
			ds.tfoLo = ack
		}
	}
	if !ds.base {
		return
	}

	if limit := ds.hiEnd + 1; ack > limit {
		end := ack
		if ds.fin {
			end--
		}
		ds.openHole(ds.hiEnd, end, ts, segTS{})
		ds.dataBytes += int64(end - ds.hiEnd)
		ds.hiEnd = end
	}
	for len(ds.holes) > 0 && ds.holes[0].start < ack {
		h := &ds.holes[0]
		e := min(h.end, ack)
		ds.ackedUnseen += int64(e - h.start)
		ds.ackedUnseenGaps++
		if e < h.end {
			h.start = e
			break
		}
		ds.holes = ds.holes[1:]
	}
}

func (st *flowState) ack(p *analyze.Packet, d int, sack [][2]uint32) {
	tcp := p.TCP
	ts := p.Timestamp
	od := &st.dir[1-d]
	ack := od.unwrap.Unwrap(tcp.Ack)
	if tcp.SYN {
		if !od.ackKnown || ack > od.hiAck {
			od.advance(ack, ts)
		}
		if od.synData > 0 && od.isnKnown && od.tfoHi == 0 {
			if synEnd := od.isn + 1 + uint64(od.synData); ack < synEnd && ack >= od.isn+1 {
				od.tfoLo, od.tfoHi = ack, synEnd
			}
		}
		od.lastWin, od.winKnown = tcp.Window, true
		od.rwnd, od.rwndKnown = int64(tcp.Window), true
		od.maxRwnd = max(od.maxRwnd, od.rwnd)
		return
	}
	if p.FromClient && st.synAckSeen && !st.established {
		st.established = true
		if st.synSeen && st.syns == 1 && st.synAcks == 1 {
			st.hsRTT, st.hsRTTOK = ts.Sub(st.lastSYN), true
		}
	}

	pure := p.PayloadLen == 0 && !tcp.FIN
	switch {
	case !od.ackKnown || ack > od.hiAck:
		od.advance(ack, ts)
	case ack == od.hiAck && pure && od.winKnown && tcp.Window == od.lastWin && od.outstanding():

		od.dupRunLen++
		od.maxDupRun = max(od.maxDupRun, od.dupRunLen)
		if od.dupRunLen == 3 {
			od.dupRuns3++
		}
	}

	if len(sack) > 0 {
		od.sackAcks++
		first := analyze.Range{Start: od.unwrap.Unwrap(sack[0][0]), End: od.unwrap.Unwrap(sack[0][1])}

		dsack := first.End <= ack
		if !dsack && len(sack) > 1 {
			second := analyze.Range{Start: od.unwrap.Unwrap(sack[1][0]), End: od.unwrap.Unwrap(sack[1][1])}
			dsack = first.Start >= second.Start && first.End <= second.End
		}
		if dsack && first.End > first.Start {
			od.dsackBytes += int64(first.Len())
		}
		if !dsack || len(sack) > 1 {
			od.sackSinceAdvance = true
		}
	}

	od.lastWin, od.winKnown = tcp.Window, true
	if st.scaleKnown() {
		od.rwnd, od.rwndKnown = int64(tcp.Window)<<uint(st.wsOpt[d]), true
		od.maxRwnd = max(od.maxRwnd, od.rwnd)
	}
	switch {
	case tcp.Window == 0:
		if !od.zeroOpen {
			od.zeroOpen, od.zeroSince = true, ts
			od.zeroEvents++
		}

	default:
		od.closeZeroWindow(ts)
	}
}

func (ds *dirState) closeZeroWindow(ts time.Time) {
	if ds.zeroOpen {
		ds.zeroOpen = false
		ds.zeroTotal += ts.Sub(ds.zeroSince)
	}
}

func (st *flowState) data(p *analyze.Packet, d int) {
	ds := &st.dir[d]
	ts := p.Timestamp
	n := uint64(p.PayloadLen)
	start := ds.unwrap.Unwrap(p.TCP.Seq)
	end := start + n
	st.dataSeen = true
	if !ds.base {
		ds.base, ds.hiEnd = true, start
	}
	if n == 1 && ds.zeroOpen && end <= ds.hiEnd {
		ds.winProbes++
		return
	}
	if n == 1 && start+1 == ds.hiEnd && !st.last.IsZero() && ts.Sub(st.last) >= keepaliveIdle {
		ds.keepalives++
		return
	}

	prev := ds.lastDataTs
	switch {
	case prev.IsZero():
		ds.firstDataTs = ts

	default:
		if gap := ts.Sub(prev); gap < activeGap {
			ds.active += gap
			if ds.limited {
				ds.winLimited += gap
			}
		}
	}
	ds.lastDataTs = ts

	var tsv segTS
	tsv.val, _, tsv.ok = p.TCPTimestamps()
	oldHi := ds.hiEnd
	firstSeen := false
	if start < oldHi {
		rtt, _ := st.rtt()
		firstSeen = ds.repeat(start, min(end, oldHi), ts, prev, rtt, tsv)
	}
	switch {
	case end > oldHi:
		ds.newData(max(start, oldHi), end, ts, tsv)

	case firstSeen:

		ds.dataPkts++
	}

	mss := st.segSize(p.Flow)
	ds.limited = st.scaleKnown() && ds.ackKnown && ds.rwndKnown && ds.hiEnd > ds.hiAck &&
		int64(ds.hiEnd-ds.hiAck) >= ds.rwnd-int64(mss)
}

func (ds *dirState) repeat(lo, hi uint64, ts, prev time.Time, rtt time.Duration, tsv segTS) (filled bool) {
	var belowAck uint64
	if ds.ackKnown && lo < ds.hiAck {
		belowAck = min(hi, ds.hiAck) - lo
	}
	pieces := [2]analyze.Range{{Start: lo, End: hi}}
	np := 1
	if ds.tfoHi > ds.tfoLo && lo < ds.tfoHi && hi > ds.tfoLo {
		s, e := max(lo, ds.tfoLo), min(hi, ds.tfoHi)
		ds.tfoResentBytes += int64(e - s)
		if s == ds.tfoLo {
			ds.tfoLo = e
		}
		np = 0
		if lo < s {
			pieces[np] = analyze.Range{Start: lo, End: s}
			np++
		}
		if e < hi {
			pieces[np] = analyze.Range{Start: e, End: hi}
			np++
		}
	}
	var reorder, late, resent, original uint64
	for _, pc := range pieces[:np] {
		o, gaps := ds.unlate(pc.Start, pc.End, ts, tsv)
		original += o
		ds.lateGaps -= gaps
		r, l := ds.fill(pc.Start, pc.End, ts, rtt, tsv)
		reorder += r
		late += l
		resent += pc.Len() - r - l
	}
	if original > 0 {
		ds.filledLateBytes -= int64(original)
		ds.filledReorder++
		ds.filledReorderBytes += int64(original)
	}
	ds.spuriousAtSend += int64(belowAck - min(belowAck, original))
	if reorder > 0 {
		ds.filledReorder++
		ds.filledReorderBytes += int64(reorder)
	}
	if late > 0 {
		ds.filledLate++
		ds.filledLateBytes += int64(late)
	}
	ds.dupArrivalBytes += int64(resent)
	if retx := late + resent - original; retx > 0 {
		ds.classify(ts, prev, rtt, int64(retx))
	}
	return reorder+late > 0
}

func (ds *dirState) classify(ts, prev time.Time, rtt time.Duration, bytes int64) {
	ds.retxPkts++
	ds.retxBytes += bytes
	silence := time.Duration(0)
	if !prev.IsZero() {
		silence = ts.Sub(prev)
	}
	switch {
	case silence >= max(minRTO, 2*rtt):
		ds.rto++
		ds.rtoEvents++
		ds.rtoStall += silence
		ds.rec, ds.recoverEnd = recoveryRTO, ds.hiEnd
	case ds.rec == recoveryRTO:
		ds.rto++
	case ds.rec == recoveryFast || ds.dupRunLen >= 3 || ds.sackSinceAdvance:
		ds.fast++
		if ds.rec == recoveryNone {
			ds.rec, ds.recoverEnd = recoveryFast, ds.hiEnd
		}
	default:
		ds.probe++
	}
}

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

// lateFill is a hole fill counted as a retransmission (loss upstream),
// kept so that the original, should it still arrive, moves the bytes to
// reordering: on a path that reorders by more than an RTT the sender
// retransmits a segment that was only delayed, the retransmission fills
// the hole, and the delayed original follows it.
type lateFill struct {
	start, end uint64
	// tsOpen is the TSval of the segment that opened the hole, fillTS that
	// of the retransmission that filled it.
	tsOpen, fillTS uint32
	// gap is set when this fill counted the hole in lateGaps.
	gap bool
	at  time.Time
}

// segTS is a segment's TSval, when it carries one.
type segTS struct {
	val uint32
	ok  bool
}

// dirState is one direction's data and the ACKs that acknowledge it.
type dirState struct {
	unwrap   analyze.SeqUnwrapper
	isnKnown bool
	isn      uint64
	// base is set once hiEnd is anchored: at the SYN, else at the first
	// data seen (a connection that started before the capture). seqLo is
	// that anchor, the lowest byte the direction's data can hold.
	base    bool
	seqLo   uint64
	synData int64
	// tfoLo/tfoHi is SYN data the SYN-ACK did not acknowledge: Linux
	// resends it after the handshake, and that resend is not loss.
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
	// lateFills are the most recent late fills with timestamps (at most
	// maxHoles), oldest first.
	lateFills []lateFill
	// ackedUnseen are hole bytes the receiver acknowledged without the
	// capture seeing them; Finish decides, once locality is known, whether
	// the capture missed them.
	ackedUnseen, ackedUnseenGaps int64

	hiAck    uint64
	ackKnown bool
	// lastAdvance is when the cumulative ACK last moved: Linux rearms its
	// retransmission and loss-probe timers there as well as at a send.
	lastAdvance      time.Time
	lastWin          uint16
	winKnown         bool
	dupRunLen        int
	dupRuns3         int64
	maxDupRun        int
	sackAcks         int64
	dsackBytes       int64
	sackSinceAdvance bool
	// sackBlocks counts the receiver's SACK blocks, sackInvalid those that
	// lay outside the data this direction carried: a box that shifts the
	// sequence numbers but not the SACK blocks back (an ISN-randomising
	// firewall) makes most of them so, and then none is used.
	sackBlocks, sackInvalid int64
	// dsacked holds the bytes D-SACKed so far, so a report repeated on
	// later ACKs counts once; sacked what the receiver SACKed above its
	// cumulative ACK.
	dsacked, sacked *analyze.RangeSet
	// stuckAcks counts the receiver's ACKs that stayed at hiAck although
	// the capture had already seen the byte there: its stack did not take
	// that byte, since in order it would have been accepted at once.
	stuckAcks int
	// dupPending are bytes that arrived again from the receiver's ACK
	// point on while its ACKs were stuck there. A D-SACK for the copy
	// shows the receiver had them after all; an ACK covering them without
	// one shows the copy was new to it, so it had dropped the first after
	// the capture point (droppedAfter, in droppedAfterGaps ranges).
	dupPending                     []analyze.Range
	droppedAfter, droppedAfterGaps int64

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
	// tsMax is the newest TSval seen from the sender so far.
	tsMax segTS
	fin   bool

	// ttls counts the sender's TTLs (RSTs excluded).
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

// fill takes [lo, hi) out of the open holes and returns how many of its
// bytes were the delayed original (reordering) and how many a
// retransmission of data lost before the capture point (see
// retransmitted).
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

// unlate finds the bytes of [lo, hi), a repeat of bytes the capture has
// seen, that a late fill had counted as lost upstream although this
// segment is their original: it was sent no later than the segment that
// opened the hole and before the retransmission that filled it (older
// TSvals). Those bytes were only reordered; it returns how many there
// were and how many late gaps went with them entirely. The retransmission
// stays a retransmission, and this copy a duplicate arrival.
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

// advance moves the cumulative ACK to ack: holes below it were never
// filled at the capture point although the receiver had their bytes.
func (ds *dirState) advance(ack uint64, ts time.Time) {
	ds.ackKnown = true
	ds.hiAck = ack
	ds.lastAdvance = ts
	ds.stuckAcks = 0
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
	if ds.sacked != nil {
		ds.sacked.TrimBelow(ack)
	}
	ds.resolveDropped(ack)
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

// ack processes the ACK fields of a segment sent by side d, which
// acknowledge the other direction's data.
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

	sackedNew := false
	if len(sack) > 0 {
		sackedNew = od.takeSACK(sack, ack)
	}

	if od.ackKnown && ack == od.hiAck && od.seenAtAck() {
		od.stuckAcks++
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

	if sackedNew {
		od.sackSinceAdvance = true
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

// takeSACK takes the SACK blocks of an ACK of this direction's data (ack
// is its cumulative ACK, unwrapped) and reports whether any of them SACKs
// data rather than reporting a duplicate. A block counts only when it lies
// inside the data the direction carried, as Linux's tcp_is_sackblock_valid
// requires: one outside it is in another sequence space, and repeated on
// every duplicate ACK it would read as D-SACKs for more bytes than were
// sent.
func (ds *dirState) takeSACK(sack [][2]uint32, ack uint64) (sackedNew bool) {
	ds.sackAcks++
	block := func(b [2]uint32) (analyze.Range, bool) {
		r := analyze.Range{Start: ds.unwrap.Near(b[0]), End: ds.unwrap.Near(b[1])}
		return r, ds.base && r.Start < r.End && r.Start >= ds.seqLo && r.End <= ds.hiEnd+1
	}
	for i, b := range sack {
		ds.sackBlocks++
		r, ok := block(b)
		if !ok {
			ds.sackInvalid++
			continue
		}
		if i == 0 {
			dsack := r.End <= ack
			if !dsack && len(sack) > 1 {
				if second, ok := block(sack[1]); ok {
					dsack = r.Start >= second.Start && r.End <= second.End
				}
			}
			if dsack {
				ds.noteDSACK(r)
				continue
			}
		}
		sackedNew = true
		if ds.sacked == nil {
			ds.sacked = analyze.NewRangeSet(maxHoles)
		}
		ds.sacked.Add(max(r.Start, ack), r.End)
	}
	return sackedNew
}

// seenAtAck reports whether the capture has seen the byte at the
// receiver's cumulative ACK point.
func (ds *dirState) seenAtAck() bool {
	return ds.base && ds.hiAck < ds.hiEnd && (len(ds.holes) == 0 || ds.holes[0].start > ds.hiAck)
}

// noteDSACK counts the bytes of a D-SACK block not reported before. The
// receiver had them, so a copy of them pending as dropped after the
// capture point was a spurious retransmission after all.
func (ds *dirState) noteDSACK(r analyze.Range) {
	if ds.dsacked == nil {
		ds.dsacked = analyze.NewRangeSet(maxHoles)
	}
	ds.dsackBytes += int64(ds.dsacked.Add(r.Start, r.End))
	ds.dupPending = cutRanges(ds.dupPending, r)
}

// resolveDropped settles the pending duplicates below the new cumulative
// ACK: the receiver acknowledged them without a D-SACK, so the copy was
// the first it kept.
func (ds *dirState) resolveDropped(ack uint64) {
	n := 0
	for _, r := range ds.dupPending {
		if r.Start >= ack {
			ds.dupPending[n] = r
			n++
			continue
		}
		ds.droppedAfter += int64(min(r.End, ack) - r.Start)
		ds.droppedAfterGaps++
		if r.End > ack {
			ds.dupPending[n] = analyze.Range{Start: ack, End: r.End}
			n++
		}
	}
	ds.dupPending = ds.dupPending[:n]
}

// unkept are the parts of [lo, hi), bytes the capture saw before, that the
// receiver did not keep: the segment repeats the bytes at its ACK point
// while its ACKs stayed there after the capture had shown it those bytes
// (at least stuckAcksMin times, so an ACK sent just before they arrived
// does not count). That holds without SACK, and unlike SACK blocks it
// cannot miss a range the receiver holds but has no room to report.
// Bytes in a hole, declined TFO SYN data and bytes the receiver SACKed are
// left out.
func (ds *dirState) unkept(lo, hi uint64) []analyze.Range {
	if ds.stuckAcks < stuckAcksMin || lo > ds.hiAck || hi <= ds.hiAck {
		return nil
	}
	rs := []analyze.Range{{Start: ds.hiAck, End: hi}}
	if ds.tfoHi > ds.tfoLo {
		rs = cutRanges(rs, analyze.Range{Start: ds.tfoLo, End: ds.tfoHi})
	}
	for _, h := range ds.holes {
		if h.start >= hi {
			break
		}
		rs = cutRanges(rs, analyze.Range{Start: h.start, End: h.end})
	}
	if ds.sacked == nil {
		return rs
	}
	var out []analyze.Range
	for _, r := range rs {
		out = append(out, ds.sacked.Gaps(r.Start, r.End)...)
	}
	return out
}

func (ds *dirState) addPending(rs []analyze.Range) {
	for _, r := range rs {
		if len(ds.dupPending) >= maxHoles {
			ds.dupPending = append(ds.dupPending[:0], ds.dupPending[1:]...)
		}
		ds.dupPending = append(ds.dupPending, r)
	}
}

// cutRanges removes c from every range of rs.
func cutRanges(rs []analyze.Range, c analyze.Range) []analyze.Range {
	out := rs[:0:0]
	for _, r := range rs {
		if r.End <= c.Start || r.Start >= c.End {
			out = append(out, r)
			continue
		}
		if r.Start < c.Start {
			out = append(out, analyze.Range{Start: r.Start, End: c.Start})
		}
		if c.End < r.End {
			out = append(out, analyze.Range{Start: c.End, End: r.End})
		}
	}
	return out
}

func (ds *dirState) closeZeroWindow(ts time.Time) {
	if ds.zeroOpen {
		ds.zeroOpen = false
		ds.zeroTotal += ts.Sub(ds.zeroSince)
	}
}

// data processes a segment carrying payload from side d (not a SYN).
func (st *flowState) data(p *analyze.Packet, d int) {
	ds := &st.dir[d]
	ts := p.Timestamp
	n := uint64(p.PayloadLen)
	start := ds.unwrap.Unwrap(p.TCP.Seq)
	end := start + n
	st.dataSeen = true
	if !ds.base {
		ds.base, ds.hiEnd, ds.seqLo = true, start, start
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

// repeat accounts [lo, hi), the part of a segment below hiEnd: SYN data
// resent after the server declined it, hole fills, and bytes the capture
// already saw. It reports whether any byte filled a hole.
func (ds *dirState) repeat(lo, hi uint64, ts, prev time.Time, rtt time.Duration, tsv segTS) (filled bool) {
	var belowAck uint64
	if ds.ackKnown && lo < ds.hiAck {
		belowAck = min(hi, ds.hiAck) - lo
	}

	unkept := ds.unkept(lo, hi)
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
	if original == 0 {
		ds.addPending(unkept)
	}
	if retx := late + resent - original; retx > 0 {
		ds.classify(lo, ts, prev, rtt, int64(retx))
	}
	return reorder+late > 0
}

// classify counts a retransmission starting at lo as fast, RTO-like or a
// probe when it is seen. Linux's RTO is never below SRTT + 200 ms, both
// its timers restart at a send and at an ACK that advances, and the RTO
// resends from the receiver's cumulative ACK point. So a retransmission
// covering that point after a silence of at least RTT + minRTO since the
// later of the last transmission and the last advance was sent by the
// timer, also when SACK blocks are pending (a lost fast retransmission
// ends in an RTO with SACK state intact). The tail-loss probe fires after
// about 2*SRTT and resends the last segment sent. With more than that one
// outstanding it does not start at the ACK point, however long the wait
// (under load SRTT grows far past the handshake's RTT). With only one, it
// stays below the bound up to an SRTT of 200 ms; beyond that Linux fires
// it no later than the RTO would, so the stall is a timer's either way.
// Else duplicate ACKs or SACK since the last cumulative ACK advance make
// it a fast retransmission, and anything else is a tail-loss probe or a
// RACK early retransmission. Later retransmissions of the same episode
// (until the ACK passes what was outstanding when it began) count with
// its first.
func (ds *dirState) classify(lo uint64, ts, prev time.Time, rtt time.Duration, bytes int64) {
	ds.retxPkts++
	ds.retxBytes += bytes
	silence, sinceTimer := time.Duration(0), time.Duration(0)
	if !prev.IsZero() {
		silence = ts.Sub(prev)
		sinceTimer = silence
		if ds.lastAdvance.After(prev) {
			sinceTimer = ts.Sub(ds.lastAdvance)
		}
	}
	atAck := !ds.ackKnown || lo <= ds.hiAck
	switch {
	case atAck && sinceTimer >= rtt+minRTO:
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

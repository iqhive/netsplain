package pathdiff

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

const (
	// endMargin is cut from the end of the time both captures ran before
	// anything sent in it counts as lost: it may still have been on its
	// way when the receiving capture stopped.
	endMargin = time.Second
	// tailMarginMin is the least time before the receiving capture stopped
	// that a retransmission must have been sent to count in full (see
	// coverage.tailMargin): timing noise on a short path.
	tailMarginMin = 20 * time.Millisecond
	// senderMissedShare is how much more than the sender capture holds
	// may arrive (or how much of its own byte range it may lack) before
	// the sender capture is taken to have dropped packets.
	senderMissedShare = 0.01
	// dominantShare is the share of a direction's data bytes one DSCP
	// value must carry for the data to be compared by histogram.
	dominantShare = 0.99
	// sackSlack is how far outside the data sender's byte range a SACK
	// block may lie and still be in its sequence space.
	sackSlack = 1 << 16
	// sackRewrittenShare is the share of SACK blocks that must lie in the
	// data sender's sequence space for the box to rewrite them.
	sackRewrittenShare = 0.9
	// defaultMSS sizes TCP data in segments when no SYN gave an MSS.
	defaultMSS = 1448
)

// tcpAcct is one direction's byte accounting over the stretch both
// captures saw.
type tcpAcct struct {
	sent, arrived, lost     uint64
	senderRetrans, spurious uint64
	// receiverMissed are bytes the receiver acknowledged that its capture
	// does not hold (counted as arrived); senderMissed bytes inside the
	// sender's range its capture does not hold.
	receiverMissed, senderMissed uint64
	senderIncomplete             bool
	lossy                        bool
}

// sides returns local direction d's sender-side and receiver-side data,
// and the receiver's reverse direction (its ACKs).
func (m *match) sides(d int) (s, r, rrev *dirState) {
	if m.senderLocal(d) {
		return m.l.dirs[d], m.p.dirs[m.pd(d)], m.p.dirs[m.pd(d)^1]
	}
	return m.p.dirs[m.pd(d)], m.l.dirs[d], m.l.dirs[d^1]
}

// senderOffset maps the sender capture's raw sequence numbers of local
// direction d onto the receiver capture's.
func (m *match) senderOffset(d int) uint32 {
	if m.senderLocal(d) {
		return m.off[d]
	}
	return -m.off[d]
}

// prepareTCP pairs the handshake packets and lets them, and the control
// packets, vote on which capture is at which end.
func (m *match) prepareTCP() {
	if m.flip {
		return
	}
	m.synPairs = pairSYNs(m.l.syns, m.p.syns)
	m.synackPairs = pairSYNs(m.l.synacks, m.p.synacks)
	m.eachTCPEvent(m.vote)
}

// compareTCP compares a TCP match once the clock is known.
func (m *match) compareTCP(cov *coverage) {
	mss := m.mss()
	for d := range 2 {
		s, r, rrev := m.sides(d)
		if s == nil || r == nil || !s.has || !r.has {
			continue
		}
		a := &m.dirs[d]
		if a.events == 0 {
			st, _ := s.ttl.mode()
			rt, _ := r.ttl.mode()
			a.ensure()
			a.hops[int(st)-int(rt)]++
		}
		a.compareMarks(s, r, mss)
		a.tcp = m.account(d, s, r, rrev, cov)
	}
	m.synDiff = firstDiff(m, 0, m.synPairs)
	m.synackDiff = firstDiff(m, 1, m.synackPairs)
	m.checkSACK()
	if m.nearClient && m.l.synCount > m.p.synCount && len(m.p.syns) > 0 {
		for _, s := range m.l.syns[:min(len(m.l.syns), m.l.synCount-m.p.synCount)] {
			if cov.inPeer(s.t.UnixNano(), endMargin) {
				m.missingSYNs++
			}
		}
	}
}

// mss is the data segment size the flow's SYNs allow.
func (m *match) mss() int {
	v := 0
	for _, r := range [][]synRec{m.l.syns, m.l.synacks} {
		if len(r) > 0 && r[0].opts.MSS > 0 && (v == 0 || r[0].opts.MSS < v) {
			v = r[0].opts.MSS
			if r[0].opts.Timestamps {
				v -= 12
			}
		}
	}
	if v <= 0 {
		return defaultMSS
	}
	return v
}

// account counts local direction d's bytes over the byte range both
// captures cover, and only what the sender sent while the receiving
// capture ran: sent (repeats included), arrived, and what was lost
// between the captures.
func (m *match) account(d int, s, r, rrev *dirState, cov *coverage) *tcpAcct {
	toSender := func(t int64) int64 {
		if m.senderLocal(d) {
			return t
		}
		return t + cov.off
	}
	if cov.w1 <= cov.w0 {
		return nil
	}
	refRecv := s.anchorRaw + m.senderOffset(d)
	delta := int64(posNear(refRecv, r.anchorPos)) - int64(s.anchorPos)
	lo := max(int64(s.lo), int64(r.lo)-delta)
	hi := min(int64(s.hi), int64(r.hi)-delta)

	w0 := toSender(cov.w0)
	if w0 > s.firstT {
		lo = max(lo, int64(s.upperAt(w0)))
	}
	if hi <= lo {
		return nil
	}
	ul, uh := uint64(lo), uint64(hi)
	rl, rh := uint64(lo+delta), uint64(hi+delta)

	recvEnd := cov.l1
	if m.senderLocal(d) {
		recvEnd = cov.p1 - cov.off
	}
	early, late := s.repeatsIn(ul, uh, toSender(recvEnd-cov.tailMargin()))
	recvRepeats, _ := r.repeatsIn(rl, rh, math.MaxInt64)
	a := &tcpAcct{
		senderRetrans: early + min(late, recvRepeats-min(recvRepeats, early)),
		spurious:      recvRepeats,
		lossy:         s.cov.Lossy() || r.cov.Lossy() || s.repeatsBounded || r.repeatsBounded,
	}
	a.sent = s.cov.Covered(ul, uh) + a.senderRetrans
	a.arrived = r.cov.Covered(rl, rh) + a.spurious
	for _, g := range s.cov.Gaps(ul, uh) {
		a.senderMissed += g.Len()
	}
	if rrev != nil && rrev.ackSeen {
		top := min(rh, posNear(rrev.maxAck, r.hi), r.hi)
		for _, g := range r.cov.Gaps(rl, top) {
			a.receiverMissed += g.Len()
		}
	}

	a.sent += a.senderMissed
	a.arrived += a.receiverMissed
	if float64(a.senderMissed) > senderMissedShare*float64(uh-ul) ||
		float64(a.arrived) > (1+senderMissedShare)*float64(a.sent) {
		a.senderIncomplete = true
		return a
	}
	if a.sent > a.arrived {
		a.lost = a.sent - a.arrived
	}
	return a
}

// tailMargin is how long before the receiving capture stopped a
// retransmission must have been sent to have reached it: twice the
// path's minimum RTT (one crossing plus as much again for queueing), at
// least tailMarginMin, at most endMargin, and endMargin when the RTT is
// unknown. A longer margin would hide real loss in the last moments of
// two captures that end together.
func (c *coverage) tailMargin() int64 {
	if !c.haveRTT {
		return int64(endMargin)
	}
	return min(int64(endMargin), max(2*c.minRTT, int64(tailMarginMin)))
}

// compareMarks compares a direction's data marking by histogram: data
// packets cannot be matched 1:1 (segmentation offload changes them
// between the captures), so marks are compared by bytes and counted in
// MSS-sized segments.
func (a *dirAcc) compareMarks(s, r *dirState, mss int) {
	a.ensure()
	segs := func(b int64) int64 {
		if b <= 0 {
			return 0
		}
		return max(1, (b+int64(mss)/2)/int64(mss))
	}
	var sd, rd [64]int64
	var se, re [4]int64
	for i, k := range s.tosBytes.k {
		sd[k>>2] += s.tosBytes.n[i]
		se[k&3] += s.tosBytes.n[i]
	}
	for i, k := range r.tosBytes.k {
		rd[k>>2] += r.tosBytes.n[i]
		re[k&3] += r.tosBytes.n[i]
	}
	switch x, ok := dominant(sd[:]); {
	case ok:
		for y, b := range rd {
			if n := segs(b); n > 0 {
				a.dscp[[2]uint8{uint8(x), uint8(y)}] += n
			}
		}

	default:
		a.dscpMixed = true
	}

	const notECT, ect1, ect0, ce = 0, 1, 2, 3
	dom := ect0
	if se[ect1] > se[ect0] {
		dom = ect1
	}
	add := func(from, to int, b int64) {
		if n := segs(b); n > 0 {
			a.ecn[[2]uint8{uint8(from), uint8(to)}] += n
		}
	}

	add(notECT, notECT, min(se[notECT], re[notECT]))
	add(ce, ce, min(se[ce], re[ce]))
	if se[dom] == 0 {
		for _, e := range []int{ect1, ect0, ce} {
			add(notECT, e, re[e]-se[e])
		}
		return
	}
	other := ect0 + ect1 - dom
	add(dom, ce, re[ce]-se[ce])
	add(dom, other, re[other]-se[other])
	add(dom, notECT, re[notECT]-se[notECT])
	add(dom, dom, re[dom])
}

// dominant returns the value holding at least dominantShare of the
// counts.
func dominant(c []int64) (int, bool) {
	var total int64
	best := 0
	for i, n := range c {
		total += n
		if n > c[best] {
			best = i
		}
	}
	return best, total > 0 && float64(c[best]) >= dominantShare*float64(total)
}

// sentRecv orients a handshake packet pair of local direction d.
func (m *match) sentRecv(d int, c synCompare) (sent, recv *synRec) {
	if m.senderLocal(d) {
		return c.l, c.p
	}
	return c.p, c.l
}

func firstDiff(m *match, d int, pairs []synCompare) *optDiff {
	for _, c := range pairs {
		if df := diffSYN(m.sentRecv(d, c)); df != nil {
			return df
		}
	}
	return nil
}

// optDiff is how a SYN or SYN-ACK changed between the captures, [sent,
// received] where a value changed.
type optDiff struct {
	MSS     []int    `json:"mss,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Added   []string `json:"added,omitempty"`
	WScale  []int    `json:"wscale,omitempty"`
	Window  []int    `json:"window,omitempty"`
	SYNData []int    `json:"syn_data,omitempty"`
}

// Option names in findings and the detail.
const (
	optMSS       = "MSS"
	optSACK      = "SACK-permitted"
	optWScale    = "window scale"
	optTimestamp = "timestamps"
	optTFO       = "TCP Fast Open"
)

func optNames(o common.TCPOptions) []string {
	var out []string
	if o.MSS > 0 {
		out = append(out, optMSS)
	}
	if o.SACKPermitted {
		out = append(out, optSACK)
	}
	if o.WScale >= 0 {
		out = append(out, optWScale)
	}
	if o.Timestamps {
		out = append(out, optTimestamp)
	}
	if o.FastOpen {
		out = append(out, optTFO)
	}
	for _, k := range o.Unknown {
		if n := fmt.Sprintf("option %d", k); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// diffSYN compares a SYN as sent with the same SYN as received; nil when
// nothing changed.
func diffSYN(sent, recv *synRec) *optDiff {
	df := &optDiff{}
	changed := false
	so, ro := optNames(sent.opts), optNames(recv.opts)
	for _, n := range so {
		if !slices.Contains(ro, n) {
			df.Removed, changed = append(df.Removed, n), true
		}
	}
	for _, n := range ro {
		if !slices.Contains(so, n) {
			df.Added, changed = append(df.Added, n), true
		}
	}
	if sent.opts.MSS > 0 && recv.opts.MSS > 0 && sent.opts.MSS != recv.opts.MSS {
		df.MSS, changed = []int{sent.opts.MSS, recv.opts.MSS}, true
	}
	if sent.opts.WScale >= 0 && recv.opts.WScale >= 0 && sent.opts.WScale != recv.opts.WScale {
		df.WScale, changed = []int{sent.opts.WScale, recv.opts.WScale}, true
	}
	if sent.window != recv.window {
		df.Window, changed = []int{int(sent.window), int(recv.window)}, true
	}
	if sent.payload != recv.payload {
		df.SYNData, changed = []int{sent.payload, recv.payload}, true
	}
	if !changed {
		return nil
	}
	return df
}

// checkSACK checks, for each direction whose sequence numbers a box
// shifts, whether the SACK blocks reaching the data sender lie in its own
// sequence space: a box that shifts sequence numbers must shift SACK
// blocks back, or the sender cannot use them.
func (m *match) checkSACK() {
	for d := range 2 {
		if !m.offKnown[d] || m.off[d] == 0 {
			continue
		}
		var s, acks *dirState
		switch {
		case m.senderLocal(d):
			s, acks = m.l.dirs[d], m.l.dirs[d^1]

		default:
			s, acks = m.p.dirs[m.pd(d)], m.p.dirs[m.pd(d)^1]
		}
		if s == nil || acks == nil || !s.has {
			continue
		}
		for _, b := range acks.sacks {
			m.sackChecked++
			pos := int64(posNear(b[0], s.lo))
			if pos >= int64(s.lo)-sackSlack && pos <= int64(s.hi)+sackSlack {
				m.sackInSpace++
			}
		}
	}
}

// sackRewritten is nil when no SACK block could be checked.
func (m *match) sackRewritten() *bool {
	if m.sackChecked == 0 {
		return nil
	}
	ok := float64(m.sackInSpace) >= sackRewrittenShare*float64(m.sackChecked)
	return &ok
}

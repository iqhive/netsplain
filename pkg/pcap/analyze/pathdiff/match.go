package pathdiff

import (
	"slices"
	"time"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

const (
	// udpMatchShare is the share of the smaller side's matchable datagrams
	// that must match one counterpart flow for two UDP flows to match.
	udpMatchShare = 0.5
	// maxDataCandidates bounds the counterparts tried for a TCP flow
	// without a handshake, and maxDataKeysTried the control keys looked up
	// per candidate, so a busy server ring stays cheap.
	maxDataCandidates = 4096
	maxDataKeysTried  = 2048
)

// Match methods, as in the detail.
const (
	matchISN   = "isn"
	matchTSval = "tsval"
	matchData  = "data"
	matchUDP   = "udp-key"
)

// match is one flow seen in both captures.
type match struct {
	l, p   *flowState
	how    string
	strong bool
	// flip is set when the two flow tables oriented the flow differently
	// (a mid-stream flow whose ports NAT reordered): local direction d is
	// the peer's direction d^1.
	flip bool
	// off is, per local direction, the peer capture's raw sequence number
	// minus the local one for that direction's data; offKnown says it was
	// measured (from the SYN or SYN-ACK).
	off      [2]uint32
	offKnown [2]bool
	// nearClient is set when the local capture is the client's end of
	// the path: client->server packets pass it first.
	nearClient bool
	// locVotes and ttlVotes argue for nearClient (positive) or against.
	locVotes, ttlVotes int

	dirs [2]dirAcc
	// The handshake packets seen at both captures and the first change
	// each showed; SACK blocks checked against the data sender's sequence
	// space; the client's SYNs that did not reach the peer capture.
	synDiff, synackDiff *optDiff
	synPairs            []synCompare
	synackPairs         []synCompare
	sackChecked         int
	sackInSpace         int
	missingSYNs         int
}

// pd is the peer's direction index for local direction d.
func (m *match) pd(d int) int {
	if m.flip {
		return d ^ 1
	}
	return d
}

// senderLocal reports whether local direction d's packets pass the local
// capture first.
func (m *match) senderLocal(d int) bool { return (d == 0) == m.nearClient }

// dirAcc is what one direction of a match showed.
type dirAcc struct {
	hops     map[int]int64
	dscp     map[[2]uint8]int64
	ecn      map[[2]uint8]int64
	ipidSame int64
	ipidDiff int64
	// events counts 1:1 packets; dscpMixed is set when the sender's data
	// carried several DSCP values, so its data was not compared.
	events    int64
	dscpMixed bool
	tcp       *tcpAcct
	udp       *udpAcct
}

func (a *dirAcc) ensure() {
	if a.hops == nil {
		a.hops = map[int]int64{}
		a.dscp = map[[2]uint8]int64{}
		a.ecn = map[[2]uint8]int64{}
	}
}

func (a *dirAcc) note(sentTTL, recvTTL, sentTOS, recvTOS uint8) {
	a.ensure()
	a.events++
	a.hops[int(sentTTL)-int(recvTTL)]++
	a.dscp[[2]uint8{sentTOS >> 2, recvTOS >> 2}]++
	a.ecn[[2]uint8{sentTOS & 3, recvTOS & 3}]++
}

// event is one packet matched 1:1 between the captures.
type event struct {
	dir                    int // local direction
	tl, tp                 int64
	ttlL, ttlP, tosL, tosP uint8
	ipidL, ipidP           uint16
	v4                     bool
}

// record notes a 1:1 packet, oriented by m's sender side, and its delay
// for the clock.
func (m *match) record(ev *event, ck *clock) {
	a := &m.dirs[ev.dir]
	switch {
	case m.senderLocal(ev.dir):
		a.note(ev.ttlL, ev.ttlP, ev.tosL, ev.tosP)
		ck.fwd(ev.tp - ev.tl)

	default:
		a.note(ev.ttlP, ev.ttlL, ev.tosP, ev.tosL)
		ck.rev(ev.tp - ev.tl)
	}
	if ev.v4 {
		switch {
		case ev.ipidL == ev.ipidP:
			a.ipidSame++

		default:
			a.ipidDiff++
		}
	}
}

// vote counts an event's TTLs towards nearClient: the capture nearer a
// packet's sender sees the higher TTL.
func (m *match) vote(ev *event) {
	switch {
	case ev.ttlL == ev.ttlP:
	case (ev.ttlL > ev.ttlP) == (ev.dir == 0):
		m.ttlVotes++
	default:
		m.ttlVotes--
	}
}

// decideSides works out which end of the path each capture is at:
// locality first (a capture holds its own host's addresses), then TTLs,
// else the local capture is taken for the client's.
func (m *match) decideSides(lenv, penv *analyze.Env) {
	lc, ls := lenv.Locality(m.l.f.Client.Addr()), lenv.Locality(m.l.f.Server.Addr())
	pc, ps := penv.Locality(m.p.f.Client.Addr()), penv.Locality(m.p.f.Server.Addr())
	if m.flip {
		pc, ps = ps, pc
	}
	vote := func(near, far analyze.Locality, sign int) {
		if near == analyze.LocalityLocal && far != analyze.LocalityLocal {
			m.locVotes += sign
		}
	}
	vote(lc, ls, 1)
	vote(ls, lc, -1)
	vote(pc, ps, -1)
	vote(ps, pc, 1)
	switch {
	case m.locVotes != 0:
		m.nearClient = m.locVotes > 0
	case m.ttlVotes != 0:
		m.nearClient = m.ttlVotes > 0
	default:
		m.nearClient = !m.dataTTLSaysFar()
	}
}

// dataTTLSaysFar compares the data TTLs of a match without 1:1 packets:
// it reports whether the peer capture sees the client's data with the
// higher TTL.
func (m *match) dataTTLSaysFar() bool {
	for d := range 2 {
		l, p := m.l.dirs[d], m.p.dirs[m.pd(d)]
		if l == nil || p == nil || l.packets == 0 || p.packets == 0 {
			continue
		}
		lt, _ := l.ttl.mode()
		pt, _ := p.ttl.mode()
		if lt != pt {
			return (pt > lt) == (d == 0)
		}
	}
	return false
}

// clock collects the one-way differences of 1:1 packets: fwd for packets
// that passed the local capture first (peer time minus local time = delay
// plus offset), rev for the others (offset minus delay).
type clock struct {
	fwdMin, revMax int64
	nf, nr         int64
}

func (c *clock) fwd(d int64) {
	if c.nf == 0 || d < c.fwdMin {
		c.fwdMin = d
	}
	c.nf++
}

func (c *clock) rev(d int64) {
	if c.nr == 0 || d > c.revMax {
		c.revMax = d
	}
	c.nr++
}

// coverage is the two captures' time spans and the clock offset between
// them (peer clock minus local clock).
type coverage struct {
	off           int64
	known, oneWay bool
	minRTT        int64
	haveRTT       bool
	l0, l1        int64 // local span, local clock
	p0, p1        int64 // peer span, peer clock
	w0, w1        int64 // both running, local clock
}

func newCoverage(ck *clock, lenv, penv *analyze.Env) *coverage {
	c := &coverage{}
	switch {
	case ck.nf > 0 && ck.nr > 0:
		c.off, c.known = (ck.fwdMin+ck.revMax)/2, true
		c.minRTT, c.haveRTT = ck.fwdMin-ck.revMax, true
	case ck.nf > 0:
		c.off, c.known, c.oneWay = ck.fwdMin, true, true
	case ck.nr > 0:
		c.off, c.known, c.oneWay = ck.revMax, true, true
	}
	c.l0, c.l1 = nanos(lenv.First), nanos(lenv.Last)
	c.p0, c.p1 = nanos(penv.First), nanos(penv.Last)
	c.w0, c.w1 = max(c.l0, c.p0-c.off), min(c.l1, c.p1-c.off)
	return c
}

func nanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// overlap is how long both captures ran.
func (c *coverage) overlap() time.Duration {
	if c.w1 <= c.w0 {
		return 0
	}
	return time.Duration(c.w1 - c.w0)
}

// inPeer reports whether local time t lies inside the peer capture's span,
// at least margin before its end.
func (c *coverage) inPeer(t int64, margin time.Duration) bool {
	pt := t + c.off
	return pt >= c.p0 && pt <= c.p1-int64(margin)
}

// inLocal is inPeer the other way round: peer time t inside the local
// capture's span.
func (c *coverage) inLocal(t int64, margin time.Duration) bool {
	lt := t - c.off
	return lt >= c.l0 && lt <= c.l1-int64(margin)
}

type portKey struct {
	v    uint32
	port uint16
}

// matchFlows pairs the two captures' flows; each flow is used once.
func (a *Analyzer) matchFlows() []*match {
	used := map[*flowState]bool{}
	out := a.matchTCP(used)
	return append(out, a.matchUDP(used)...)
}

func (a *Analyzer) matchTCP(used map[*flowState]bool) []*match {
	L, P := a.sides[0], a.sides[1]
	byISN := map[portKey][]*flowState{}
	byTS := map[portKey][]*flowState{}
	byPort := map[uint16][]*flowState{}
	for _, pf := range P.list {
		if pf.f.Proto != 6 {
			continue
		}
		port := pf.f.Server.Port()
		if len(pf.syns) > 0 {
			k := portKey{pf.syns[0].seq, port}
			byISN[k] = append(byISN[k], pf)
			for i, s := range pf.syns {
				if s.hasTS && (i == 0 || s.tsval != pf.syns[i-1].tsval) {
					k := portKey{s.tsval, port}
					byTS[k] = append(byTS[k], pf)
				}
			}
		}
		byPort[port] = append(byPort[port], pf)
		if cp := pf.f.Client.Port(); cp != port {
			byPort[cp] = append(byPort[cp], pf)
		}
	}
	var out []*match
	for _, lf := range L.list {
		if lf.f.Proto != 6 {
			continue
		}
		var m *match
		port := lf.f.Server.Port()
		if len(lf.syns) > 0 {
			m = pickISN(lf, byISN[portKey{lf.syns[0].seq, port}], used)
			for i := 0; m == nil && i < len(lf.syns); i++ {
				if s := lf.syns[i]; s.hasTS {
					m = pickTSval(lf, byTS[portKey{s.tsval, port}], used)
				}
			}
		}
		if m == nil {
			m = pickData(lf, byPort[port], used)
		}
		if m != nil {
			used[m.p] = true
			out = append(out, m)
		}
	}
	return out
}

// handshakeOffsets fills m's sequence offsets from the two captures' SYN
// and SYN-ACK.
func (m *match) handshakeOffsets() {
	if len(m.l.syns) > 0 && len(m.p.syns) > 0 {
		m.off[0], m.offKnown[0] = m.p.syns[0].seq-m.l.syns[0].seq, true
	}
	if len(m.l.synacks) > 0 && len(m.p.synacks) > 0 {
		m.off[1], m.offKnown[1] = m.p.synacks[0].seq-m.l.synacks[0].seq, true
	}
}

// pickISN matches by the client's ISN; a candidate whose server ISN is
// the same too is a strong match and preferred.
func pickISN(lf *flowState, cands []*flowState, used map[*flowState]bool) *match {
	var best *match
	for _, pf := range cands {
		if used[pf] {
			continue
		}
		strong := len(lf.synacks) > 0 && len(pf.synacks) > 0 && lf.synacks[0].seq == pf.synacks[0].seq
		if best == nil || (strong && !best.strong) {
			best = &match{l: lf, p: pf, how: matchISN, strong: strong}
		}
		if strong {
			break
		}
	}
	if best != nil {
		best.handshakeOffsets()
	}
	return best
}

// pickTSval matches by a SYN's TSval: a box that randomises sequence
// numbers leaves timestamps alone.
func pickTSval(lf *flowState, cands []*flowState, used map[*flowState]bool) *match {
	for _, pf := range cands {
		if used[pf] {
			continue
		}
		m := &match{l: lf, p: pf, how: matchTSval}
		m.handshakeOffsets()
		return m
	}
	return nil
}

// pickData matches a flow caught without its handshake in one capture:
// both directions' sequence ranges overlap and at least one pure control
// packet is identical.
func pickData(lf *flowState, cands []*flowState, used map[*flowState]bool) *match {
	port := lf.f.Server.Port()
	for i, pf := range cands {
		if i >= maxDataCandidates {
			break
		}
		if used[pf] || pf.f.Proto != 6 {
			continue
		}
		for _, flip := range []bool{false, true} {
			if flip && pf.f.Client.Port() != port || !flip && pf.f.Server.Port() != port {
				continue
			}
			m := &match{l: lf, p: pf, how: matchData, flip: flip}
			if !m.dataOverlap() {
				continue
			}
			found := false
			m.eachCtl(maxDataKeysTried, func(*event) { found = true })
			if found {
				return m
			}
		}
	}
	return nil
}

// dataOverlap reports whether every direction with data in both captures
// covers overlapping raw sequence ranges, and at least one does.
func (m *match) dataOverlap() bool {
	any := false
	for d := range 2 {
		l, p := m.l.dirs[d], m.p.dirs[m.pd(d)]
		if l == nil || p == nil || !l.has || !p.has {
			continue
		}
		ll, lh := uint32(l.lo)+m.off[d], uint32(l.hi)+m.off[d]
		pl, ph := uint32(p.lo), uint32(p.hi)
		if !analyze.SeqLess(ll, ph) || !analyze.SeqLess(pl, lh) {
			return false
		}
		any = true
	}
	return any
}

// eachCtl calls fn for every pure control packet seen once in each
// capture (at most limit lookups; 0 = all). A packet of local direction d
// acknowledges direction d^1's data, so its ACK number moves by that
// direction's offset.
func (m *match) eachCtl(limit int, fn func(*event)) {
	n := 0
	for k, lr := range m.l.ctl {
		if limit > 0 && n >= limit {
			return
		}
		n++
		if lr.dup {
			continue
		}
		pk := k
		pk.ack = k.ack + m.off[lr.dir^1]
		pr, ok := m.p.ctl[pk]
		if !ok || pr.dup || int(pr.dir) != m.pd(int(lr.dir)) {
			continue
		}
		fn(&event{dir: int(lr.dir), tl: lr.t, tp: pr.t, ttlL: lr.ttl, ttlP: pr.ttl, tosL: lr.tos, tosP: pr.tos,
			ipidL: lr.ipid, ipidP: pr.ipid, v4: lr.v4 && pr.v4})
	}
}

// synCompare is one SYN (or SYN-ACK) seen at both captures.
type synCompare struct{ l, p *synRec }

// pairSYNs pairs the SYN records of two captures: by TSval, else by IPv4
// ID when the IDs are distinct, else in order when both saw as many.
func pairSYNs(l, p []synRec) []synCompare {
	var out []synCompare
	used := make([]bool, len(p))
	for i := range l {
		if !l[i].hasTS {
			continue
		}
		for j := range p {
			if !used[j] && p[j].hasTS && p[j].tsval == l[i].tsval {
				used[j] = true
				out = append(out, synCompare{&l[i], &p[j]})
				break
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	if distinctIPIDs(l) && distinctIPIDs(p) {
		for i := range l {
			for j := range p {
				if !used[j] && p[j].ipid == l[i].ipid {
					used[j] = true
					out = append(out, synCompare{&l[i], &p[j]})
					break
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if len(l) == len(p) {
		for i := range l {
			out = append(out, synCompare{&l[i], &p[i]})
		}
	}
	return out
}

func distinctIPIDs(r []synRec) bool {
	seen := map[uint16]bool{}
	for _, s := range r {
		if !s.v4 || s.ipid == 0 || seen[s.ipid] {
			return false
		}
		seen[s.ipid] = true
	}
	return len(r) > 0
}

func synEvent(dir int, c synCompare) *event {
	return &event{dir: dir, tl: c.l.t.UnixNano(), tp: c.p.t.UnixNano(), ttlL: c.l.ttl, ttlP: c.p.ttl,
		tosL: c.l.tos, tosP: c.p.tos, ipidL: c.l.ipid, ipidP: c.p.ipid, v4: c.l.v4 && c.p.v4}
}

// eachTCPEvent calls fn for every 1:1 packet of a TCP match: SYNs,
// SYN-ACKs and pure control packets.
func (m *match) eachTCPEvent(fn func(*event)) {
	for _, c := range m.synPairs {
		fn(synEvent(0, c))
	}
	for _, c := range m.synackPairs {
		fn(synEvent(1, c))
	}
	m.eachCtl(0, fn)
}

// udpVote counts the datagrams two UDP flows share.
type udpVote struct {
	l, p     int32
	n, flips int64
	ttl      int
}

func (a *Analyzer) matchUDP(used map[*flowState]bool) []*match {
	L, P := a.sides[0], a.sides[1]
	votes := map[[2]int32]*udpVote{}
	for i := range L.udp {
		r := &L.udp[i]
		if r.ambiguous {
			continue
		}
		j, ok := P.udpKeys[r.key]
		if !ok {
			continue
		}
		q := &P.udp[j]
		if q.ambiguous {
			continue
		}
		k := [2]int32{r.flow, q.flow}
		v := votes[k]
		if v == nil {
			v = &udpVote{l: r.flow, p: q.flow}
			votes[k] = v
		}
		v.n++
		if r.dir != q.dir {
			v.flips++
		}
		if r.ttl != q.ttl {
			switch {
			case (r.ttl > q.ttl) == (r.dir == 0):
				v.ttl++

			default:
				v.ttl--
			}
		}
	}
	all := make([]*udpVote, 0, len(votes))
	for _, v := range votes {
		all = append(all, v)
	}
	slices.SortFunc(all, func(x, y *udpVote) int {
		if x.n != y.n {
			return int(y.n - x.n)
		}
		if x.l != y.l {
			return int(x.l - y.l)
		}
		return int(x.p - y.p)
	})
	usedL := map[int32]bool{}
	var out []*match
	for _, v := range all {
		lf, pf := L.list[v.l], P.list[v.p]
		if usedL[v.l] || used[pf] {
			continue
		}
		smaller := min(lf.udpEligible[0]+lf.udpEligible[1], pf.udpEligible[0]+pf.udpEligible[1])
		if float64(v.n) < udpMatchShare*float64(smaller) {
			continue
		}
		usedL[v.l], used[pf] = true, true
		out = append(out, &match{l: lf, p: pf, how: matchUDP, flip: 2*v.flips > v.n, ttlVotes: v.ttl})
	}
	slices.SortFunc(out, func(x, y *match) int { return int(x.l.idx - y.l.idx) })
	return out
}

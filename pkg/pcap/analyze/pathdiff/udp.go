package pathdiff

import "github.com/iqhive/netsplain/pkg/pcap/analyze"

// udpAcct is one direction of a UDP match.
type udpAcct struct {
	// matched counts datagrams seen at both captures; sent those the
	// sender capture holds while the receiving capture ran, lost those
	// of them the receiving capture lacks; receiverOnly the datagrams
	// only the receiving capture holds; duplicates the extra copies it
	// holds of matched ones; reordered those arriving after a datagram
	// sent later.
	matched, sent, lost      int64
	receiverOnly, duplicates int64
	senderDuplicates         int64
	reordered                int64
	owd                      analyze.Samples // ms, receiver time minus sender time
	maxOrder                 int32
	ordered                  bool
	gso                      bool
}

func (a *dirAcc) udpAcc() *udpAcct {
	if a.udp == nil {
		a.udp = &udpAcct{owd: analyze.Samples{Cap: 4096}}
	}
	return a.udp
}

// maxDatagram is the largest UDP payload one 1500-byte packet carries; a
// larger record is a GSO batch (or a GRO merge), of which only the first
// datagram's leading bytes are captured.
func maxDatagram(v4 bool) int32 {
	if v4 {
		return 1500 - 20 - 8
	}
	return 1500 - 40 - 8
}

func (r *udpRec) oversize() bool { return r.size > maxDatagram(r.v4) }

// udpMatches maps each side's flow index to its UDP match.
func udpMatches(ms []*match) (byL, byP map[int32]*match) {
	byL, byP = map[int32]*match{}, map[int32]*match{}
	for _, m := range ms {
		if m.how == matchUDP {
			byL[m.l.idx], byP[m.p.idx] = m, m
		}
	}
	return byL, byP
}

// udpEvents links the datagrams of matched UDP flows 1:1 and records each
// pair, in the receiving capture's order so reordering can be counted.
func (a *Analyzer) udpEvents(ms []*match, ck *clock) {
	L, P := a.sides[0], a.sides[1]
	byL, byP := udpMatches(ms)
	for i := range L.udp {
		r := &L.udp[i]
		m := byL[r.flow]
		if m == nil || r.ambiguous {
			continue
		}
		j, ok := P.udpKeys[r.key]
		if !ok {
			continue
		}
		q := &P.udp[j]
		if q.flow != m.p.idx || q.ambiguous || int(q.dir) != m.pd(int(r.dir)) {
			continue
		}

		if r.size != q.size && !r.oversize() && !q.oversize() {
			continue
		}
		r.match, q.match = j+1, int32(i)+1
	}
	for s, sd := range a.sides {
		local := s == int(analyze.SideLocal)
		by, other := byL, P
		if !local {
			by, other = byP, L
		}
		for i := range sd.udp {
			x := &sd.udp[i]
			m := by[x.flow]
			if m == nil || x.match == 0 {
				continue
			}
			d := int(x.dir)
			if !local {
				d = m.pd(d)
			}
			if m.senderLocal(d) == local {
				continue
			}
			y := &other.udp[x.match-1]
			acc := m.dirs[d].udpAcc()
			acc.matched++
			ev := &event{dir: d, v4: x.v4 && y.v4}
			l, p := x, y
			if !local {
				l, p = y, x
			}
			ev.tl, ev.tp, ev.ttlL, ev.ttlP, ev.tosL, ev.tosP, ev.ipidL, ev.ipidP = l.t, p.t, l.ttl, p.ttl, l.tos, p.tos, l.ipid, p.ipid
			m.record(ev, ck)
			acc.owd.Add(float64(x.t-y.t) / 1e6)
			switch {
			case acc.ordered && x.match-1 < acc.maxOrder:
				acc.reordered++

			default:
				acc.maxOrder, acc.ordered = x.match-1, true
			}
			if x.dups > y.dups {
				acc.duplicates += int64(x.dups - y.dups)
			}
			if x.oversize() || y.oversize() {
				acc.gso = true
			}
		}
	}
}

// udpLoss counts, once the clock is known, what each sender sent while
// the receiving capture ran and which of it never arrived, and what only
// the receiving capture holds.
func (a *Analyzer) udpLoss(ms []*match, cov *coverage) {
	byL, byP := udpMatches(ms)
	for s, sd := range a.sides {
		local := s == int(analyze.SideLocal)
		by := byL
		if !local {
			by = byP
		}
		inOther := func(t int64, margin bool) bool {
			mg := endMargin
			if !margin {
				mg = 0
			}
			if local {
				return cov.inPeer(t, mg)
			}
			return cov.inLocal(t, mg)
		}
		for i := range sd.udp {
			x := &sd.udp[i]
			m := by[x.flow]
			if m == nil || x.ambiguous {
				continue
			}
			d := int(x.dir)
			if !local {
				d = m.pd(d)
			}
			acc := m.dirs[d].udpAcc()
			if m.senderLocal(d) == local {
				if x.oversize() {
					acc.gso = true
				}
				acc.senderDuplicates += int64(x.dups)
				if !inOther(x.t, true) {
					continue
				}
				acc.sent++
				if x.match == 0 {
					acc.lost++
				}
				continue
			}
			if x.match == 0 && inOther(x.t, false) {
				acc.receiverOnly++
			}
		}
	}
}

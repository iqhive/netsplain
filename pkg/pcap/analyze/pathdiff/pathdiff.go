package pathdiff

import (
	"hash/fnv"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Name is the analyzer's name in reports.
const Name = "path-diff"

// Factory registers the analyzer.
var Factory = analyze.PairFactory{Name: Name, New: func() analyze.PairAnalyzer { return New() }}

const (
	// maxCtlKeys bounds the pure-control-packet keys kept per flow and
	// side; maxUDPKeys the datagram keys. Beyond them only totals are kept
	// and the detail says bounded.
	maxCtlKeys = 256 << 10
	maxUDPKeys = 1 << 20
	// maxSYNs bounds the SYN (and SYN-ACK) records kept per flow: enough
	// for every retransmission of one handshake.
	maxSYNs = 16
	// maxSACKBlocks bounds the SACK blocks kept per direction for the
	// rewrite check.
	maxSACKBlocks = 1024
	// maxRepeatEvents bounds the retransmission ranges kept per
	// direction; beyond it repeats are spread evenly over the flow.
	maxRepeatEvents = 1 << 16
	// maxProgress bounds the (time, highest byte) checkpoints kept per
	// direction to cut the byte accounting to the time both captures ran.
	maxProgress = 4096
	// udpKeyBytes is how much of a datagram's payload its key hashes;
	// udpKeyMin how much must be captured for a datagram to be matched.
	udpKeyBytes = 32
	udpKeyMin   = 16
	// maxHist bounds the distinct values a per-direction histogram holds.
	maxHist = 32
)

// Analyzer is the path-diff pair analyzer.
type Analyzer struct {
	sides [2]*side
}

// New returns an analyzer ready for one pair of captures.
func New() *Analyzer { return &Analyzer{sides: [2]*side{newSide(), newSide()}} }

// Name is Name.
func (a *Analyzer) Name() string { return Name }

// Observe collects p for its capture.
func (a *Analyzer) Observe(s analyze.Side, p *analyze.Packet) {
	sd := a.sides[s&1]
	fs := sd.flow(p.Flow)
	switch {
	case p.TCP != nil:
		sd.observeTCP(fs, p)

	default:
		sd.observeUDP(fs, p)
	}
}

// side is what one capture showed.
type side struct {
	flows map[*analyze.Flow]*flowState
	list  []*flowState
	// udpKeys maps a datagram key to its record in udp, which is in
	// capture order.
	udpKeys map[uint64]int32
	udp     []udpRec
	bounded bool
}

func newSide() *side {
	return &side{flows: make(map[*analyze.Flow]*flowState), udpKeys: make(map[uint64]int32)}
}

func (s *side) flow(f *analyze.Flow) *flowState {
	fs := s.flows[f]
	if fs == nil {
		fs = &flowState{f: f, idx: int32(len(s.list))}
		s.flows[f] = fs
		s.list = append(s.list, fs)
	}
	return fs
}

// flowState is one flow of one capture.
type flowState struct {
	f   *analyze.Flow
	idx int32

	// TCP: the client's SYNs and the server's SYN-ACKs (the first
	// maxSYNs of each, and how many there were), each direction's data,
	// and the pure control packets by key.
	syns        []synRec
	synCount    int
	synacks     []synRec
	synackCount int
	dirs        [2]*dirState
	ctl         map[ctlKey]ctlRec
	ctlOver     int64

	// UDP: datagrams and those with enough captured payload to match,
	// per direction; kept counts records, over those beyond maxUDPKeys.
	udpPkts, udpEligible [2]int64
	udpKept              int
	udpOver              int64
}

func (fs *flowState) dir(fromClient bool) *dirState {
	i := fs.f.Dir(fromClient)
	if fs.dirs[i] == nil {
		fs.dirs[i] = &dirState{cov: analyze.NewRangeSet(0), prog: progress{every: int64(time.Millisecond)}}
	}
	return fs.dirs[i]
}

// synRec is one SYN or SYN-ACK.
type synRec struct {
	t        time.Time
	seq, ack uint32
	ttl, tos uint8
	ipid     uint16
	v4       bool
	window   uint16
	opts     common.TCPOptions
	payload  int
	tsval    uint32
	hasTS    bool
}

// ctlKey identifies a pure control packet (no payload, not a SYN) within
// a flow at both captures: its ACK number (raw; the other capture's is
// shifted by the sequence offset when matching), raw window, flags and
// TSval. ECE, CWR and NS are left out, since boxes that bleach ECN may
// clear them.
type ctlKey struct {
	ack   uint32
	tsval uint32
	win   uint16
	flags uint8
	hasTS bool
}

// ctlRec is a keyed control packet; dup marks a key seen more than once
// in the flow (duplicate ACKs within one timestamp tick), which cannot be
// matched 1:1.
type ctlRec struct {
	t        int64
	ttl, tos uint8
	ipid     uint16
	dir      uint8
	v4       bool
	dup      bool
}

func ctlFlags(p *analyze.Packet) uint8 {
	t := p.TCP
	var f uint8
	for i, on := range []bool{t.FIN, t.RST, t.ACK, t.PSH, t.URG} {
		if on {
			f |= 1 << i
		}
	}
	return f
}

// repeatEv is a transmission that repeated bytes already seen, at t (the
// capture's clock).
type repeatEv struct {
	start, end, bytes uint64
	t                 int64
}

// dirState is one direction's data in one capture, on the direction's
// unwrapped sequence line.
type dirState struct {
	unw       analyze.SeqUnwrapper
	anchorRaw uint32
	anchorPos uint64

	cov            *analyze.RangeSet
	has            bool
	lo, hi         uint64
	firstT, lastT  int64
	bytes, repeat  uint64
	repeats        []repeatEv
	repeatOver     uint64
	prog           progress
	packets        int64
	ttl            hist // data packets
	tosBytes       hist // data bytes by TOS byte
	sacks          [][2]uint32
	maxAck         uint32
	ackSeen        bool
	repeatsBounded bool
}

// unwrap places seq on the direction's line; the first call anchors it.
func (d *dirState) unwrap(seq uint32) uint64 {
	if !d.unw.Anchored() {
		d.anchorRaw = seq
		d.anchorPos = d.unw.Unwrap(seq)
		return d.anchorPos
	}
	return d.unw.Unwrap(seq)
}

// posNear places raw on the line next to ref without moving the
// unwrapper (for ACK numbers and positions computed after the pass).
func posNear(raw uint32, ref uint64) uint64 {
	return uint64(int64(ref) + int64(int32(raw-uint32(ref))))
}

// repeatsIn is how many repeated bytes fall in [lo, hi), split into those
// repeated up to time until (the capture's clock) and those after it; a
// repeat event straddling a bound counts in proportion. Repeats beyond
// the kept events have no time and count before until.
func (d *dirState) repeatsIn(lo, hi uint64, until int64) (before, after uint64) {
	if hi <= lo {
		return 0, 0
	}
	for _, e := range d.repeats {
		s, en := max(e.start, lo), min(e.end, hi)
		if en <= s {
			continue
		}
		n := e.bytes
		if ov := en - s; ov != e.end-e.start {
			n = e.bytes * ov / (e.end - e.start)
		}
		switch {
		case e.t <= until:
			before += n

		default:
			after += n
		}
	}
	if d.repeatOver > 0 && d.hi > d.lo {
		before += d.repeatOver * (hi - lo) / (d.hi - d.lo)
	}
	return before, after
}

// progress samples the highest byte sent over time: each point is a
// packet's time and the highest byte before it. When full it keeps every
// other point and doubles the spacing.
type progress struct {
	pts   []progPt
	every int64
}

type progPt struct {
	t  int64
	hi uint64
}

func (p *progress) add(t int64, hiBefore uint64) {
	if n := len(p.pts); n > 0 && t-p.pts[n-1].t < p.every {
		return
	}
	if len(p.pts) >= maxProgress {
		half := p.pts[:0]
		for i := 0; i < len(p.pts); i += 2 {
			half = append(half, p.pts[i])
		}
		p.pts = half
		p.every *= 2
	}
	p.pts = append(p.pts, progPt{t, hiBefore})
}

// upperAt is at least the highest byte sent by time t: the bytes above
// it were all sent after t.
func (d *dirState) upperAt(t int64) uint64 {
	for _, pt := range d.prog.pts {
		if pt.t >= t {
			return pt.hi
		}
	}
	return d.hi
}

// hist is a small histogram of byte values (TTL, TOS).
type hist struct {
	k []uint8
	n []int64
}

func (h *hist) add(k uint8, n int64) {
	for i, v := range h.k {
		if v == k {
			h.n[i] += n
			return
		}
	}
	if len(h.k) < maxHist {
		h.k = append(h.k, k)
		h.n = append(h.n, n)
	}
}

// mode is the most frequent value (the lowest on a tie).
func (h *hist) mode() (k uint8, n int64) {
	for i, v := range h.k {
		if h.n[i] > n || (h.n[i] == n && v < k) {
			k, n = v, h.n[i]
		}
	}
	return k, n
}

func (s *side) observeTCP(fs *flowState, p *analyze.Packet) {
	tcp := p.TCP
	switch {
	case tcp.SYN && !tcp.ACK:
		if p.FromClient {
			fs.synCount++
			d := fs.dir(true)
			d.unwrap(tcp.Seq)
			if len(fs.syns) < maxSYNs {
				fs.syns = append(fs.syns, newSYNRec(p))
			}
		}
		return
	case tcp.SYN:
		if !p.FromClient {
			fs.synackCount++
			d := fs.dir(false)
			d.unwrap(tcp.Seq)
			if len(fs.synacks) < maxSYNs {
				fs.synacks = append(fs.synacks, newSYNRec(p))
			}
			fs.noteAck(p)
		}
		return
	}
	fs.noteAck(p)
	if p.PayloadLen > 0 {
		fs.data(p)
		return
	}
	if fs.ctl == nil {
		fs.ctl = make(map[ctlKey]ctlRec)
	}
	k := ctlKey{ack: tcp.Ack, win: tcp.Window, flags: ctlFlags(p)}
	k.tsval, _, k.hasTS = p.TCPTimestamps()
	if r, ok := fs.ctl[k]; ok {
		r.dup = true
		fs.ctl[k] = r
		return
	}
	if len(fs.ctl) >= maxCtlKeys {
		fs.ctlOver++
		return
	}
	fs.ctl[k] = ctlRec{t: p.Timestamp.UnixNano(), ttl: p.TTL, tos: p.TOS, ipid: p.IPID,
		dir: uint8(fs.f.Dir(p.FromClient)), v4: p.IPVersion == 4}
}

// noteAck keeps the highest ACK and the SACK blocks a packet carries; they
// acknowledge the other direction's data.
func (fs *flowState) noteAck(p *analyze.Packet) {
	if !p.TCP.ACK {
		return
	}
	d := fs.dir(p.FromClient)
	if !d.ackSeen || analyze.SeqLess(d.maxAck, p.TCP.Ack) {
		d.maxAck, d.ackSeen = p.TCP.Ack, true
	}
	if len(d.sacks) < maxSACKBlocks {
		d.sacks = p.SACKBlocks(d.sacks)
		if len(d.sacks) > maxSACKBlocks {
			d.sacks = d.sacks[:maxSACKBlocks]
		}
	}
}

func newSYNRec(p *analyze.Packet) synRec {
	r := synRec{t: p.Timestamp, seq: p.TCP.Seq, ack: p.TCP.Ack, ttl: p.TTL, tos: p.TOS, ipid: p.IPID,
		v4: p.IPVersion == 4, window: p.TCP.Window, opts: p.TCPOptions(), payload: p.PayloadLen}
	r.tsval, _, r.hasTS = p.TCPTimestamps()
	return r
}

// data accounts a data segment (SYN data is compared with the SYN, not
// here, so a TFO SYN whose data the path removed is not counted twice).
func (fs *flowState) data(p *analyze.Packet) {
	d := fs.dir(p.FromClient)
	start := d.unwrap(p.TCP.Seq)
	end := start + uint64(p.PayloadLen)
	t := p.Timestamp.UnixNano()
	hiBefore := d.hi
	if !d.has {
		hiBefore = start
	}
	d.prog.add(t, hiBefore)
	added := d.cov.Add(start, end)
	if rep := uint64(p.PayloadLen) - added; rep > 0 {
		d.repeat += rep
		switch {
		case len(d.repeats) < maxRepeatEvents:
			d.repeats = append(d.repeats, repeatEv{start, end, rep, t})

		default:
			d.repeatOver += rep
			d.repeatsBounded = true
		}
	}
	d.bytes += uint64(p.PayloadLen)
	switch {
	case !d.has:
		d.has, d.lo, d.hi, d.firstT = true, start, end, t

	default:
		d.lo, d.hi = min(d.lo, start), max(d.hi, end)
	}
	d.lastT = max(d.lastT, t)
	d.packets++
	d.ttl.add(p.TTL, 1)
	d.tosBytes.add(p.TOS, int64(p.PayloadLen))
}

// udpRec is one keyed datagram. match is the other capture's record + 1
// once matched.
type udpRec struct {
	key       uint64
	t         int64
	flow      int32
	match     int32
	size      int32
	ttl, tos  uint8
	ipid      uint16
	dir       uint8
	dups      uint8
	v4        bool
	ambiguous bool
}

func (s *side) observeUDP(fs *flowState, p *analyze.Packet) {
	dir := fs.f.Dir(p.FromClient)
	fs.udpPkts[dir]++
	if len(p.Payload) < udpKeyMin {
		return
	}
	fs.udpEligible[dir]++
	h := fnv.New64a()
	_, _ = h.Write(p.Payload[:min(len(p.Payload), udpKeyBytes)])
	key := h.Sum64()
	if j, ok := s.udpKeys[key]; ok {
		r := &s.udp[j]
		switch {
		case r.flow == fs.idx && int(r.dir) == dir:
			if r.dups < 255 {
				r.dups++
			}

		default:

			r.ambiguous = true
		}
		return
	}
	if fs.udpKept >= maxUDPKeys {
		fs.udpOver++
		s.bounded = true
		return
	}
	fs.udpKept++
	s.udpKeys[key] = int32(len(s.udp))
	s.udp = append(s.udp, udpRec{key: key, t: p.Timestamp.UnixNano(), flow: fs.idx, size: int32(p.PayloadLen),
		ttl: p.TTL, tos: p.TOS, ipid: p.IPID, dir: uint8(dir), v4: p.IPVersion == 4})
}

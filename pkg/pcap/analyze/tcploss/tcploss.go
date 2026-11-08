package tcploss

import (
	"time"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Name is the analyzer's name in reports.
const Name = "tcp-loss"

// Factory makes the analyzer for the registry.
var Factory = analyze.Factory{Name: Name, New: func() analyze.Analyzer { return New() }}

const (
	// minRTO is Linux's minimum retransmission timeout over the smoothed
	// RTT: a retransmission that follows at least RTT + minRTO of silence
	// was sent by the timer, not because ACKs asked for it.
	minRTO = 200 * time.Millisecond
	// stuckAcksMin is how many ACKs must stay at a byte the capture had
	// already delivered before the receiver is taken not to have kept it:
	// one may have been sent just before the byte reached its stack.
	stuckAcksMin = 2
	// sackForeignShare is the share of a direction's SACK blocks that may
	// lie outside its data before none of them is trusted for D-SACK.
	sackForeignShare = 0.5
	// activeGap separates a busy connection from a pausing application:
	// gaps between data packets shorter than this count as active time.
	activeGap = time.Second
	// keepaliveIdle is how long a connection must be quiet before a
	// one-byte segment just below the highest sequence is read as a
	// keepalive rather than a retransmission.
	keepaliveIdle = time.Second
	// maxHoles bounds the open sequence holes per direction; on overflow
	// the oldest is forgotten (and counted), so a pathological flow cannot
	// grow memory without bound.
	maxHoles = 1024
	// lateFillHorizon limits how long a delayed original can reclassify a late
	// fill from loss to reordering. The bound limits retained late-fill state.
	lateFillHorizon = time.Second
	// maxResets bounds the resets kept per connection; a connection is
	// reset once or twice, and more only by a loop worth one finding.
	maxResets = 16
	// tsTrackCap bounds the TSvals remembered per direction for RTT
	// samples; a TSval is echoed within an RTT, so the oldest are useless.
	tsTrackCap = 2048
	// tsTick is the TCP timestamp clock's usual period (Linux, the BSDs,
	// Windows): with a shorter RTT a retransmission can share its TSval
	// with the segments around it.
	tsTick = time.Millisecond
)

// Analyzer is the tcp-loss analyzer.
type Analyzer struct {
	flows map[*analyze.Flow]*flowState
	// sack is scratch space for a segment's SACK blocks.
	sack [][2]uint32
}

// New returns an analyzer for one capture.
func New() *Analyzer { return &Analyzer{flows: make(map[*analyze.Flow]*flowState)} }

// Name implements analyze.Analyzer.
func (a *Analyzer) Name() string { return Name }

// flowState is one connection: both directions' sequence state, plus what
// belongs to the connection as a whole (handshake, RTT, resets).
type flowState struct {
	// dir[0] is client->server data (and the server's ACKs of it), dir[1]
	// server->client.
	dir [2]dirState

	syns, synAcks         int
	synSeen, synAckSeen   bool
	established, dataSeen bool
	anyFIN                bool
	lastSYN               time.Time
	hsRTT                 time.Duration
	hsRTTOK               bool
	// mssOpt and wsOpt are what each side's SYN offered (0 / -1: absent);
	// synOpts records which SYNs were seen at all.
	mssOpt  [2]int
	wsOpt   [2]int
	synOpts [2]bool
	// tsOpt records which SYNs offered timestamps, tsSeen whether any
	// segment carried them (for a connection without a handshake).
	tsOpt  [2]bool
	tsSeen bool

	// ts[d] remembers when direction d's TSvals were first seen, tsMin[d]
	// the smallest delay until the other side echoed one.
	ts     [2]tsTrack
	tsMin  [2]time.Duration
	tsHave [2]bool

	resets        []reset
	resetsDropped int
	// last is the previous packet's time, for keepalive detection.
	last time.Time
}

// reset is one RST seen after the handshake.
type reset struct {
	fromClient bool
	// phase is "data" when data was outstanding or neither end had sent a
	// FIN, else "after-close".
	phase string
	ttl   uint8
}

func newFlowState() *flowState {
	st := &flowState{wsOpt: [2]int{-1, -1}}
	for i := range st.dir {
		st.dir[i].init()
	}
	return st
}

// Observe implements analyze.Analyzer.
func (a *Analyzer) Observe(p *analyze.Packet) {
	if p.TCP == nil || p.Fragment || p.Flow == nil {
		return
	}
	st := a.flows[p.Flow]
	if st == nil {
		st = newFlowState()
		a.flows[p.Flow] = st
	}
	a.observe(st, p)
	st.last = p.Timestamp
}

func (a *Analyzer) observe(st *flowState, p *analyze.Packet) {
	tcp := p.TCP
	d := p.Flow.Dir(p.FromClient)
	if tcp.RST {
		st.reset(p)
		return
	}

	st.dir[d].ttls[p.TTL]++
	if tcp.SYN {
		st.syn(p, d)
	}
	st.timestamps(p, d)
	if tcp.ACK {
		a.sack = p.SACKBlocks(a.sack[:0])
		st.ack(p, d, a.sack)
	}
	if p.PayloadLen > 0 && !tcp.SYN {
		st.data(p, d)
	}

	if val, _, ok := p.TCPTimestamps(); ok {
		st.tsSeen = true
		if ds := &st.dir[d]; !ds.tsMax.ok || int32(val-ds.tsMax.val) > 0 {
			ds.tsMax = segTS{val: val, ok: true}
		}
	}
	if tcp.FIN {
		st.anyFIN = true
		st.dir[d].fin = true

		st.dir[1-d].closeZeroWindow(p.Timestamp)
	}
}

// syn records a SYN or SYN-ACK: the sender's ISN, its options and any TCP
// Fast Open data the client's SYN carried.
func (st *flowState) syn(p *analyze.Packet, d int) {
	tcp := p.TCP
	ds := &st.dir[d]
	switch {
	case !tcp.ACK && p.FromClient:
		st.syns++
		st.synSeen = true
		st.lastSYN = p.Timestamp
	case tcp.ACK && !p.FromClient:
		st.synAcks++
		st.synAckSeen = true
	default:

		return
	}
	if ds.isnKnown {
		return
	}
	opts := p.TCPOptions()
	st.mssOpt[d], st.wsOpt[d], st.synOpts[d], st.tsOpt[d] = opts.MSS, opts.WScale, true, opts.Timestamps
	ds.isnKnown = true
	ds.isn = ds.unwrap.Unwrap(tcp.Seq)

	ds.base, ds.hiEnd, ds.seqLo = true, ds.isn+1, ds.isn+1
	if n := p.PayloadLen; n > 0 && !tcp.ACK {
		st.dataSeen = true
		ds.synData = int64(n)
		ds.firstDataTs, ds.lastDataTs = p.Timestamp, p.Timestamp
		ds.newData(ds.hiEnd, ds.hiEnd+uint64(n), p.Timestamp, segTS{})
	}
}

// scaleKnown reports whether both SYNs offered window scaling, so the
// windows after the handshake can be scaled.
func (st *flowState) scaleKnown() bool {
	return st.synOpts[0] && st.synOpts[1] && st.wsOpt[0] >= 0 && st.wsOpt[1] >= 0
}

// mss is the segment size for segment estimates: the smaller MSS the SYNs
// offered, or the Ethernet default when no SYN carried one.
func (st *flowState) mss(f *analyze.Flow) (mss int, assumed bool) {
	for _, m := range st.mssOpt {
		if m > 0 && (mss == 0 || m < mss) {
			mss = m
		}
	}
	if mss > 0 {
		return mss, false
	}
	if f.Client.Addr().Unmap().Is4() {
		return 1460, true
	}
	return 1440, true
}

// segSize is the payload of a full-sized segment: the MSS less the 12
// bytes the timestamp option takes from every segment when it is in use.
// Retransmitted bytes divided by it estimate the retransmitted segments
// the sender's TCP_INFO (total_retrans) counts.
func (st *flowState) segSize(f *analyze.Flow) int {
	mss, _ := st.mss(f)
	ts := st.tsSeen
	if st.synOpts[0] && st.synOpts[1] {
		ts = st.tsOpt[0] && st.tsOpt[1]
	}
	if ts {
		return mss - 12
	}
	return mss
}

// rtt is the connection's RTT as known so far: from the handshake when it
// had a single SYN and SYN-ACK (a retransmitted one would add its timeout),
// else from TCP timestamps (the smallest delay until each side's TSval came
// back, summed over both directions), else unknown (0).
func (st *flowState) rtt() (time.Duration, string) {
	if st.hsRTTOK {
		return st.hsRTT, "handshake"
	}
	if st.tsHave[0] && st.tsHave[1] {
		return st.tsMin[0] + st.tsMin[1], "timestamps"
	}
	return 0, "unknown"
}

// timestamps feeds the TSval/TSecr RTT estimate.
func (st *flowState) timestamps(p *analyze.Packet, d int) {
	val, ecr, ok := p.TCPTimestamps()
	if !ok {
		return
	}
	st.ts[d].see(val, p.Timestamp)
	if !p.TCP.ACK || ecr == 0 {
		return
	}
	o := 1 - d
	if t, ok := st.ts[o].first[ecr]; ok {
		if s := p.Timestamp.Sub(t); s >= 0 && (!st.tsHave[o] || s < st.tsMin[o]) {
			st.tsMin[o], st.tsHave[o] = s, true
		}
	}
}

// reset records a RST. Resets during the handshake (a refused or aborted
// connection) are the handshake analyzer's; so is a RST on a connection the
// capture saw nothing else of.
func (st *flowState) reset(p *analyze.Packet) {
	if (st.synSeen && !st.established) || (!st.synSeen && !st.dataSeen) {
		return
	}
	if len(st.resets) >= maxResets {
		st.resetsDropped++
		return
	}
	phase := "after-close"
	if !st.anyFIN || st.dir[0].outstanding() || st.dir[1].outstanding() {
		phase = "data"
	}
	st.resets = append(st.resets, reset{fromClient: p.FromClient, phase: phase, ttl: p.TTL})
}

// tsTrack remembers when each TSval of one direction was first seen, the
// oldest dropped first beyond tsTrackCap.
type tsTrack struct {
	first map[uint32]time.Time
	fifo  []uint32
	next  int
}

func (t *tsTrack) see(v uint32, ts time.Time) {
	if t.first == nil {
		t.first = make(map[uint32]time.Time, 64)
	}
	if _, ok := t.first[v]; ok {
		return
	}
	switch {
	case len(t.fifo) < tsTrackCap:
		t.fifo = append(t.fifo, v)

	default:
		delete(t.first, t.fifo[t.next])
		t.fifo[t.next] = v
		t.next = (t.next + 1) % tsTrackCap
	}
	t.first[v] = ts
}

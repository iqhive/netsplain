package pathdiff

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// tap is a two-point capture of one path for the tests: every segment a
// conversation emits is written as sent to the sender's capture and, as a
// box on the path would change it, to the receiver's. The client's
// capture is the local one; the server's capture runs on its own clock
// (offset ahead of the client's) and sees the client through NAT and the
// box's sequence shift. Segments carry the client's view; the tap
// translates what the server capture holds.
type tap struct {
	t              testing.TB
	local, peer    *analyzetest.Capture
	client, server netip.Addr
	// nat is the client's address as the server sees it (invalid: none);
	// natPort maps its ports (nil: kept).
	nat     netip.Addr
	natPort func(uint16) uint16
	// hops is how much the TTL drops on the way, owd the one-way delay
	// and ramp extra delay at a send time, per direction (0: client to
	// server).
	hops   [2]uint8
	owd    [2]time.Duration
	ramp   func(dir int, sent time.Time) time.Duration
	offset time.Duration
	// tos rewrites the TOS byte, mss a SYN's MSS, strip removes an option
	// from a SYN (overwritten with NOPs), synData cuts SYN data.
	tos     func(dir int, tos uint8) uint8
	mss     func(dir int, mss int) int
	strip   func(dir int, kind layers.TCPOptionKind) bool
	synData func(n int) int
	// seqOff shifts the client's sequence numbers beyond the box; with
	// sackRaw the box does not shift the SACK blocks back.
	seqOff  uint32
	sackRaw bool
	// drop loses a segment on the path; miss leaves it out of the
	// sender's capture; split turns a sent segment into what arrives
	// (GSO).
	drop  func(dir int, s analyzetest.Segment) bool
	miss  func(dir int, s analyzetest.Segment) bool
	split func(s analyzetest.Segment) []analyzetest.Segment
	// localWin and peerWin bound what each capture holds, in its own
	// clock (zero: open).
	localWin, peerWin [2]time.Time

	out     [2][]analyzetest.Segment
	flushed bool
}

func newTap(t testing.TB, client, server netip.Addr, peerOpts ...analyzetest.Option) *tap {
	return &tap{t: t, local: analyzetest.New(t), peer: analyzetest.New(t, peerOpts...), client: client, server: server,
		hops: [2]uint8{3, 3}, owd: [2]time.Duration{5 * time.Millisecond, 5 * time.Millisecond}, offset: 1500 * time.Millisecond}
}

func cloneSeg(s analyzetest.Segment) analyzetest.Segment {
	c := s
	c.Payload = slices.Clone(s.Payload)
	if s.TCP != nil {
		tcp := *s.TCP
		tcp.Options = make([]layers.TCPOption, len(s.TCP.Options))
		for i, o := range s.TCP.Options {
			o.OptionData = slices.Clone(o.OptionData)
			tcp.Options[i] = o
		}
		c.TCP = &tcp
	}
	return c
}

// shiftSACK moves a segment's SACK blocks by off.
func shiftSACK(s *analyzetest.Segment, off uint32) {
	if s.TCP == nil {
		return
	}
	for _, o := range s.TCP.Options {
		if o.OptionType != layers.TCPOptionKindSACK {
			continue
		}
		for b := o.OptionData; len(b) >= 4; b = b[4:] {
			binary.BigEndian.PutUint32(b, binary.BigEndian.Uint32(b)+off)
		}
	}
}

// serverView is s as the server's side of the box sees it.
func (tp *tap) serverView(s *analyzetest.Segment, dir int) {
	port := func(p uint16) uint16 {
		if tp.natPort != nil {
			return tp.natPort(p)
		}
		return p
	}
	if tp.nat.IsValid() {
		switch {
		case dir == 0:
			s.Src = netip.AddrPortFrom(tp.nat, port(s.Src.Port()))

		default:
			s.Dst = netip.AddrPortFrom(tp.nat, port(s.Dst.Port()))
		}
	}
	if s.TCP == nil || tp.seqOff == 0 {
		return
	}
	switch {
	case dir == 0:
		s.TCP.Seq += tp.seqOff

	default:
		if s.TCP.ACK {
			s.TCP.Ack += tp.seqOff
		}
		shiftSACK(s, tp.seqOff)
	}
}

// Write takes one segment in the client's view, stamped with its send
// time on the client's clock.
func (tp *tap) Write(s analyzetest.Segment) {
	dir := 0
	if s.Src.Addr() != tp.client {
		dir = 1
	}
	snd := cloneSeg(s)
	if dir == 1 {
		tp.serverView(&snd, 1)
		snd.Time = s.Time.Add(tp.offset)
	}
	if tp.miss == nil || !tp.miss(dir, s) {
		tp.out[dir] = append(tp.out[dir], snd)
	}
	if tp.drop != nil && tp.drop(dir, s) {
		return
	}
	arrive := []analyzetest.Segment{cloneSeg(s)}
	if tp.split != nil {
		arrive = tp.split(cloneSeg(s))
	}
	delay := tp.owd[dir]
	if tp.ramp != nil {
		delay += tp.ramp(dir, s.Time)
	}
	for _, r := range arrive {
		ttl := r.TTL
		if ttl == 0 {
			ttl = 64
		}
		r.TTL = ttl - tp.hops[dir]
		if tp.tos != nil {
			r.TOS = tp.tos(dir, r.TOS)
		}
		if r.TCP != nil && r.TCP.SYN {
			tp.rewriteSYN(&r, dir)
		}
		switch {
		case dir == 0:
			tp.serverView(&r, 0)
			r.Time = s.Time.Add(delay + tp.offset)
			tp.out[1] = append(tp.out[1], r)

		default:
			if tp.sackRaw {
				shiftSACK(&r, tp.seqOff)
			}
			r.Time = s.Time.Add(delay)
			tp.out[0] = append(tp.out[0], r)
		}
	}
}

func (tp *tap) rewriteSYN(s *analyzetest.Segment, dir int) {
	var opts []layers.TCPOption
	for _, o := range s.TCP.Options {
		switch {
		case tp.strip != nil && tp.strip(dir, o.OptionType):
			for range 2 + len(o.OptionData) {
				opts = append(opts, layers.TCPOption{OptionType: layers.TCPOptionKindNop, OptionLength: 1})
			}
			continue
		case o.OptionType == layers.TCPOptionKindMSS && tp.mss != nil:
			v := tp.mss(dir, int(binary.BigEndian.Uint16(o.OptionData)))
			binary.BigEndian.PutUint16(o.OptionData, uint16(v))
		}
		opts = append(opts, o)
	}
	s.TCP.Options = opts
	if dir == 0 && tp.synData != nil && s.PayloadLen > 0 {
		s.PayloadLen = tp.synData(s.PayloadLen)
		s.Payload = s.Payload[:min(len(s.Payload), s.PayloadLen)]
	}
}

func inWin(t time.Time, w [2]time.Time) bool {
	return (w[0].IsZero() || !t.Before(w[0])) && (w[1].IsZero() || !t.After(w[1]))
}

// flush writes both captures in time order.
func (tp *tap) flush() {
	if tp.flushed {
		return
	}
	tp.flushed = true
	for i, c := range []*analyzetest.Capture{tp.local, tp.peer} {
		win := tp.localWin
		if i == 1 {
			win = tp.peerWin
		}
		segs := tp.out[i]
		slices.SortStableFunc(segs, func(a, b analyzetest.Segment) int { return a.Time.Compare(b.Time) })
		for _, s := range segs {
			if inWin(s.Time, win) {
				c.Write(s)
			}
		}
	}
}

// run analyzes the two captures with path-diff and returns the local
// report and the analyzer's detail.
func (tp *tap) run() (*common.PCAPAnalysis, *detailJSON) {
	tp.t.Helper()
	tp.flush()
	lopts := analyze.Options{LocalAddrs: []netip.Addr{tp.client}}
	popts := analyze.Options{LocalAddrs: []netip.Addr{tp.server}}
	reps := analyzetest.RunPair(tp.t, tp.local, tp.peer, lopts, popts, Factory)
	rep := &reps[0]
	var d detailJSON
	analyzetest.Detail(tp.t, rep, Name, &d)
	return rep, &d
}

// tcp starts a connection through the tap, stepping the clock by more
// than the one-way delay so each end answers what has arrived.
func (tp *tap) tcp(client, server netip.AddrPort, opts ...analyzetest.ConnOption) *analyzetest.TCPConn {
	opts = append([]analyzetest.ConnOption{analyzetest.Step(6 * time.Millisecond)}, opts...)
	return analyzetest.NewTCP(tp, tp.local, client, server, opts...)
}

// udp sends a datagram through the tap at the local clock's time.
func (tp *tap) udp(src, dst netip.AddrPort, payload []byte, wireLen int, tos uint8) {
	tp.Write(analyzetest.Segment{Time: tp.local.Now(), Src: src, Dst: dst, DF: true, TOS: tos,
		Payload: payload, PayloadLen: max(wireLen, len(payload))})
}

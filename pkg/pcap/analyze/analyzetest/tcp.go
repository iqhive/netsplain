package analyzetest

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/google/gopacket/layers"
)

// TCPConn writes one TCP connection's segments, keeping each side's
// sequence numbers relative to its ISN: the SYN is relative 0 and the first
// data byte relative 1, so tests read like a sequence diagram. Every
// segment advances the clock by the step (100 µs by default).
type TCPConn struct {
	sink  Sink
	clock *Capture
	ep    [2]netip.AddrPort // [0] client, [1] server
	ttl   [2]uint8
	tos   [2]uint8
	isn   [2]uint32
	next  [2]uint32
	mss   [2]int
	ws    [2]int
	sack  bool
	ts    bool
	step  time.Duration
	ipid  [2]uint16
	// lastTS is the last TSval each side sent, echoed by the other.
	lastTS  [2]uint32
	synData uint32
	start   time.Time
}

// ConnOption configures a TCPConn.
type ConnOption func(*TCPConn)

// ClientTTL sets the TTL of the client's packets (default 64).
func ClientTTL(v uint8) ConnOption { return func(c *TCPConn) { c.ttl[0] = v } }

// ServerTTL sets the TTL of the server's packets as captured (default 64).
func ServerTTL(v uint8) ConnOption { return func(c *TCPConn) { c.ttl[1] = v } }

// ClientTOS sets the client's TOS byte (DSCP << 2 | ECN).
func ClientTOS(v uint8) ConnOption { return func(c *TCPConn) { c.tos[0] = v } }

// ServerTOS sets the server's TOS byte.
func ServerTOS(v uint8) ConnOption { return func(c *TCPConn) { c.tos[1] = v } }

// ISNs sets the initial sequence numbers.
func ISNs(client, server uint32) ConnOption {
	return func(c *TCPConn) { c.isn = [2]uint32{client, server} }
}

// MSS sets the MSS each side's SYN offers (0 or less: no option).
func MSS(client, server int) ConnOption { return func(c *TCPConn) { c.mss = [2]int{client, server} } }

// WScale sets each side's window-scale shift (-1: no option).
func WScale(client, server int) ConnOption { return func(c *TCPConn) { c.ws = [2]int{client, server} } }

// SACKPermitted sets whether both SYNs offer SACK (default on).
func SACKPermitted(on bool) ConnOption { return func(c *TCPConn) { c.sack = on } }

// Timestamps sets whether both sides use TCP timestamps (default on).
func Timestamps(on bool) ConnOption { return func(c *TCPConn) { c.ts = on } }

// Step sets how far the clock moves after each segment (default 100 µs).
func Step(d time.Duration) ConnOption { return func(c *TCPConn) { c.step = d } }

// NewTCP starts a connection between client and server, written to sink
// with clock's time. Defaults: TTL 64, ISNs 1000 and 5000, MSS 1460 (1440
// over IPv6), window scale 7, SACK and timestamps on.
func NewTCP(sink Sink, clock *Capture, client, server netip.AddrPort, opts ...ConnOption) *TCPConn {
	mss := 1460
	if client.Addr().Unmap().Is6() {
		mss = 1440
	}
	c := &TCPConn{
		sink: sink, clock: clock, ep: [2]netip.AddrPort{client, server},
		ttl: [2]uint8{64, 64}, isn: [2]uint32{1000, 5000},
		mss: [2]int{mss, mss}, ws: [2]int{7, 7}, sack: true, ts: true,
		step: 100 * time.Microsecond, start: clock.Now(),
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// SegOption changes one segment.
type SegOption func(*Segment)

// Flags sets the ECE, CWR and NS (AccECN AE) flags.
func Flags(ece, cwr, ns bool) SegOption {
	return func(s *Segment) {
		if s.TCP != nil {
			s.TCP.ECE, s.TCP.CWR, s.TCP.NS = ece, cwr, ns
		}
	}
}

// TOS sets the TOS byte.
func TOS(v uint8) SegOption { return func(s *Segment) { s.TOS = v } }

// TTL sets the TTL.
func TTL(v uint8) SegOption { return func(s *Segment) { s.TTL = v } }

// Window sets the raw (unscaled) receive window.
func Window(raw uint16) SegOption {
	return func(s *Segment) {
		if s.TCP != nil {
			s.TCP.Window = raw
		}
	}
}

// SACK adds SACK blocks, relative to the ISN of the side being
// acknowledged (the receiver of the acked data's sender).
func SACK(blocks ...[2]uint32) SegOption {
	return func(s *Segment) { s.sackRel = append(s.sackRel, blocks...) }
}

// Prefix sets the payload's leading bytes.
func Prefix(b []byte) SegOption { return func(s *Segment) { s.Payload = b } }

// TFOCookie adds a TCP Fast Open option with an n-byte cookie (0 is a
// cookie request).
func TFOCookie(n int) SegOption { return func(s *Segment) { s.tfoCookie = n + 1 } }

// NoOptions sends the segment without TCP options.
func NoOptions() SegOption { return func(s *Segment) { s.noOptions = true } }

func side(fromClient bool) int {
	if fromClient {
		return 0
	}
	return 1
}

// window is a side's default raw window after the handshake: 256 KB with
// the default scale, the largest unscaled window without one.
func (c *TCPConn) window(i int) uint16 {
	if c.ws[i] < 0 {
		return 65535
	}
	return 2048
}

func (c *TCPConn) tsOption(i int) layers.TCPOption {
	val := uint32(1_000_000*(i+1)) + uint32(c.clock.Now().Sub(c.start)/time.Millisecond)
	c.lastTS[i] = val
	data := make([]byte, 8)
	binary.BigEndian.PutUint32(data[0:4], val)
	binary.BigEndian.PutUint32(data[4:8], c.lastTS[1-i])
	return layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: data}
}

var nop = layers.TCPOption{OptionType: layers.TCPOptionKindNop, OptionLength: 1}

// synOptions are a SYN's options in Linux's order.
func (c *TCPConn) synOptions(i int) []layers.TCPOption {
	var o []layers.TCPOption
	if c.mss[i] > 0 {
		o = append(o, layers.TCPOption{OptionType: layers.TCPOptionKindMSS, OptionLength: 4,
			OptionData: binary.BigEndian.AppendUint16(nil, uint16(c.mss[i]))})
	}
	sackOK := layers.TCPOption{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2}
	switch {
	case c.sack && c.ts:
		o = append(o, sackOK, c.tsOption(i))
	case c.sack:
		o = append(o, nop, nop, sackOK)
	case c.ts:
		o = append(o, nop, nop, c.tsOption(i))
	}
	if c.ws[i] >= 0 {
		o = append(o, nop, layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3,
			OptionData: []byte{byte(c.ws[i])}})
	}
	return o
}

// emit writes a segment from side i.
func (c *TCPConn) emit(i int, tcp *layers.TCP, payload int, withTS bool, o []SegOption) {
	if withTS && c.ts {
		tcp.Options = append(tcp.Options, nop, nop, c.tsOption(i))
	}
	s := Segment{Time: c.clock.Now(), Src: c.ep[i], Dst: c.ep[1-i], TTL: c.ttl[i], TOS: c.tos[i],
		IPID: c.ipid[i], DF: true, TCP: tcp, PayloadLen: payload}
	c.ipid[i]++
	for _, f := range o {
		f(&s)
	}
	switch {
	case s.noOptions:
		s.TCP.Options = nil

	default:
		if len(s.sackRel) > 0 {
			data := make([]byte, 0, 8*len(s.sackRel))
			for _, b := range s.sackRel {
				data = binary.BigEndian.AppendUint32(data, c.isn[1-i]+b[0])
				data = binary.BigEndian.AppendUint32(data, c.isn[1-i]+b[1])
			}
			s.TCP.Options = append(s.TCP.Options, nop, nop,
				layers.TCPOption{OptionType: layers.TCPOptionKindSACK, OptionLength: uint8(2 + len(data)), OptionData: data})
		}
		if s.tfoCookie > 0 {
			s.TCP.Options = append(s.TCP.Options, layers.TCPOption{OptionType: 34, OptionLength: uint8(s.tfoCookie + 1),
				OptionData: make([]byte, s.tfoCookie-1)})
		}
	}
	s.sackRel, s.tfoCookie, s.noOptions = nil, 0, false
	c.sink.Write(s)
	c.clock.Advance(c.step)
}

// SYN sends the client's SYN, with payload bytes of TCP Fast Open data.
// The data counts as sent: if the SYN-ACK does not acknowledge it, Resend
// it from relative 1.
func (c *TCPConn) SYN(payload int, o ...SegOption) {
	tcp := &layers.TCP{SYN: true, Seq: c.isn[0], Window: 64240, Options: c.synOptions(0)}
	c.emit(0, tcp, payload, false, o)
	c.synData = uint32(payload)
	c.next[0] = 1 + c.synData
}

// SYNACK sends the server's SYN-ACK, acknowledging the SYN's data when
// ackData is set.
func (c *TCPConn) SYNACK(ackData bool, o ...SegOption) {
	ack := c.isn[0] + 1
	if ackData {
		ack += c.synData
	}
	tcp := &layers.TCP{SYN: true, ACK: true, Seq: c.isn[1], Ack: ack, Window: 65160, Options: c.synOptions(1)}
	c.emit(1, tcp, 0, false, o)
	c.next[1] = 1
}

// ACK sends a pure ACK of everything the other side sent.
func (c *TCPConn) ACK(fromClient bool, o ...SegOption) {
	i := side(fromClient)
	tcp := &layers.TCP{ACK: true, Seq: c.isn[i] + c.next[i], Ack: c.isn[1-i] + c.next[1-i], Window: c.window(i)}
	c.emit(i, tcp, 0, true, o)
}

// Handshake sends SYN, SYN-ACK and the client's ACK.
func (c *TCPConn) Handshake() {
	c.SYN(0)
	c.SYNACK(false)
	c.ACK(true)
}

// Data sends n bytes at the side's next sequence number and returns their
// relative sequence number.
func (c *TCPConn) Data(fromClient bool, n int, o ...SegOption) (relSeq uint32) {
	i := side(fromClient)
	rel := c.next[i]
	tcp := &layers.TCP{ACK: true, PSH: true, Seq: c.isn[i] + rel, Ack: c.isn[1-i] + c.next[1-i], Window: c.window(i)}
	c.emit(i, tcp, n, true, o)
	c.next[i] += uint32(n)
	return rel
}

// Lose advances the side's sequence by n bytes without writing them: data
// lost before the capture point.
func (c *TCPConn) Lose(fromClient bool, n int) (relSeq uint32) {
	i := side(fromClient)
	rel := c.next[i]
	c.next[i] += uint32(n)
	return rel
}

// Resend retransmits n bytes from relative sequence relSeq.
func (c *TCPConn) Resend(fromClient bool, relSeq uint32, n int, o ...SegOption) {
	i := side(fromClient)
	tcp := &layers.TCP{ACK: true, PSH: true, Seq: c.isn[i] + relSeq, Ack: c.isn[1-i] + c.next[1-i], Window: c.window(i)}
	c.emit(i, tcp, n, true, o)
}

// AckTo sends an ACK from the given side (fromClient: the client acks)
// acknowledging the other side's data up to relative sequence rel.
func (c *TCPConn) AckTo(fromClient bool, rel uint32, o ...SegOption) {
	i := side(fromClient)
	tcp := &layers.TCP{ACK: true, Seq: c.isn[i] + c.next[i], Ack: c.isn[1-i] + rel, Window: c.window(i)}
	c.emit(i, tcp, 0, true, o)
}

// FIN sends a FIN-ACK from the given side.
func (c *TCPConn) FIN(fromClient bool) {
	i := side(fromClient)
	tcp := &layers.TCP{FIN: true, ACK: true, Seq: c.isn[i] + c.next[i], Ack: c.isn[1-i] + c.next[1-i], Window: c.window(i)}
	c.emit(i, tcp, 0, true, nil)
	c.next[i]++
}

// RST sends a RST-ACK from the given side, without timestamps.
func (c *TCPConn) RST(fromClient bool, o ...SegOption) {
	i := side(fromClient)
	tcp := &layers.TCP{RST: true, ACK: true, Seq: c.isn[i] + c.next[i], Ack: c.isn[1-i] + c.next[1-i]}
	c.emit(i, tcp, 0, false, o)
}

// Next is the side's next relative sequence number.
func (c *TCPConn) Next(fromClient bool) uint32 { return c.next[side(fromClient)] }

// ISN is the side's initial sequence number.
func (c *TCPConn) ISN(fromClient bool) uint32 { return c.isn[side(fromClient)] }

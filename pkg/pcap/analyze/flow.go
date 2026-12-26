package analyze

import (
	"bytes"
	"fmt"
	"net/netip"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

const (
	// maxFlows bounds the flow table: a busy server ring can hold many
	// clients, and analysis memory must stay bounded. Packets of flows
	// beyond it are counted, not observed.
	maxFlows = 200_000
	// tcpReuseIdle is how long a TCP flow without a finished handshake,
	// FIN or RST must be idle before a new SYN on its 4-tuple starts a new
	// connection; investigations reuse ports within seconds.
	tcpReuseIdle = 30 * time.Second
	// udpReuseIdle splits a UDP 4-tuple into a new flow after this much
	// silence.
	udpReuseIdle = 60 * time.Second
	// labelSlack widens a label's time window: the flow's first packet can
	// precede the test's recorded start by the handshake.
	labelSlack = time.Second
)

// Flow is one TCP connection or UDP 4-tuple generation in a capture,
// oriented client to server.
type Flow struct {
	// ID is "tcp 192.0.2.5:51234>203.0.113.50:5201" (client>server, also
	// when the orientation is a guess; IPv6 as [addr]:port), with a
	// "#<gen>" suffix from the 4-tuple's second generation on.
	ID    string
	Proto uint8
	// Client and Server orient the flow. InitiatorKnown is set when a SYN
	// or SYN-ACK showed who opened it (TCP), or, for UDP, when the first
	// packet seen went to the lower port; otherwise the lower port is
	// taken for the server.
	Client, Server netip.AddrPort
	InitiatorKnown bool
	// Gen is the 4-tuple's generation, from 1.
	Gen         int
	First, Last time.Time
	// Packets and Bytes are per direction: [0] client->server, [1]
	// server->client; Bytes counts wire payload bytes.
	Packets, Bytes [2]int64
	// Label names the test the flow belongs to (from Options.Labels);
	// Investigation marks a flow of an investigation (its trials, hop
	// walks), Trial an investigation trial recognised by its request.
	Label         string
	Investigation bool
	Trial         bool
	// SYNTTL is the first client SYN's TTL, SYNs how many client SYNs were
	// seen, Answered whether the server answered with a SYN-ACK or a RST.
	SYNTTL   uint8
	SYNs     int
	Answered bool

	clientISN   uint32
	synSeen     bool
	synAckSeen  bool
	closed      bool
	dataChecked bool
	probe       bool
}

// Dir is the index of a direction in Packets and Bytes.
func (f *Flow) Dir(fromClient bool) int {
	if fromClient {
		return 0
	}
	return 1
}

// flowKey is a 4-tuple with its endpoints in a canonical order.
type flowKey struct {
	proto uint8
	a, b  netip.AddrPort
}

func makeFlowKey(proto uint8, x, y netip.AddrPort) flowKey {
	if x.Compare(y) > 0 {
		x, y = y, x
	}
	return flowKey{proto: proto, a: x, b: y}
}

// flowTable assigns packets to flows.
type flowTable struct {
	cur       map[flowKey]*Flow
	all       []*Flow
	labels    []FlowLabel
	untracked int64
}

func newFlowTable(labels []FlowLabel) *flowTable {
	return &flowTable{cur: make(map[flowKey]*Flow), labels: labels}
}

var trialPrefix = []byte(common.TrialRequestPrefix)

// assign finds or creates p's flow, updates it and sets p.Flow and
// p.FromClient. It returns nil when the table is full and p belongs to a
// flow it does not hold, which can be a later one on the 4-tuple of one it
// holds.
func (t *flowTable) assign(p *Packet) *Flow {
	proto := uint8(6)
	if p.UDP != nil {
		proto = 17
	}
	src := netip.AddrPortFrom(p.Src, p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst, p.DstPort)
	key := makeFlowKey(proto, src, dst)
	f := t.cur[key]
	if f == nil || t.newGeneration(f, p, src) {
		gen := 1
		if f != nil {
			gen = f.Gen + 1
		}
		f = t.newFlow(p, proto, src, dst, gen)
		if f == nil {
			// The packets to come on this 4-tuple are not the earlier
			// flow's either.
			delete(t.cur, key)
			t.untracked++
			return nil
		}
		t.cur[key] = f
	}
	t.update(f, p, src)
	return f
}

// newGeneration reports whether p starts a new connection on f's 4-tuple:
// a client SYN with a new ISN after f finished its handshake, closed,
// went idle or started mid-capture (TCP), or a packet after a long
// silence (UDP).
func (t *flowTable) newGeneration(f *Flow, p *Packet, src netip.AddrPort) bool {
	idle := p.Timestamp.Sub(f.Last)
	if p.UDP != nil {
		return idle > udpReuseIdle
	}
	if !p.TCP.SYN || p.TCP.ACK {
		return false
	}
	if src == f.Client && f.synSeen && p.TCP.Seq == f.clientISN {
		return false
	}
	return f.synAckSeen || f.closed || !f.synSeen || idle > tcpReuseIdle
}

func (t *flowTable) newFlow(p *Packet, proto uint8, src, dst netip.AddrPort, gen int) *Flow {
	if len(t.all) >= maxFlows {
		return nil
	}
	f := &Flow{Proto: proto, Gen: gen, First: p.Timestamp, Last: p.Timestamp}
	switch {
	case p.TCP != nil && p.TCP.SYN && !p.TCP.ACK:
		f.Client, f.Server, f.InitiatorKnown = src, dst, true
	case p.TCP != nil && p.TCP.SYN:
		f.Client, f.Server, f.InitiatorKnown = dst, src, true
	case src.Port() < dst.Port():

		f.Client, f.Server = dst, src
	default:
		f.Client, f.Server = src, dst
		f.InitiatorKnown = p.UDP != nil && dst.Port() < src.Port()
	}
	name := "tcp"
	if proto == 17 {
		name = "udp"
	}
	f.ID = fmt.Sprintf("%s %s>%s", name, f.Client, f.Server)
	if gen > 1 {
		f.ID += fmt.Sprintf("#%d", gen)
	}
	t.label(f)
	t.all = append(t.all, f)
	return f
}

// label applies the first matching label: an exact client address first,
// then protocol, server port and time.
func (t *flowTable) label(f *Flow) {
	match := func(l *FlowLabel) bool {
		return l.Proto == 0 || l.Proto == f.Proto
	}
	for i := range t.labels {
		l := &t.labels[i]
		if l.Local.IsValid() && match(l) && netip.AddrPortFrom(l.Local.Addr().Unmap(), l.Local.Port()) == f.Client {
			f.Label, f.Investigation = l.Label, l.Investigation
			return
		}
	}
	for i := range t.labels {
		l := &t.labels[i]
		if l.Local.IsValid() || !match(l) || (l.ServerPort != 0 && l.ServerPort != f.Server.Port()) {
			continue
		}
		if !l.From.IsZero() && f.First.Before(l.From.Add(-labelSlack)) {
			continue
		}
		if !l.To.IsZero() && f.First.After(l.To.Add(labelSlack)) {
			continue
		}
		f.Label, f.Investigation = l.Label, l.Investigation
		return
	}
}

func (t *flowTable) update(f *Flow, p *Packet, src netip.AddrPort) {
	fromClient := src == f.Client
	p.Flow, p.FromClient = f, fromClient
	d := f.Dir(fromClient)
	f.Packets[d]++
	f.Bytes[d] += int64(p.PayloadLen)
	if p.Timestamp.After(f.Last) {
		f.Last = p.Timestamp
	}
	if tcp := p.TCP; tcp != nil {
		switch {
		case tcp.SYN && !tcp.ACK && fromClient:
			f.SYNs++
			if !f.synSeen {
				f.synSeen, f.clientISN, f.SYNTTL = true, tcp.Seq, p.TTL
			}
		case tcp.SYN && !fromClient:
			f.synAckSeen, f.Answered = true, true
		case tcp.RST && !fromClient:
			f.Answered = true
		}
		if tcp.FIN || tcp.RST {
			f.closed = true
		}
	}
	if fromClient && !f.dataChecked && p.PayloadLen > 0 {
		f.dataChecked = true
		f.Trial = p.TCP != nil && bytes.HasPrefix(p.Payload, trialPrefix)
	}
}

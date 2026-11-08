package marking

import (
	"encoding/binary"
	"time"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Name is the analyzer's name in reports.
const Name = "marking"

// Factory registers the analyzer (pkg/pcap/analyze/analyzers).
var Factory = analyze.Factory{Name: Name, New: New}

// New returns a fresh analyzer for one capture.
func New() analyze.Analyzer {
	return &Analyzer{flows: make(map[*analyze.Flow]*flowState)}
}

// ECN codepoints (RFC 3168 section 5), as the TOS byte's two low bits.
const (
	notECT = 0
	ect1   = 1
	ect0   = 2
	ce     = 3
)

const (
	// echoACKs and echoWindow: a CE mark counts as echoed when ECE is on
	// one of the receiver's next echoACKs ACKs or on any within echoWindow
	// of the mark, whichever allows more (a delayed ACK may cover the CE
	// packet only on the second ACK).
	echoACKs   = 3
	echoWindow = time.Second
	// maxPendingCE bounds the CE marks waiting for an echo per direction;
	// marks beyond it are not judged.
	maxPendingCE = 64
	// quicCheckPackets is how many of a UDP flow's first datagrams are
	// looked at for a QUIC long header.
	quicCheckPackets = 16
)

// TCP ECN setup flags as one value: AE (the former NS bit, AccECN), CWR
// and ECE.
const (
	flagECE uint8 = 1 << iota
	flagCWR
	flagAE
)

// Analyzer counts codepoints and flags per flow and direction.
type Analyzer struct {
	flows map[*analyze.Flow]*flowState
	order []*flowState
}

// Name is the analyzer's name.
func (a *Analyzer) Name() string { return Name }

// ecnCounts counts packets by ECN codepoint.
type ecnCounts [4]int64

func (c *ecnCounts) total() int64 { return c[notECT] + c[ect0] + c[ect1] + c[ce] }

// ect counts the packets sent ECN-capable: ECT(0), ECT(1) and the CE marks
// a queue set on them.
func (c *ecnCounts) ect() int64 { return c[ect0] + c[ect1] + c[ce] }

func (c *ecnCounts) add(o ecnCounts) {
	for i := range c {
		c[i] += o[i]
	}
}

// dscpCount is one DSCP value's packet count. A flow rarely carries more
// than one or two values, so a short list beats a 64-entry array per
// direction on a server ring with many flows.
type dscpCount struct {
	dscp uint8
	n    int64
}

// pendingCE is a CE mark waiting for the receiver's echo.
type pendingCE struct {
	at   time.Time
	acks int
}

// dirState is one direction of a flow.
type dirState struct {
	// Codepoints of SYNs, TCP segments with payload, other TCP segments
	// (pure ACKs, FIN, RST) and UDP datagrams.
	tcpSYN, tcpData, tcpControl, udp ecnCounts
	// ece and cwr count the flags on segments other than SYNs.
	ece, cwr int64

	dscp []dscpCount
	// lastDSCP and dscpChanges follow the DSCP of non-SYN packets in
	// order: a policer's re-marking alternates, an application changing
	// its TOS once does not.
	lastDSCP    int
	dscpChanges int64

	// UDP ECN validation: leadingECT counts the datagrams sent ECN-capable
	// before the first that was not; later and laterNotECT count the ones
	// after it.
	leadingECT         int64
	runBroken          bool
	later, laterNotECT int64

	// CE marks on this direction's data and the receiver's echo of them.
	pending            []pendingCE
	ceEchoed, ceMissed int64
	ceUnjudged         int64
}

func (d *dirState) addDSCP(v uint8) {
	for i := range d.dscp {
		if d.dscp[i].dscp == v {
			d.dscp[i].n++
			return
		}
	}
	d.dscp = append(d.dscp, dscpCount{dscp: v, n: 1})
}

func (d *dirState) dscpTotal() int64 {
	var n int64
	for _, c := range d.dscp {
		n += c.n
	}
	return n
}

// validation follows the UDP ECN validation pattern of one sender.
func (d *dirState) validation(ecn uint8) {
	isECT := ecn != notECT
	if !d.runBroken {
		if isECT {
			d.leadingECT++
			return
		}
		d.runBroken = true
	}
	d.later++
	if !isECT {
		d.laterNotECT++
	}
}

// markCE queues a CE mark on this direction's data.
func (d *dirState) markCE(at time.Time) {
	if len(d.pending) >= maxPendingCE {
		d.ceUnjudged++
		return
	}
	d.pending = append(d.pending, pendingCE{at: at})
}

// answer applies one ACK from the receiver of this direction to the CE
// marks waiting for an echo.
func (d *dirState) answer(ece bool, at time.Time) {
	if len(d.pending) == 0 {
		return
	}
	if ece {
		d.ceEchoed += int64(len(d.pending))
		d.pending = d.pending[:0]
		return
	}
	for i := range d.pending {
		d.pending[i].acks++
	}

	k := 0
	for k < len(d.pending) && d.pending[k].acks >= echoACKs && at.Sub(d.pending[k].at) > echoWindow {
		k++
	}
	if k > 0 {
		d.ceMissed += int64(k)
		d.pending = append(d.pending[:0], d.pending[k:]...)
	}
}

// flowState is one flow: both directions and the ECN setup.
type flowState struct {
	flow *analyze.Flow
	dir  [2]dirState

	synSeen, synackSeen bool
	synFlags            uint8
	synackFlags         uint8

	quic        bool
	quicChecked int
}

func setupFlags(p *analyze.Packet) uint8 {
	var f uint8
	if p.TCP.ECE {
		f |= flagECE
	}
	if p.TCP.CWR {
		f |= flagCWR
	}
	if p.TCP.NS {
		f |= flagAE
	}
	return f
}

// Observe counts the packet's codepoint, DSCP and flags.
func (a *Analyzer) Observe(p *analyze.Packet) {
	f := p.Flow
	st := a.flows[f]
	if st == nil {
		st = &flowState{flow: f}
		st.dir[0].lastDSCP, st.dir[1].lastDSCP = -1, -1
		a.flows[f] = st
		a.order = append(a.order, st)
	}
	di := f.Dir(p.FromClient)
	d := &st.dir[di]
	ecn, dscp := p.ECN(), p.DSCP()

	if p.UDP != nil {
		d.addDSCP(dscp)
		d.udp[ecn]++
		d.validation(ecn)
		if !st.quic && st.quicChecked < quicCheckPackets {
			st.quicChecked++
			st.quic = quicLongHeader(p.Payload)
		}
		return
	}
	t := p.TCP
	if t.SYN {
		d.tcpSYN[ecn]++
		switch {
		case !t.ACK && p.FromClient && !st.synSeen:
			st.synSeen, st.synFlags = true, setupFlags(p)
		case t.ACK && !p.FromClient && st.synSeen && !st.synackSeen:
			st.synackSeen, st.synackFlags = true, setupFlags(p)
		}
		return
	}

	d.addDSCP(dscp)
	switch {
	case p.PayloadLen > 0:
		d.tcpData[ecn]++

	default:
		d.tcpControl[ecn]++
	}
	if d.lastDSCP >= 0 && int(dscp) != d.lastDSCP {
		d.dscpChanges++
	}
	d.lastDSCP = int(dscp)
	if t.ECE {
		d.ece++
	}
	if t.CWR {
		d.cwr++
	}
	if t.ACK {
		st.dir[1-di].answer(t.ECE, p.Timestamp)
	}
	if p.PayloadLen > 0 && ecn == ce {
		d.markCE(p.Timestamp)
	}
}

// quicLongHeader reports whether a UDP payload starts with a QUIC long
// header of version 1, version 2 or an IETF draft. netsplain's own UDP
// stamps start with a small sequence number, so they do not match.
func quicLongHeader(b []byte) bool {
	if len(b) < 5 || b[0]&0xc0 != 0xc0 {
		return false
	}
	v := binary.BigEndian.Uint32(b[1:5])
	return v == 1 || v == 0x6b3343cf || v>>8 == 0xff0000
}

// Negotiation states of a TCP connection's ECN setup.
const (
	negNegotiated   = "negotiated"
	negNotRequested = "not-requested"
	negRefused      = "refused"
	negReflected    = "reflected"
	negAccECN       = "accecn"
	negUnknown      = "unknown"
	// negECTSeen: no handshake in the capture, but ECT data, so the
	// connection most likely negotiated ECN before the capture started.
	negECTSeen = "ect-seen"
)

// negotiation reads the ECN setup from the SYN's and SYN-ACK's flags.
//
// A classic request (RFC 3168) is a SYN with ECE and CWR; the SYN-ACK
// accepts with ECE alone. A SYN-ACK with both ECE and CWR mirrors the
// request: RFC 3168 section 6.1.1 says to treat it as a non-ECN setup, as
// a box reflecting the bits makes it.
//
// An AccECN request (RFC 9768) also sets AE. The server answers with one
// of the AccECN codes (any combination of AE, CWR and ECE but ECE alone and
// AE with ECE, which are classic ECN answers, the second from a server of
// the historic ECN nonce, and none, which is no ECN). The code with all
// three set mirrors the SYN exactly and is taken as reflected.
func (st *flowState) negotiation() string {
	if st.flow.Proto != 6 {
		return ""
	}
	if !st.synSeen {
		for i := range st.dir {
			if st.dir[i].tcpData.ect() > 0 {
				return negECTSeen
			}
		}
		return negUnknown
	}
	req := st.synFlags
	if req&(flagECE|flagCWR) != flagECE|flagCWR {
		return negNotRequested
	}
	if !st.synackSeen {
		return negUnknown
	}
	sa := st.synackFlags
	if req&flagAE != 0 {
		switch sa {
		case 0:
			return negRefused
		case flagECE:
			return negNegotiated
		case flagAE | flagECE:

			return negNegotiated
		case flagAE | flagCWR | flagECE:
			return negReflected
		}
		return negAccECN
	}
	switch {
	case sa&flagECE != 0 && sa&flagCWR == 0:
		return negNegotiated
	case sa&flagECE != 0:
		return negReflected
	}
	return negRefused
}

// ecnOn reports whether a negotiation lets the sender mark its data ECT.
func ecnOn(neg string) bool {
	return neg == negNegotiated || neg == negAccECN || neg == negECTSeen
}

// Finish judges every flow and builds the findings and the detail.
func (a *Analyzer) Finish(env *analyze.Env) analyze.Result {
	views := make([]*flowView, 0, len(a.order))
	for _, st := range a.order {
		views = append(views, newFlowView(env, st))
	}
	fs := newFindings(env)
	fs.run(views)
	return analyze.Result{
		Summary:  summary(env, views),
		Findings: fs.out,
		Detail:   buildDetail(views, fs.flagged),
	}
}

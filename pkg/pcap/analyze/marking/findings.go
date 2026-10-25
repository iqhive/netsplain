// Package marking reports DSCP and ECN observations from packet captures.
package marking

import (
	"fmt"
	"slices"
	"strings"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Thresholds of the findings.
const (
	// reflectedWarnShare makes reflected SYN-ACKs a warning once they are
	// this share of a peer's ECN setups.
	reflectedWarnShare = 0.5
	// bleachMinData and bleachShare: a negotiated direction with at least
	// this many data packets, this share of them not ECN-capable, is
	// bleached (or never marked). ecn-not-sent uses the same bounds.
	bleachMinData = 20
	bleachShare   = 0.95
	// ceWarnShare makes CE marks a warning at this share of the
	// ECN-capable packets.
	ceWarnShare = 0.05
	// ect1Share and ect1MinData: ECT(1) on this share of a classic ECN
	// sender's ECN-capable data packets, with at least that many.
	ect1Share   = 0.05
	ect1MinData = 20
	// highCEShare and highCEMin: CE on more than this share of a
	// direction's packets, with at least that many, is not congestion.
	highCEShare = 0.5
	highCEMin   = 50
	// QUIC ECN validation: at least quicLeading ECN-capable packets first,
	// then at least quicLater more of which quicFallbackShare are not.
	quicLeading       = 10
	quicLater         = 20
	quicFallbackShare = 0.95
	// udpECNMin and udpECNShare: both directions of a UDP flow with at
	// least this many packets, this host's this share ECN-capable and the
	// peer's this share not.
	udpECNMin   = 50
	udpECNShare = 0.95
	// DSCP re-marking: a TCP direction with at least dscpMinPackets
	// packets, two or more values each on dscpValueShare of them and at
	// least dscpValueMin packets, and the value changing dscpMinChanges
	// times or more (an application that sets its TOS once changes it
	// once).
	dscpMinPackets = 50
	dscpValueShare = 0.01
	dscpValueMin   = 5
	dscpMinChanges = 2
	// maxFlows bounds the detail's flow list.
	maxFlows = 256
)

// unknownSide is the evidence line of every finding whose wording would
// depend on which end captured.
const unknownSide = "which end captured is unknown (pass --analyze-pcap-local)"

// flowView is a flow as Finish judges it.
type flowView struct {
	st       *flowState
	f        *analyze.Flow
	neg      string
	excluded string
	// sender is each direction's sender locality ([0] client to server).
	sender [2]analyze.Locality
	// highCE marks a direction reported as rewritten (ecn-high-ce), so CE
	// on it is not reported as congestion too.
	highCE [2]bool
}

func newFlowView(env *analyze.Env, st *flowState) *flowView {
	f := st.flow
	return &flowView{st: st, f: f, neg: st.negotiation(), excluded: env.Excluded(f),
		sender: [2]analyze.Locality{env.SenderLocality(f, true), env.SenderLocality(f, false)}}
}

// endpoint names a direction's sender (di 0: the client) in a finding: a
// server as ip:port, a client by its address (its ports change with every
// connection).
func (v *flowView) endpoint(di int) string {
	if di == 0 {
		return v.f.Client.Addr().String()
	}
	return v.f.Server.String()
}

// received reports whether the direction's packets came from the far end
// to the capture point: a remote sender, or an unknown one.
func (v *flowView) received(di int) bool { return v.sender[di] != analyze.LocalityLocal }

func (v *flowView) tcp() bool { return v.f.Proto == 6 }

// acc accumulates one finding's evidence for one peer.
type acc struct {
	peer    string
	flows   []string
	conns   int
	unknown bool
	n, m    int64
	codes   ecnCounts
	// first is the first connection's value where one is quoted.
	first int64
}

// accs keeps accumulators in first-seen order.
type accs struct {
	by    map[string]*acc
	order []*acc
}

func (x *accs) at(peer string) *acc {
	if x.by == nil {
		x.by = map[string]*acc{}
	}
	a := x.by[peer]
	if a == nil {
		a = &acc{peer: peer}
		x.by[peer] = a
		x.order = append(x.order, a)
	}
	return a
}

// findings builds the findings of one capture.
type findings struct {
	env     *analyze.Env
	out     []common.PCAPFinding
	flagged map[*analyze.Flow]bool
}

func newFindings(env *analyze.Env) *findings {
	return &findings{env: env, flagged: map[*analyze.Flow]bool{}}
}

// add notes v's flow in a and flags it for the detail.
func (fs *findings) add(a *acc, v *flowView, di int) {
	a.conns++
	a.flows = append(a.flows, v.f.ID)
	if v.sender[di] == analyze.LocalityUnknown {
		a.unknown = true
	}
	fs.flagged[v.f] = true
}

func (fs *findings) emit(f common.PCAPFinding, a *acc) {
	f.Flows = a.flows
	if a.unknown {
		f.Evidence = append(f.Evidence, unknownSide)
	}
	fs.out = append(fs.out, f)
}

func (fs *findings) run(views []*flowView) {
	var counted []*flowView
	for _, v := range views {
		if v.excluded == "" {
			counted = append(counted, v)
		}
	}
	fs.reflected(counted)
	fs.bleached(counted)
	fs.notSent(counted)

	fs.highCE(counted)
	fs.ceMarked(counted)
	fs.eceReceived(counted)
	fs.echoMissing(counted)
	fs.ceOnNotECT(counted)
	fs.ect1Remarked(counted)
	fs.quicFallback(counted)
	fs.udpNotReceived(counted)
	fs.dscpVaries(counted)
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func share(n, m int64) float64 {
	if m == 0 {
		return 0
	}
	return float64(n) / float64(m)
}

// pct formats the fraction of matching packets.
func pct(n, m int64) string {
	p := 100 * share(n, m)
	if p >= 10 {
		return fmt.Sprintf("%.0f%%", p)
	}
	return fmt.Sprintf("%.1f%%", p)
}

func conns(n int) string {
	return fmt.Sprintf("%d %s", n, plural(int64(n), "connection", "connections"))
}

// here is where packets "arrived": this host, or the capture point when
// which end captured is unknown.
func here(a *acc) string {
	if a.unknown {
		return "the capture point"
	}
	return "this host"
}

func (fs *findings) reflected(views []*flowView) {
	var x accs
	for _, v := range views {
		st := v.st
		if !v.tcp() || !st.synSeen || !st.synackSeen || st.synFlags&(flagECE|flagCWR) != flagECE|flagCWR || !v.received(1) {
			continue
		}
		a := x.at(v.endpoint(1))
		a.m++
		if v.neg == negReflected {
			fs.add(a, v, 1)
		}
	}
	for _, a := range x.order {
		if a.conns == 0 {
			continue
		}
		sev := common.SeverityInfo
		if share(int64(a.conns), a.m) >= reflectedWarnShare {
			sev = common.SeverityWarning
		}
		fs.emit(common.PCAPFinding{
			Kind: "ecn-negotiation-reflected", Severity: sev, Peer: a.peer,
			Summary: fmt.Sprintf("SYN-ACKs from %s set both ECE and CWR on %s: a box on the path reflects the ECN bits instead of negotiating, so ECN stays off",
				a.peer, conns(a.conns)),
			Evidence: []string{
				fmt.Sprintf("%d of %d ECN setups with %s came back this way", a.conns, a.m, a.peer),
				fmt.Sprintf("an old TCP stack at %s answers the same way; a capture at %s tells which", a.peer, a.peer),
			},
			Counts: map[string]int64{"reflected": int64(a.conns), "requested": a.m},
		}, a)
	}
}

func negotiatedECN(neg string) bool { return neg == negNegotiated || neg == negAccECN }

func (fs *findings) bleached(views []*flowView) {
	var x accs
	for _, v := range views {
		if !v.tcp() || !negotiatedECN(v.neg) {
			continue
		}
		for di := range 2 {
			c := v.st.dir[di].tcpData
			if !v.received(di) || c.total() < bleachMinData || share(c[notECT], c.total()) < bleachShare {
				continue
			}
			a := x.at(v.endpoint(di))
			fs.add(a, v, di)
			a.n += c[notECT]
			a.m += c.total()
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "ecn-bleached", Severity: common.SeverityWarning, Peer: a.peer,
			Summary: fmt.Sprintf("ECN was negotiated with %s on %s but %s of its data packets arrived not ECN-capable: a box on the path clears the ECN field (bleaching), or %s does not mark; a capture at %s tells which",
				a.peer, conns(a.conns), pct(a.n, a.m), a.peer, a.peer),
			Evidence: []string{fmt.Sprintf("%d of %d data packets from %s reached %s as not-ECT", a.n, a.m, a.peer, here(a))},
			Counts:   map[string]int64{"not_ect": a.n, "data_packets": a.m},
		}, a)
	}
}

func (fs *findings) notSent(views []*flowView) {
	var x accs
	for _, v := range views {
		if !v.tcp() || !negotiatedECN(v.neg) {
			continue
		}
		for di := range 2 {
			c := v.st.dir[di].tcpData
			if v.sender[di] != analyze.LocalityLocal || c.total() < bleachMinData || share(c[notECT], c.total()) < bleachShare {
				continue
			}
			a := x.at(v.endpoint(1 - di))
			fs.add(a, v, di)
			a.n += c[notECT]
			a.m += c.total()
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "ecn-not-sent", Severity: common.SeverityInfo, Peer: a.peer,
			Summary:  fmt.Sprintf("This host negotiated ECN with %s but sends its data without ECT", a.peer),
			Evidence: []string{fmt.Sprintf("%d of its %d data packets on %s left not ECN-capable", a.n, a.m, conns(a.conns))},
			Counts:   map[string]int64{"not_ect": a.n, "data_packets": a.m},
		}, a)
	}
}

// allPackets is a direction's packets other than SYNs.
func allPackets(d *dirState) ecnCounts {
	c := d.tcpData
	c.add(d.tcpControl)
	c.add(d.udp)
	return c
}

func (fs *findings) highCE(views []*flowView) {
	var x accs
	for _, v := range views {
		for di := range 2 {
			c := allPackets(&v.st.dir[di])
			if !v.received(di) || c.total() < highCEMin || share(c[ce], c.total()) <= highCEShare {
				continue
			}
			v.highCE[di] = true
			a := x.at(v.endpoint(di))
			fs.add(a, v, di)
			a.n += c[ce]
			a.m += c.total()
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "ecn-high-ce", Severity: common.SeverityWarning, Peer: a.peer,
			Summary:  fmt.Sprintf("CE marks on %s of the packets from %s: this looks like a box rewriting the TOS byte rather than congestion", pct(a.n, a.m), a.peer),
			Evidence: []string{fmt.Sprintf("%d of %d packets on %s reached %s marked CE", a.n, a.m, conns(a.conns), here(a))},
			Counts:   map[string]int64{"ce": a.n, "packets": a.m},
		}, a)
	}
}

func (fs *findings) ceMarked(views []*flowView) {
	var x accs
	for _, v := range views {
		for di := range 2 {
			d := &v.st.dir[di]
			c := d.udp
			if v.tcp() {
				if !ecnOn(v.neg) {
					continue
				}
				c = d.tcpData
			}
			if !v.received(di) || v.highCE[di] || c[ce] == 0 {
				continue
			}
			a := x.at(v.endpoint(di))
			fs.add(a, v, di)
			a.n += c[ce]
			a.m += c.ect()
		}
	}
	for _, a := range x.order {
		sev := common.SeverityInfo
		if share(a.n, a.m) >= ceWarnShare {
			sev = common.SeverityWarning
		}
		towards := "towards this host"
		if a.unknown {
			towards = "before the capture point"
		}
		fs.emit(common.PCAPFinding{
			Kind: "ecn-ce-marked", Severity: sev, Peer: a.peer,
			Summary: fmt.Sprintf("%s of the ECN-capable packets from %s arrived marked Congestion Experienced (%d): a queue on the path %s signals congestion with ECN instead of dropping",
				pct(a.n, a.m), a.peer, a.n, towards),
			Evidence: []string{fmt.Sprintf("%d CE of %d ECN-capable packets on %s", a.n, a.m, conns(a.conns))},
			Counts:   map[string]int64{"ce": a.n, "ect_packets": a.m},
		}, a)
	}
}

func (fs *findings) eceReceived(views []*flowView) {
	var x accs
	for _, v := range views {
		if !v.tcp() || v.neg != negNegotiated {
			continue
		}
		for di := range 2 {
			other := &v.st.dir[1-di]
			if v.sender[di] != analyze.LocalityLocal || other.ece == 0 {
				continue
			}
			a := x.at(v.endpoint(1 - di))
			fs.add(a, v, di)
			a.n += other.ece
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "ecn-ece-received", Severity: common.SeverityInfo, Peer: a.peer,
			Summary: fmt.Sprintf("%s echoed congestion (ECE) on %d %s: a queue between this host and %s marked this host's packets CE",
				a.peer, a.n, plural(a.n, "ACK", "ACKs"), a.peer),
			Evidence: []string{fmt.Sprintf("on %s", conns(a.conns))},
			Counts:   map[string]int64{"ece_acks": a.n},
		}, a)
	}
}

func (fs *findings) echoMissing(views []*flowView) {
	var x accs
	for _, v := range views {
		if !v.tcp() || v.neg != negNegotiated {
			continue
		}
		for di := range 2 {
			d := &v.st.dir[di]
			if v.sender[di] != analyze.LocalityRemote || v.sender[1-di] != analyze.LocalityLocal || d.ceMissed == 0 {
				continue
			}
			a := x.at(v.endpoint(di))
			fs.add(a, v, di)
			a.n += d.ceMissed
			a.m += d.ceMissed + d.ceEchoed
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "ecn-echo-missing", Severity: common.SeverityWarning, Peer: a.peer,
			Summary: fmt.Sprintf("This host did not echo %d of %d CE marks from %s (no ECE on its ACKs): its TCP stack ignores ECN feedback",
				a.n, a.m, a.peer),
			Evidence: []string{fmt.Sprintf("none of this host's next %d ACKs, nor any within %s, carried ECE after those marks, so %s does not learn of the congestion",
				echoACKs, echoWindow, a.peer)},
			Counts: map[string]int64{"not_echoed": a.n, "ce_marks": a.m},
		}, a)
	}
}

// codepoints lists the ECN-capable codepoints of c: "ECT(0) on 120
// packets, CE on 3 packets".
func codepoints(c ecnCounts) string {
	var parts []string
	for _, cp := range []struct {
		i    int
		name string
	}{{ect0, "ECT(0)"}, {ect1, "ECT(1)"}, {ce, "CE"}} {
		if n := c[cp.i]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s on %d %s", cp.name, n, plural(n, "packet", "packets")))
		}
	}
	return strings.Join(parts, ", ")
}

func (fs *findings) ceOnNotECT(views []*flowView) {
	var x accs
	for _, v := range views {
		if !v.tcp() || (v.neg != negNotRequested && v.neg != negRefused && v.neg != negReflected) {
			continue
		}
		for di := range 2 {
			d := &v.st.dir[di]
			c := d.tcpData
			c.add(d.tcpControl)
			if !v.received(di) || v.highCE[di] || c.ect() == 0 {
				continue
			}
			a := x.at(v.endpoint(di))
			fs.add(a, v, di)
			a.codes.add(c)
		}
	}
	for _, a := range x.order {
		connection := "a connection that"
		if a.conns > 1 {
			connection = fmt.Sprintf("%d connections that", a.conns)
		}
		fs.emit(common.PCAPFinding{
			Kind: "ecn-ce-on-not-ect", Severity: common.SeverityWarning, Peer: a.peer,
			Summary: fmt.Sprintf("Packets from %s arrive with the ECN field set (%s) on %s never negotiated ECN: a box rewrites the whole TOS byte",
				a.peer, codepoints(a.codes), connection),
			Evidence: []string{fmt.Sprintf("or %s sets ECT without negotiating it; a capture at %s tells which", a.peer, a.peer)},
			Counts: map[string]int64{"ect0": a.codes[ect0], "ect1": a.codes[ect1], "ce": a.codes[ce],
				"packets": a.codes.total()},
		}, a)
	}
}

func (fs *findings) ect1Remarked(views []*flowView) {
	var x accs
	for _, v := range views {
		if !v.tcp() || v.neg != negNegotiated {
			continue
		}
		for di := range 2 {
			c := v.st.dir[di].tcpData
			if !v.received(di) || c.ect() < ect1MinData || share(c[ect1], c.ect()) < ect1Share {
				continue
			}
			a := x.at(v.endpoint(di))
			fs.add(a, v, di)
			a.n += c[ect1]
			a.m += c.ect()
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "ecn-ect1-remarked", Severity: common.SeverityInfo, Peer: a.peer,
			Summary: fmt.Sprintf("%s of %s's ECN-capable packets arrived as ECT(1) though classic ECN sends ECT(0): remarked on the path, or %s uses L4S",
				pct(a.n, a.m), a.peer, a.peer),
			Evidence: []string{fmt.Sprintf("%d of %d ECN-capable data packets on %s", a.n, a.m, conns(a.conns))},
			Counts:   map[string]int64{"ect1": a.n, "ect_packets": a.m},
		}, a)
	}
}

func (fs *findings) quicFallback(views []*flowView) {
	var x accs
	for _, v := range views {
		if v.tcp() || !v.st.quic {
			continue
		}
		for di := range 2 {
			d := &v.st.dir[di]
			if v.sender[di] != analyze.LocalityLocal || d.leadingECT < quicLeading || d.later < quicLater ||
				share(d.laterNotECT, d.later) < quicFallbackShare {
				continue
			}
			a := x.at(v.endpoint(1 - di))
			if a.conns == 0 {
				a.first = d.leadingECT
			}
			fs.add(a, v, di)
		}
	}
	for _, a := range x.order {
		on := ""
		if a.conns > 1 {
			on = " on " + conns(a.conns)
		}
		fs.emit(common.PCAPFinding{
			Kind: "quic-ecn-disabled", Severity: common.SeverityInfo, Peer: a.peer,
			Summary: fmt.Sprintf("This host stopped sending ECN-capable packets to %s after %d packets%s: QUIC's ECN validation failed, usually because the path bleaches ECN or %s does not report it",
				a.peer, a.first, on, a.peer),
			Evidence: []string{"a capture at " + a.peer + " shows whether its packets arrive ECN-capable"},
			Counts:   map[string]int64{"connections": int64(a.conns), "leading_ect": a.first},
		}, a)
	}
}

func (fs *findings) udpNotReceived(views []*flowView) {
	var x accs
	for _, v := range views {
		if v.tcp() {
			continue
		}
		for di := range 2 {
			sent, got := v.st.dir[di].udp, v.st.dir[1-di].udp
			if v.sender[di] != analyze.LocalityLocal || v.sender[1-di] != analyze.LocalityRemote ||
				sent.total() < udpECNMin || share(sent.ect(), sent.total()) < udpECNShare ||
				got.total() < udpECNMin || share(got[notECT], got.total()) < udpECNShare {
				continue
			}
			a := x.at(v.endpoint(1 - di))
			fs.add(a, v, di)
			a.n += sent.ect()
			a.m += got.total()
		}
	}
	for _, a := range x.order {
		fs.emit(common.PCAPFinding{
			Kind: "udp-ecn-not-received", Severity: common.SeverityInfo, Peer: a.peer,
			Summary: fmt.Sprintf("This host sent ECN-capable UDP to %s but none came back ECN-capable: %s does not mark, or the path bleaches ECN; a capture at %s tells which",
				a.peer, a.peer, a.peer),
			Evidence: []string{fmt.Sprintf("%d ECN-capable datagrams sent, %d received not-ECT, on %d %s", a.n, a.m, a.conns, plural(int64(a.conns), "flow", "flows"))},
			Counts:   map[string]int64{"ect_sent": a.n, "received": a.m},
		}, a)
	}
}

// dscpName is a DSCP value's per-hop behaviour name ("AF11", "EF",
// "CS0"), or the value itself.
func dscpName(v uint8) string {
	switch {
	case v == 46:
		return "EF"
	case v%8 == 0:
		return fmt.Sprintf("CS%d", v/8)
	case v >= 10 && v <= 38 && v%2 == 0:
		return fmt.Sprintf("AF%d%d", v/8, (v%8)/2)
	}
	return fmt.Sprintf("%d", v)
}

func (fs *findings) dscpVaries(views []*flowView) {
	var x accs
	changes := map[*acc]int64{}
	for _, v := range views {
		if !v.tcp() {
			continue
		}
		for di := range 2 {
			d := &v.st.dir[di]
			total := d.dscpTotal()
			if !v.received(di) || total < dscpMinPackets || d.dscpChanges < dscpMinChanges {
				continue
			}
			var values []dscpCount
			for _, c := range d.dscp {
				if c.n >= dscpValueMin && share(c.n, total) >= dscpValueShare {
					values = append(values, c)
				}
			}
			if len(values) < 2 {
				continue
			}
			slices.SortStableFunc(values, func(a, b dscpCount) int {
				if a.n != b.n {
					return int(b.n - a.n)
				}
				return int(a.dscp) - int(b.dscp)
			})
			hi, lo := values[0], values[1]

			a := x.at(fmt.Sprintf("%s|%d|%d", v.endpoint(di), hi.dscp, lo.dscp))
			a.peer = v.endpoint(di)
			a.codes[0], a.codes[1] = int64(hi.dscp), int64(lo.dscp)
			fs.add(a, v, di)
			a.n += hi.n
			a.m += lo.n
			a.first += total
			changes[a] += d.dscpChanges
		}
	}
	for _, a := range x.order {
		of, within := "one connection", "the connection"
		if a.conns > 1 {
			of, within = conns(a.conns), "the connections"
		}
		hi, lo := uint8(a.codes[0]), uint8(a.codes[1])
		fs.emit(common.PCAPFinding{
			Kind: "dscp-varies-in-flow", Severity: common.SeverityWarning, Peer: a.peer,
			Summary: fmt.Sprintf("Packets of %s from %s arrived with DSCP %s (%s) and %s (%s): a policer on the path re-marks part of the traffic (e.g. AF11 to AF12)",
				of, a.peer, dscpName(hi), pct(a.n, a.first), dscpName(lo), pct(a.m, a.first)),
			Evidence: []string{
				fmt.Sprintf("the DSCP changed %d times within %s, so it is not one change of the sender's own setting", changes[a], within),
				fmt.Sprintf("a capture at %s tells whether it sent them so", a.peer),
			},
			Counts: map[string]int64{"dscp_a": int64(hi), "dscp_b": int64(lo), "packets_a": a.n, "packets_b": a.m, "packets": a.first},
		}, a)
	}
}

// The detail document. Received totals count the packets whose sender is
// remote (or unknown, when which end captured is); sent ones this host's.
type detail struct {
	Flows []flowDetail `json:"flows"`
	// FlowsTotal is how many flows there were when the list is capped.
	FlowsTotal int    `json:"flows_total,omitempty"`
	Totals     totals `json:"totals"`
}

type flowDetail struct {
	Flow        string      `json:"flow"`
	Label       string      `json:"label,omitempty"`
	Excluded    string      `json:"excluded,omitempty"`
	Proto       string      `json:"proto"`
	Negotiation string      `json:"negotiation,omitempty"`
	QUIC        bool        `json:"quic,omitempty"`
	Directions  []dirDetail `json:"directions"`
}

type dirDetail struct {
	From        string          `json:"from"`
	Sender      string          `json:"sender"`
	TCPSYN      *ecnDetail      `json:"tcp_syn,omitempty"`
	TCPData     *ecnDetail      `json:"tcp_data,omitempty"`
	TCPControl  *ecnDetail      `json:"tcp_control,omitempty"`
	UDP         *ecnDetail      `json:"udp,omitempty"`
	ECE         int64           `json:"ece,omitempty"`
	CWR         int64           `json:"cwr,omitempty"`
	DSCP        map[uint8]int64 `json:"dscp"`
	CEEchoed    int64           `json:"ce_echoed,omitempty"`
	CENotEchoed int64           `json:"ce_not_echoed,omitempty"`
}

type ecnDetail struct {
	NotECT int64 `json:"not_ect"`
	ECT0   int64 `json:"ect0"`
	ECT1   int64 `json:"ect1"`
	CE     int64 `json:"ce"`
}

func ecnOf(c ecnCounts) *ecnDetail {
	if c.total() == 0 {
		return nil
	}
	return &ecnDetail{NotECT: c[notECT], ECT0: c[ect0], ECT1: c[ect1], CE: c[ce]}
}

// totals sum the flows that count (investigation flows are only in the
// flow list).
type totals struct {
	TCPConnections int             `json:"tcp_connections"`
	Negotiation    map[string]int  `json:"negotiation"`
	CEReceived     int64           `json:"ce_received"`
	UDPECTSent     int64           `json:"udp_ect_sent"`
	UDPECTReceived int64           `json:"udp_ect_received"`
	DSCPReceived   map[uint8]int64 `json:"dscp_received"`
}

func buildDetail(views []*flowView, flagged map[*analyze.Flow]bool) detail {
	sorted := slices.Clone(views)
	packets := func(v *flowView) int64 { return v.f.Packets[0] + v.f.Packets[1] }
	slices.SortStableFunc(sorted, func(a, b *flowView) int {
		if fa, fb := flagged[a.f], flagged[b.f]; fa != fb {
			if fa {
				return -1
			}
			return 1
		}
		pa, pb := packets(a), packets(b)
		switch {
		case pa > pb:
			return -1
		case pa < pb:
			return 1
		}
		return 0
	})
	d := detail{Flows: []flowDetail{}, Totals: buildTotals(views)}
	if len(sorted) > maxFlows {
		d.FlowsTotal = len(sorted)
		sorted = sorted[:maxFlows]
	}
	for _, v := range sorted {
		fd := flowDetail{Flow: v.f.ID, Label: v.f.Label, Excluded: v.excluded, Proto: "udp",
			Negotiation: v.neg, QUIC: v.st.quic, Directions: []dirDetail{}}
		if v.tcp() {
			fd.Proto = "tcp"
		}
		for di := range 2 {
			s := &v.st.dir[di]
			if s.dscpTotal()+s.tcpSYN.total() == 0 {
				continue
			}
			dd := dirDetail{
				From: v.endpoint(di), Sender: v.sender[di].String(),
				TCPSYN: ecnOf(s.tcpSYN), TCPData: ecnOf(s.tcpData), TCPControl: ecnOf(s.tcpControl), UDP: ecnOf(s.udp),
				ECE: s.ece, CWR: s.cwr, DSCP: map[uint8]int64{},
				CEEchoed: s.ceEchoed, CENotEchoed: s.ceMissed,
			}
			for _, c := range s.dscp {
				dd.DSCP[c.dscp] = c.n
			}
			fd.Directions = append(fd.Directions, dd)
		}
		d.Flows = append(d.Flows, fd)
	}
	return d
}

func buildTotals(views []*flowView) totals {
	t := totals{Negotiation: map[string]int{}, DSCPReceived: map[uint8]int64{}}
	for _, v := range views {
		if v.excluded != "" {
			continue
		}
		if v.tcp() {
			t.Negotiation[v.neg]++
			if v.st.synSeen {
				t.TCPConnections++
			}
		}
		for di := range 2 {
			s := &v.st.dir[di]
			switch {
			case v.received(di):
				t.CEReceived += s.tcpData[ce] + s.tcpControl[ce] + s.udp[ce]
				t.UDPECTReceived += s.udp.ect()
				for _, c := range s.dscp {
					t.DSCPReceived[c.dscp] += c.n
				}

			default:
				t.UDPECTSent += s.udp.ect()
			}
		}
	}
	return t
}

func summary(env *analyze.Env, views []*flowView) string {
	t := buildTotals(views)
	unknown := env.LocalBy == analyze.LocalByUnknown || env.LocalBy == ""
	received, seen := "received", "received"
	if unknown {
		seen = "seen"
	}
	var parts []string
	neg := t.Negotiation[negNegotiated] + t.Negotiation[negAccECN]
	switch {
	case t.TCPConnections > 0:
		s := fmt.Sprintf("ECN: %d of %d TCP connections negotiated", neg, t.TCPConnections)
		if n := t.Negotiation[negAccECN]; n > 0 {
			s += fmt.Sprintf(" (%d AccECN)", n)
		}
		parts = append(parts, s+fmt.Sprintf(", %d CE marks %s", t.CEReceived, seen))

	default:
		parts = append(parts, fmt.Sprintf("ECN: no TCP handshake in the capture, %d CE marks %s", t.CEReceived, seen))
	}
	udp := false
	for _, v := range views {
		if !v.tcp() && v.excluded == "" {
			udp = true
			break
		}
	}
	if udp {
		switch {
		case unknown:
			parts = append(parts, fmt.Sprintf("UDP ECT packets %d", t.UDPECTSent+t.UDPECTReceived))

		default:
			parts = append(parts, fmt.Sprintf("UDP ECT sent/%s %d/%d", received, t.UDPECTSent, t.UDPECTReceived))
		}
	}
	if top := topDSCP(t.DSCPReceived, 3); top != "" {
		parts = append(parts, fmt.Sprintf("DSCP %s: %s", seen, top))
	}
	return strings.Join(parts, "; ")
}

// topDSCP renders the n most frequent DSCP values with their shares.
func topDSCP(hist map[uint8]int64, n int) string {
	type kv struct {
		dscp uint8
		n    int64
	}
	var all []kv
	var total int64
	for k, v := range hist {
		all = append(all, kv{k, v})
		total += v
	}
	slices.SortFunc(all, func(a, b kv) int {
		if a.n != b.n {
			if a.n > b.n {
				return -1
			}
			return 1
		}
		return int(a.dscp) - int(b.dscp)
	})
	var parts []string
	for _, e := range all[:min(n, len(all))] {
		parts = append(parts, fmt.Sprintf("%s %s", dscpName(e.dscp), pct(e.n, total)))
	}
	return strings.Join(parts, ", ")
}

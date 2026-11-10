// Package pathdiff compares traffic observed at two points on a network path.
package pathdiff

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

const (
	// Loss between the captures (bytes for TCP, datagrams for UDP).
	lossCritical = 0.05
	lossWarning  = 0.01
	lossInfo     = 0.001
	// An MSS clamped below these leaves less than a typical tunnel needs.
	mssWarnV4 = 1300
	mssWarnV6 = 1280
	// dscpUnchangedMin is how many packets must be compared before
	// "unchanged" is worth saying.
	dscpUnchangedMin = 20
	// markShareMin is the share of a direction's ECN-capable packets that
	// must have been bleached or re-marked before it is reported; CE
	// marks are reported from the first.
	markShareMin = 0.01
	// Queueing between the captures: the 95th percentile one-way delay
	// above the fastest datagram, from queueMinSamples datagrams.
	queueInfoMs     = 20
	queueWarnMs     = 100
	queueMinSamples = 20
	// hopsAsymmetric is the hop count difference reported as asymmetric
	// routing.
	hopsAsymmetric = 2
	// overlapShare is the share of the local capture's time the peer
	// capture must cover before the comparison is called complete.
	overlapShare = 0.5
	// synLostWarn SYNs lost between the captures make a warning.
	synLostWarn = 2
	// ipidRewrittenShare of the IPv4 1:1 packets with a different ID mark
	// the IDs rewritten.
	ipidRewrittenShare = 0.9
	// Detail bounds.
	maxMatchedDetail   = 256
	maxUnmatchedDetail = 50
)

// Finish matches the two captures' flows and compares them.
func (a *Analyzer) Finish(lenv, penv *analyze.Env) analyze.Result {
	ms := a.matchFlows()
	for _, m := range ms {
		if m.how != matchUDP {
			m.prepareTCP()
		}
		m.decideSides(lenv, penv)
	}
	ck := &clock{}
	for _, m := range ms {
		if m.how != matchUDP {
			m.eachTCPEvent(func(ev *event) { m.record(ev, ck) })
		}
	}
	a.udpEvents(ms, ck)
	cov := newCoverage(ck, lenv, penv)
	for _, m := range ms {
		if m.how != matchUDP {
			m.compareTCP(cov)
		}
	}
	a.udpLoss(ms, cov)
	r := &report{a: a, lenv: lenv, penv: penv, cov: cov, ms: ms}
	return r.result()
}

// report turns the comparison into findings, a summary and the detail.
type report struct {
	a          *Analyzer
	lenv, penv *analyze.Env
	cov        *coverage
	ms         []*match

	groups    []*group
	groupIdx  map[[2]netip.Addr]int
	findings  []common.PCAPFinding
	unmatched [2][]unmatchedJSON
	unmTotal  [2]int
	// lost SYNs of flows the peer capture never saw.
	unmSYNs, unmSYNFlows int
	unmSYNIDs            []string
	unmSYNFrom, unmSYNTo netip.Addr
}

// group is every matched direction from one address to another, as the
// local capture names them.
type group struct {
	from, to netip.Addr
	flows    []string

	dscp, ecn map[[2]uint8]int64

	tcp             tcpAcct
	tcpConns        int
	tcpLossy        int
	incomplete      int
	incompleteFlows []string
	missing         uint64
	tcpFlows        []string
	udpSent         int64
	udpLost         int64
	udpOnly         int64
	udpDups         int64
	udpReorder      int64
	udpFlows        []string
	udpGSO          int
	udpUnmFlows     int
	// worst queueing of a UDP flow: 95th percentile and maximum above
	// its fastest datagram.
	q95, qmax  float64
	qN         int
	qFlow      string
	senderSide analyze.Side
}

func label(env *analyze.Env, fallback string) string {
	l := env.Label
	if l == "" {
		l = fallback
	}
	return "the " + l
}

func (r *report) localName() string { return label(r.lenv, "local capture") }
func (r *report) peerName() string  { return label(r.penv, "peer capture") }

// captureName names the capture of a side.
func (r *report) captureName(s analyze.Side) string {
	if s == analyze.SideLocal {
		return r.localName()
	}
	return r.peerName()
}

// name is an address as the local capture names it.
func (r *report) name(a netip.Addr) string {
	if r.lenv.Locality(a) == analyze.LocalityLocal {
		return "this host"
	}
	return a.String()
}

// peerOf is the remote one of a group's addresses.
func (r *report) peerOf(g *group) string {
	if r.lenv.Locality(g.from) == analyze.LocalityLocal {
		return g.to.String()
	}
	if r.lenv.Locality(g.to) == analyze.LocalityLocal {
		return g.from.String()
	}
	return g.to.String()
}

// endpoints are local direction d's sender and receiver in the local
// capture.
func endpoints(m *match, d int) (from, to netip.AddrPort) {
	if d == 0 {
		return m.l.f.Client, m.l.f.Server
	}
	return m.l.f.Server, m.l.f.Client
}

func (r *report) group(m *match, d int) *group {
	from, to := endpoints(m, d)
	k := [2]netip.Addr{from.Addr(), to.Addr()}
	if i, ok := r.groupIdx[k]; ok {
		return r.groups[i]
	}
	g := &group{from: k[0], to: k[1], dscp: map[[2]uint8]int64{}, ecn: map[[2]uint8]int64{}, senderSide: analyze.SidePeer}
	if m.senderLocal(d) {
		g.senderSide = analyze.SideLocal
	}
	r.groupIdx[k] = len(r.groups)
	r.groups = append(r.groups, g)
	return g
}

func (r *report) excluded(m *match) bool {
	return r.lenv.Excluded(m.l.f) != "" || r.penv.Excluded(m.p.f) != ""
}

func (r *report) result() analyze.Result {
	r.groupIdx = map[[2]netip.Addr]int{}
	for _, m := range r.ms {
		for d := range 2 {
			a := &m.dirs[d]
			if a.events == 0 && a.tcp == nil && a.udp == nil && len(a.dscp) == 0 {
				continue
			}
			g := r.group(m, d)
			g.flows = append(g.flows, m.l.f.ID)
			for k, n := range a.dscp {
				g.dscp[k] += n
			}
			for k, n := range a.ecn {
				g.ecn[k] += n
			}
			if r.excluded(m) {
				continue
			}
			if t := a.tcp; t != nil {
				switch {
				case t.senderIncomplete:
					g.incomplete++
					g.incompleteFlows = append(g.incompleteFlows, m.l.f.ID)
					miss := t.senderMissed
					if t.arrived > t.sent {
						miss = max(miss, t.arrived-t.sent)
					}
					g.missing += miss

				default:
					g.tcpConns++
					g.tcpFlows = append(g.tcpFlows, m.l.f.ID)
					g.tcp.sent += t.sent
					g.tcp.arrived += t.arrived
					g.tcp.lost += t.lost
					g.tcp.senderRetrans += t.senderRetrans
					g.tcp.spurious += t.spurious
					g.tcp.receiverMissed += t.receiverMissed
					if t.lossy {
						g.tcpLossy++
					}
				}
			}
			if u := a.udp; u != nil {
				switch {
				case u.gso:
					g.udpGSO++

				default:
					g.udpSent += u.sent
					g.udpLost += u.lost
					g.udpFlows = append(g.udpFlows, m.l.f.ID)
				}
				g.udpOnly += u.receiverOnly
				g.udpDups += u.duplicates
				g.udpReorder += u.reordered
				if u.owd.N() >= queueMinSamples {
					q95, qmax := u.owd.Quantile(0.95)-u.owd.Min(), u.owd.Max()-u.owd.Min()
					if q95 > g.q95 {
						g.q95, g.qmax, g.qN, g.qFlow = q95, qmax, u.owd.N(), m.l.f.ID
					}
				}
			}
		}
	}
	r.classifyUnmatched()

	r.overlapFinding()
	r.natFinding()
	r.hopsFinding()
	r.handshakeFindings()
	r.synLostFinding()
	r.dscpFindings()
	r.ecnFindings()
	r.tcpLossFindings()
	r.udpFindings()
	r.seqFinding()

	return analyze.Result{Summary: r.summary(), Findings: r.findings, Detail: r.detail()}
}

func (r *report) add(f common.PCAPFinding) { r.findings = append(r.findings, f) }

// pct formats a share as a percentage, as every analyzer does.
func pct(x float64) string { return analyze.FormatPercent(x) }

func fmtBytes(n uint64) string {
	switch {
	case n >= 10<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 10<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func ms(d int64) string { return strconv.FormatFloat(float64(d)/1e6, 'f', 1, 64) }

func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// count is n with the noun's singular or plural.
func count(n int, one, many string) string { return strconv.Itoa(n) + " " + plural(n, one, many) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (r *report) overlapFinding() {
	span := time.Duration(r.cov.l1 - r.cov.l0)
	ov := r.cov.overlap()
	if len(r.ms) == 0 {
		r.add(common.PCAPFinding{Kind: "capture-overlap", Severity: common.SeverityWarning,
			Summary: "No flow appears in both captures: check that they are of the same run and window",
			Evidence: []string{
				fmt.Sprintf("%s holds %s from %s to %s, %s %s from %s to %s (each in its own clock)",
					r.localName(), count(len(r.a.sides[0].list), "flow", "flows"), clockTime(r.lenv.First), clockTime(r.lenv.Last),
					r.peerName(), count(len(r.a.sides[1].list), "flow", "flows"), clockTime(r.penv.First), clockTime(r.penv.Last)),
				"flows are matched by the client's ISN or SYN timestamp, by identical ACKs mid-stream, and by datagram contents for UDP; none matched",
			},
			FixHint: "Pass the other end's capture of the same run (--analyze-pcap-peer), with the same time window"})
		return
	}
	if span <= 0 || float64(ov) >= overlapShare*float64(span) {
		return
	}
	r.add(common.PCAPFinding{Kind: "capture-overlap", Severity: common.SeverityInfo,
		Summary: fmt.Sprintf("The two captures share %.0f s of %.0f s and %s: the comparison covers only that",
			ov.Seconds(), span.Seconds(), count(len(r.ms), "matched flow", "matched flows")),
		Evidence: []string{fmt.Sprintf("%s runs %s to %s; %s runs %s to %s in %s's clock (offset %s ms)",
			r.localName(), clockTime(r.lenv.First), clockTime(r.lenv.Last), r.peerName(),
			clockTime(time.Unix(0, r.cov.p0-r.cov.off)), clockTime(time.Unix(0, r.cov.p1-r.cov.off)), r.localName(), ms(r.cov.off))},
		Counts: map[string]int64{"overlap_ms": ov.Milliseconds(), "local_span_ms": span.Milliseconds()}})
}

func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05.000")
}

type natKey struct {
	role       string
	local, out netip.Addr
}

type natGroup struct {
	key        natKey
	n          int
	lp, pp     []uint16
	samePorts  int
	flows      []string
	firstLocal netip.AddrPort
	firstPeer  netip.AddrPort
	peer       string
}

// peerEnds are the match's client and server as the peer capture saw
// them.
func (m *match) peerEnds() (client, server netip.AddrPort) {
	if m.flip {
		return m.p.f.Server, m.p.f.Client
	}
	return m.p.f.Client, m.p.f.Server
}

func (r *report) natFinding() {
	var gs []*natGroup
	idx := map[natKey]int{}
	for _, m := range r.ms {
		pc, ps := m.peerEnds()
		for _, t := range []struct {
			role   string
			lo, pe netip.AddrPort
		}{{"client", m.l.f.Client, pc}, {"server", m.l.f.Server, ps}} {
			if t.lo == t.pe {
				continue
			}
			k := natKey{t.role, t.lo.Addr(), t.pe.Addr()}
			i, ok := idx[k]
			if !ok {
				i = len(gs)
				idx[k] = i
				gs = append(gs, &natGroup{key: k, firstLocal: t.lo, firstPeer: t.pe, peer: r.lenv.Remote(m.l.f).Addr().String()})
			}
			g := gs[i]
			g.n++
			g.lp, g.pp = append(g.lp, t.lo.Port()), append(g.pp, t.pe.Port())
			if t.lo.Port() == t.pe.Port() {
				g.samePorts++
			}
			g.flows = append(g.flows, m.l.f.ID)
		}
	}
	for _, g := range gs {
		from, to := g.firstLocal.String(), g.firstPeer.String()
		if g.n > 1 {
			from = g.key.local.String() + " (" + portSummary(g.lp) + ")"
			to = g.key.out.String() + " (" + portSummary(g.pp) + ")"
			if g.samePorts == g.n {
				to = g.key.out.String() + " (same ports)"
			}
		}
		ev := []string{fmt.Sprintf("the %s's address or port differs between the captures in %d matched %s", g.key.role, g.n, plural(g.n, "flow", "flows"))}
		if g.samePorts < g.n {
			ev = append(ev, fmt.Sprintf("ports rewritten on %d of %d", g.n-g.samePorts, g.n))
		}
		r.add(common.PCAPFinding{Kind: "path-nat", Severity: common.SeverityInfo,
			Summary:  fmt.Sprintf("%s appears as %s at %s: NAT between the captures (%d %s)", from, to, r.peerName(), g.n, plural(g.n, "flow", "flows")),
			Evidence: ev, Counts: map[string]int64{"flows": int64(g.n)},
			Peer: g.peer, Flows: g.flows})
	}
}

func portSummary(ports []uint16) string {
	p := slices.Clone(ports)
	slices.Sort(p)
	p = slices.Compact(p)
	if len(p) == 1 {
		return "port " + strconv.Itoa(int(p[0]))
	}
	return fmt.Sprintf("%d ports %d-%d", len(p), p[0], p[len(p)-1])
}

// hopCounts is the modal TTL difference of packets passing the local
// capture first (fwd) and the peer capture first (rev), with the names of
// the forward direction's ends.
func (r *report) hopCounts() (fwd, rev int, okF, okR bool, from, to string) {
	var hf, hr map[int]int64
	for _, m := range r.ms {
		for d := range 2 {
			if len(m.dirs[d].hops) == 0 {
				continue
			}
			dst := &hr
			if m.senderLocal(d) {
				dst = &hf
				if from == "" {
					s, t := endpoints(m, d)
					from, to = r.name(s.Addr()), r.name(t.Addr())
				}
			}
			if *dst == nil {
				*dst = map[int]int64{}
			}
			for h, n := range m.dirs[d].hops {
				(*dst)[h] += n
			}
		}
	}
	fwd, okF = modeInt(hf)
	rev, okR = modeInt(hr)
	return fwd, rev, okF, okR, from, to
}

func modeInt(h map[int]int64) (int, bool) {
	best, n := 0, int64(0)
	for k, c := range h {
		if c > n || (c == n && k < best) {
			best, n = k, c
		}
	}
	return best, n > 0
}

func (r *report) hopsFinding() {
	fwd, rev, okF, okR, from, to := r.hopCounts()
	if !okF || !okR || abs(fwd-rev) < hopsAsymmetric {
		return
	}
	r.add(common.PCAPFinding{Kind: "path-hops-asymmetric", Severity: common.SeverityInfo,
		Summary: fmt.Sprintf("Packets take %d hops from %s to %s but %d back: asymmetric routing", fwd, from, to, rev),
		Evidence: []string{fmt.Sprintf("the TTL drops by %d between %s and %s, and by %d the other way; it counts the routers between the two capture points",
			fwd, r.localName(), r.peerName(), rev)},
		Counts: map[string]int64{"forward_hops": int64(fwd), "reverse_hops": int64(rev)}})
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

type mssKey struct {
	synack   bool
	from, to netip.Addr
	x, y     int
	v6       bool
}

type optKey struct {
	synack bool
	opt    string
}

// optCount counts handshake packets: n changed of m compared; sender is
// the capture at the sending end (of the first one).
type optCount struct {
	n, m   int
	flows  []string
	peer   string
	sender analyze.Side
}

func senderSide(m *match, d int) analyze.Side {
	if m.senderLocal(d) {
		return analyze.SideLocal
	}
	return analyze.SidePeer
}

func synWord(synack bool, n int) string {
	if synack {
		return plural(n, "SYN-ACK", "SYN-ACKs")
	}
	return plural(n, "SYN", "SYNs")
}

func (r *report) handshakeFindings() {
	mss := map[mssKey]*optCount{}
	var mssOrder []mssKey
	opts := map[optKey]*optCount{}
	var optOrder []optKey
	type dataKey struct{ x, y int }
	data := map[dataKey]*optCount{}
	var dataOrder []dataKey
	var dataFrom, dataTo string
	for _, m := range r.ms {
		for d, pairs := range [][]synCompare{m.synPairs, m.synackPairs} {
			from, to := endpoints(m, d)
			dataDone := false
			for _, c := range pairs {
				sent, recv := m.sentRecv(d, c)
				if sent.opts.MSS > 0 && recv.opts.MSS > 0 && recv.opts.MSS < sent.opts.MSS {
					k := mssKey{d == 1, from.Addr(), to.Addr(), sent.opts.MSS, recv.opts.MSS, !sent.v4}
					if mss[k] == nil {
						mss[k] = &optCount{}
						mssOrder = append(mssOrder, k)
					}
					mss[k].n++
					mss[k].flows = appendOnce(mss[k].flows, m.l.f.ID)
				}
				ro := optNames(recv.opts)
				for _, o := range optNames(sent.opts) {
					k := optKey{d == 1, o}
					if opts[k] == nil {
						opts[k] = &optCount{peer: r.lenv.Remote(m.l.f).Addr().String(), sender: senderSide(m, d)}
						optOrder = append(optOrder, k)
					}
					opts[k].m++
					if !slices.Contains(ro, o) {
						opts[k].n++
						opts[k].flows = appendOnce(opts[k].flows, m.l.f.ID)
					}
				}
				if d == 0 && !dataDone && sent.payload > 0 {
					dataDone = true
					if recv.payload < sent.payload {
						k := dataKey{sent.payload, recv.payload}
						if data[k] == nil {
							data[k] = &optCount{peer: r.peerAddr(from.Addr(), to.Addr()), sender: senderSide(m, 0)}
							dataOrder = append(dataOrder, k)
						}
						data[k].n++
						data[k].flows = append(data[k].flows, m.l.f.ID)
						if dataFrom == "" {
							dataFrom, dataTo = r.name(from.Addr()), r.name(to.Addr())
						}
					}
				}
			}
		}
	}
	for _, k := range mssOrder {
		c := mss[k]
		sev, limit, hdr := common.SeverityInfo, mssWarnV4, 40
		if k.v6 {
			limit, hdr = mssWarnV6, 60
		}
		if k.y < limit {
			sev = common.SeverityWarning
		}
		a, b := r.name(k.from), r.name(k.to)
		r.add(common.PCAPFinding{Kind: "path-mss-clamped", Severity: sev,
			Summary: fmt.Sprintf("A box between %s and %s rewrote the MSS of %d %s from %s to %s from %d to %d: MSS clamping",
				r.localName(), r.peerName(), c.n, synWord(k.synack, c.n), a, b, k.x, k.y),
			Evidence: []string{fmt.Sprintf("%s then sends %s segments of at most %d bytes: packets of at most %d bytes (IP and TCP headers without options)",
				b, a, k.y, k.y+hdr)},
			Counts:  map[string]int64{"packets": int64(c.n), "mss_sent": int64(k.x), "mss_received": int64(k.y)},
			Peer:    r.peerAddr(k.from, k.to),
			Flows:   c.flows,
			FixHint: "A clamp is what PPPoE, VPN tunnels and the like need; if the stretch between the captures has no such link, raise or remove the MSS clamp on the router or firewall there"})
	}
	for _, k := range optOrder {
		c := opts[k]
		if c.n == 0 {
			continue
		}
		sev := common.SeverityInfo
		summary := fmt.Sprintf("%s was removed from %d of %d %s between the two captures", k.opt, c.n, c.m, synWord(k.synack, 2))
		var ev []string
		switch k.opt {
		case optSACK:
			sev = common.SeverityWarning
			ev = append(ev, "without SACK, a loss of several segments in one window takes a round trip per segment to repair")
		case optWScale:
			sev = common.SeverityWarning
			summary += ": without window scaling each direction is capped at 64 KB per round trip"
		case optTFO:
			sev = common.SeverityWarning
			summary += ": TCP Fast Open cannot work on this path"
		}
		ev = append(ev, fmt.Sprintf("the %s carries the option in %s, at its sender, and lacks it in %s",
			synWord(k.synack, 1), r.captureName(c.sender), r.captureName(c.sender^1)))
		r.add(common.PCAPFinding{Kind: "path-option-stripped", Severity: sev, Summary: summary, Evidence: ev,
			Counts: map[string]int64{"removed": int64(c.n), "compared": int64(c.m)}, Peer: c.peer, Flows: c.flows,
			FixHint: "A firewall or optimiser between the captures strips the option: change its TCP normalisation settings to pass it"})
	}
	for _, k := range dataOrder {
		c := data[k]
		summary := fmt.Sprintf("The SYN data of %d %s shrank from %d to %d bytes between the two captures", c.n, plural(c.n, "connection", "connections"), k.x, k.y)
		if k.y == 0 {
			summary = fmt.Sprintf("The SYN data of %d %s (%d bytes) was removed between the two captures", c.n, plural(c.n, "connection", "connections"), k.x)
		}
		ev := []string{fmt.Sprintf("%s shows what the kernel put in the SYN (after its own SYN-data limit), so the change is the path's",
			r.captureName(c.sender))}
		ev = append(ev, fmt.Sprintf("%s sends the missing %d bytes again after the handshake, a round trip later", dataFrom, k.x-k.y))
		r.add(common.PCAPFinding{Kind: "path-syn-data-altered", Severity: common.SeverityWarning, Summary: summary, Evidence: ev,
			Counts: map[string]int64{"connections": int64(c.n), "sent_bytes": int64(k.x), "received_bytes": int64(k.y)},
			Peer:   c.peer, Flows: c.flows,
			FixHint: fmt.Sprintf("A box between %s and %s drops or cuts SYN payloads; TCP Fast Open saves nothing on this path until it passes them", dataFrom, dataTo)})
	}
}

func appendOnce(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

func (r *report) peerAddr(from, to netip.Addr) string {
	if r.lenv.Locality(from) == analyze.LocalityLocal {
		return to.String()
	}
	if r.lenv.Locality(to) == analyze.LocalityLocal {
		return from.String()
	}
	return to.String()
}

func (r *report) synLostFinding() {
	n, conns := r.unmSYNs, r.unmSYNFlows
	retried := 0
	flows := slices.Clone(r.unmSYNIDs)
	from, to := r.unmSYNFrom, r.unmSYNTo
	for _, m := range r.ms {
		if m.missingSYNs == 0 || r.excluded(m) {
			continue
		}
		n += m.missingSYNs
		retried++
		flows = append(flows, m.l.f.ID)
		if !from.IsValid() {
			from, to = m.l.f.Client.Addr(), m.l.f.Server.Addr()
		}
	}
	if n == 0 {
		return
	}
	sev := common.SeverityInfo
	if n >= synLostWarn {
		sev = common.SeverityWarning
	}
	var ev []string
	if conns > 0 {
		ev = append(ev, fmt.Sprintf("%d %s to %s never appeared in %s, which was capturing that host's traffic on that port at the time",
			conns, plural(conns, "connection", "connections"), to, r.peerName()))
	}
	if retried > 0 {
		ev = append(ev, fmt.Sprintf("%d %s got through only on a retransmitted SYN, each retry costing a second or more",
			retried, plural(retried, "connection", "connections")))
	}
	r.add(common.PCAPFinding{Kind: "path-syn-lost", Severity: sev,
		Summary: fmt.Sprintf("%d %s %s sent never reached %s while it was capturing: dropped between the two captures",
			n, synWord(false, n), r.name(from), r.peerName()),
		Evidence: ev, Counts: map[string]int64{"syns": int64(n), "connections": int64(conns + retried)},
		Peer: to.String(), Flows: flows,
		FixHint: "SYNs lost between two capture points are dropped on that stretch: check its firewall's connection limits and SYN-flood protection, and the links for loss"})
}

func dscpList(vals map[uint8]bool) string {
	var v []int
	for k := range vals {
		v = append(v, int(k))
	}
	slices.Sort(v)
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ", ")
}

const markEvidence = "SYNs, ACKs and datagrams are compared one to one; TCP data by bytes, counted in MSS-sized segments, since segmentation offload changes packet counts between the captures"

func (r *report) dscpFindings() {
	var compared int64
	remarked := false
	vals := map[uint8]bool{}
	dirs := map[analyze.Side]bool{}
	for _, g := range r.groups {
		sentBy := map[uint8]int64{}
		for k, n := range g.dscp {
			sentBy[k[0]] += n
			compared += n
			vals[k[0]], vals[k[1]] = true, true
			dirs[g.senderSide] = true
		}
		keys := sortedPairs(g.dscp)
		for _, k := range keys {
			if k[0] == k[1] {
				continue
			}
			remarked = true
			n := g.dscp[k]
			r.add(common.PCAPFinding{Kind: "path-dscp-remarked", Severity: common.SeverityWarning,
				Summary: fmt.Sprintf("DSCP %d was re-marked to %d on %d of %d packets from %s to %s between the two captures",
					k[0], k[1], n, sentBy[k[0]], r.name(g.from), r.name(g.to)),
				Evidence: []string{markEvidence},
				Counts:   map[string]int64{"remarked": n, "compared": sentBy[k[0]], "dscp_sent": int64(k[0]), "dscp_received": int64(k[1])},
				Peer:     r.peerOf(g), Flows: g.flows,
				FixHint: "A router or firewall between the captures does not trust the marking; ask the network's operator to trust or map DSCP on that stretch"})
		}
	}
	if remarked || compared < dscpUnchangedMin {
		return
	}
	where := "in both directions"
	if len(dirs) < 2 && len(r.groups) > 0 {
		g := r.groups[0]
		where = fmt.Sprintf("from %s to %s", r.name(g.from), r.name(g.to))
	}
	r.add(common.PCAPFinding{Kind: "path-dscp-unchanged", Severity: common.SeverityInfo,
		Summary:  fmt.Sprintf("DSCP was delivered unchanged %s (%d packets compared; values %s)", where, compared, dscpList(vals)),
		Evidence: []string{markEvidence},
		Counts:   map[string]int64{"compared": compared}})
}

func sortedPairs(m map[[2]uint8]int64) [][2]uint8 {
	keys := make([][2]uint8, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]uint8) int {
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		return int(a[1]) - int(b[1])
	})
	return keys
}

var ecnNames = [4]string{"Not-ECT", "ECT(1)", "ECT(0)", "CE"}
var ecnKeys = [4]string{"not-ect", "ect1", "ect0", "ce"}

func (r *report) ecnFindings() {
	for _, g := range r.groups {
		a, b := r.name(g.from), r.name(g.to)
		var capable, ce int64
		for _, e := range []uint8{1, 2} {
			var tot int64
			for k, n := range g.ecn {
				if k[0] == e {
					tot += n
				}
			}
			if tot == 0 {
				continue
			}
			capable += tot
			ce += g.ecn[[2]uint8{e, 3}]
			if n := g.ecn[[2]uint8{e, 0}]; float64(n) >= markShareMin*float64(tot) && n > 0 {
				r.add(common.PCAPFinding{Kind: "path-ecn-bleached", Severity: common.SeverityWarning,
					Summary: fmt.Sprintf("ECN %s was cleared to Not-ECT on %s of the packets from %s to %s between the two captures",
						ecnNames[e], pct(float64(n)/float64(tot)), a, b),
					Evidence: []string{fmt.Sprintf("%d of %d %s packets arrived as Not-ECT", n, tot, ecnNames[e]), markEvidence,
						"routers after the bleaching box cannot signal congestion with CE, so ECN gives nothing on this path"},
					Counts: map[string]int64{"bleached": n, "compared": tot}, Peer: r.peerOf(g), Flows: g.flows,
					FixHint: "A box between the captures clears the ECN bits (often a TOS rewrite or a DSCP-only re-mark that zeroes the whole byte); fix it to keep the ECN field"})
			}
			other := 3 - e
			if n := g.ecn[[2]uint8{e, other}]; float64(n) >= markShareMin*float64(tot) && n > 0 {
				r.add(common.PCAPFinding{Kind: "path-ecn-remarked", Severity: common.SeverityInfo,
					Summary: fmt.Sprintf("ECN %s was re-marked to %s on %s of the packets from %s to %s between the two captures",
						ecnNames[e], ecnNames[other], pct(float64(n)/float64(tot)), a, b),
					Evidence: []string{fmt.Sprintf("%d of %d %s packets arrived as %s; L4S queues treat ECT(1) differently from ECT(0)", n, tot, ecnNames[e], ecnNames[other]), markEvidence},
					Counts:   map[string]int64{"remarked": n, "compared": tot}, Peer: r.peerOf(g), Flows: g.flows})
			}
		}
		if ce > 0 && capable > 0 {
			r.add(common.PCAPFinding{Kind: "path-ce-marked", Severity: common.SeverityInfo,
				Summary: fmt.Sprintf("%s of the ECN-capable packets from %s to %s were marked CE between the two captures: congestion with AQM on that stretch",
					pct(float64(ce)/float64(capable)), a, b),
				Evidence: []string{fmt.Sprintf("%d of %d ECN-capable packets arrived with CE", ce, capable), markEvidence},
				Counts:   map[string]int64{"ce": ce, "ecn_capable": capable}, Peer: r.peerOf(g), Flows: g.flows})
		}
	}
}

func lossSeverity(share float64) (common.Severity, bool) {
	switch {
	case share >= lossCritical:
		return common.SeverityCritical, true
	case share >= lossWarning:
		return common.SeverityWarning, true
	case share >= lossInfo:
		return common.SeverityInfo, true
	}
	return "", false
}

func (r *report) receiverSide(g *group) analyze.Side { return g.senderSide ^ 1 }

func (r *report) tcpLossFindings() {
	for _, g := range r.groups {
		a, b := r.name(g.from), r.name(g.to)
		recvCap := r.captureName(r.receiverSide(g))
		if g.incomplete > 0 {
			r.add(common.PCAPFinding{Kind: "sender-capture-incomplete", Severity: common.SeverityInfo,
				Summary: fmt.Sprintf("%s lacks at least %s of what %s sent towards %s on %d %s, so loss between the captures is not measured for them",
					capFirst(r.captureName(g.senderSide)), fmtBytes(g.missing), a, b, g.incomplete, plural(g.incomplete, "connection", "connections")),
				Evidence: []string{fmt.Sprintf("%s holds bytes the sender's capture does not, or the sender's capture has holes in a byte range TCP sends without gaps: that capture dropped packets", recvCap)},
				Counts:   map[string]int64{"connections": int64(g.incomplete), "missing_bytes": int64(g.missing)},
				Peer:     r.peerOf(g), Flows: g.incompleteFlows,
				FixHint: "Capture with a larger buffer, or check the capture's drop counter"})
		}
		if g.tcpConns == 0 || g.tcp.sent == 0 {
			continue
		}
		share := float64(g.tcp.lost) / float64(g.tcp.sent)
		sev, ok := lossSeverity(share)
		if !ok {
			continue
		}
		ev := []string{
			fmt.Sprintf("counted over the bytes both captures saw while both ran, a retransmission sent as %s stopped only if it arrived: %s sent %s (%s of it retransmissions), %s received %s",
				recvCap, r.captureName(g.senderSide), fmtBytes(g.tcp.sent), fmtBytes(g.tcp.senderRetrans), recvCap, fmtBytes(g.tcp.arrived)),
		}
		if g.tcp.spurious > 0 {
			sp := "all"
			if g.tcp.senderRetrans > 0 {
				sp = pct(min(1, float64(g.tcp.spurious)/float64(g.tcp.senderRetrans)))
			}
			ev = append(ev, fmt.Sprintf("%s received %s twice: %s of the retransmissions were unnecessary", b, fmtBytes(g.tcp.spurious), sp))
		}
		if g.tcp.receiverMissed > 0 {
			ev = append(ev, fmt.Sprintf("%s lacks %s that %s acknowledged; they count as arrived (that capture dropped them, not the path)",
				recvCap, fmtBytes(g.tcp.receiverMissed), b))
		}
		if g.tcpLossy > 0 {
			ev = append(ev, fmt.Sprintf("the byte coverage of %d %s had too many holes to track exactly, so these totals are estimates",
				g.tcpLossy, plural(g.tcpLossy, "connection", "connections")))
		}
		r.add(common.PCAPFinding{Kind: "path-tcp-loss", Severity: sev,
			Summary: fmt.Sprintf("%s of the bytes %s sent towards %s were lost between the two captures (%s of %s, %d %s)",
				pct(share), a, b, fmtBytes(g.tcp.lost), fmtBytes(g.tcp.sent), g.tcpConns, plural(g.tcpConns, "connection", "connections")),
			Evidence: ev,
			Counts: map[string]int64{"lost_bytes": int64(g.tcp.lost), "sent_bytes": int64(g.tcp.sent),
				"retransmitted_bytes": int64(g.tcp.senderRetrans), "spurious_bytes": int64(g.tcp.spurious), "connections": int64(g.tcpConns)},
			Peer: r.peerOf(g), Flows: g.tcpFlows,
			FixHint: fmt.Sprintf("The loss is on the stretch between %s and %s: check the links and devices there for errors, drops, policers and full queues",
				r.localName(), r.peerName())})
	}
}

func (r *report) udpFindings() {
	for _, g := range r.groups {
		a, b := r.name(g.from), r.name(g.to)
		recvCap := r.captureName(r.receiverSide(g))
		if g.udpSent > 0 {
			share := float64(g.udpLost) / float64(g.udpSent)
			if sev, ok := lossSeverity(share); ok {
				ev := []string{fmt.Sprintf("datagrams sent in the last second before %s stopped, or before it started, are not counted", recvCap)}
				if g.udpUnmFlows > 0 {
					ev = append(ev, fmt.Sprintf("%d %s never appeared in %s at all", g.udpUnmFlows, plural(g.udpUnmFlows, "flow", "flows"), recvCap))
				}
				if g.udpOnly > 0 {
					ev = append(ev, fmt.Sprintf("%s holds %d datagrams %s lacks: that capture missed them, or the path duplicated them",
						recvCap, g.udpOnly, r.captureName(g.senderSide)))
				}
				if g.udpDups > 0 {
					ev = append(ev, fmt.Sprintf("%s received %d datagrams twice", b, g.udpDups))
				}
				if g.udpReorder > 0 {
					ev = append(ev, fmt.Sprintf("%d arrived after a datagram sent later (reordered)", g.udpReorder))
				}
				if g.udpGSO > 0 {
					ev = append(ev, fmt.Sprintf("%d %s sent as GSO batches are not counted: only a batch's first datagram can be matched", g.udpGSO, plural(g.udpGSO, "flow", "flows")))
				}
				r.add(common.PCAPFinding{Kind: "path-udp-loss", Severity: sev,
					Summary: fmt.Sprintf("%s of the UDP datagrams %s sent towards %s (%d of %d) did not reach %s: lost between the two captures",
						pct(share), a, b, g.udpLost, g.udpSent, recvCap),
					Evidence: ev,
					Counts:   map[string]int64{"lost": g.udpLost, "sent": g.udpSent, "receiver_only": g.udpOnly, "duplicates": g.udpDups, "reordered": g.udpReorder},
					Peer:     r.peerOf(g), Flows: g.udpFlows,
					FixHint: fmt.Sprintf("The loss is on the stretch between %s and %s: check the links and devices there for errors, drops, policers and full queues",
						r.localName(), r.peerName())})
			}
		}
		if g.q95 >= queueInfoMs {
			sev := common.SeverityInfo
			if g.q95 >= queueWarnMs {
				sev = common.SeverityWarning
			}
			r.add(common.PCAPFinding{Kind: "path-queueing", Severity: sev,
				Summary: fmt.Sprintf("Datagrams from %s to %s spent up to %.0f ms (95th percentile %.0f ms) longer between the captures than the fastest: a queue on that stretch fills under load",
					a, b, g.qmax, g.q95),
				Evidence: []string{fmt.Sprintf("one-way delay of %d matched datagrams relative to the fastest; the clock offset between the captures cancels out", g.qN)},
				Counts:   map[string]int64{"p95_ms": int64(math.Round(g.q95)), "max_ms": int64(math.Round(g.qmax)), "datagrams": int64(g.qN)},
				Peer:     r.peerOf(g), Flows: []string{g.qFlow},
				FixHint: "Enable smart queue management (fq_codel or cake) at the bottleneck between the captures, shaped just below its rate"})
		}
	}
}

func (r *report) seqFinding() {
	var shifted, broken []*match
	for _, m := range r.ms {
		if (m.offKnown[0] && m.off[0] != 0) || (m.offKnown[1] && m.off[1] != 0) {
			shifted = append(shifted, m)
			if ok := m.sackRewritten(); ok != nil && !*ok {
				broken = append(broken, m)
			}
		}
	}
	if len(shifted) == 0 {
		return
	}
	m := shifted[0]
	d := 0
	if !m.offKnown[0] || m.off[0] == 0 {
		d = 1
	}
	from, to := endpoints(m, d)
	a, b := r.name(from.Addr()), r.name(to.Addr())
	by := fmt.Sprintf("by %d", int32(m.off[d]))
	same := true
	for _, o := range shifted[1:] {
		if o.off != m.off {
			same = false
		}
	}
	switch {
	case len(shifted) > 1 && same:
		by += fmt.Sprintf(" on %d connections", len(shifted))
	case len(shifted) > 1:
		by = fmt.Sprintf("by a different offset on each of %d connections", len(shifted))
	}
	var flows []string
	var checked, inSpace int
	for _, s := range shifted {
		flows = append(flows, s.l.f.ID)
		checked += s.sackChecked
		inSpace += s.sackInSpace
	}
	whose := "client's"
	if d == 1 {
		whose = "server's"
	}
	ev := []string{fmt.Sprintf("the %s ISN differs between the captures", whose)}
	if m.how == matchTSval {
		ev[0] += "; the connections were matched by their SYN's TCP timestamp, which the box leaves alone"
	}
	f := common.PCAPFinding{Kind: "path-seq-rewritten", Severity: common.SeverityInfo,
		Summary: fmt.Sprintf("A box between the captures shifts TCP sequence numbers %s (%s to %s): sequence randomisation by a firewall", by, a, b),
		Counts:  map[string]int64{"connections": int64(len(shifted)), "sack_blocks_checked": int64(checked), "sack_blocks_rewritten": int64(inSpace)},
		Peer:    r.lenv.Remote(m.l.f).Addr().String(), Flows: flows}
	switch {
	case len(broken) > 0:
		f.Severity = common.SeverityCritical
		f.Summary = fmt.Sprintf("A box between the captures shifts TCP sequence numbers %s (%s to %s) and does not rewrite SACK blocks, which breaks SACK recovery (disable sequence randomisation on that firewall)", by, a, b)
		ev = append(ev, fmt.Sprintf("%d of %d SACK blocks reaching the data sender lie outside its own sequence space, on %d %s: they still carry the shifted numbers",
			checked-inSpace, checked, len(broken), plural(len(broken), "connection", "connections")))
		f.FixHint = "Disable TCP sequence number randomisation on the firewall between the captures, or make it rewrite SACK blocks too"
		f.Flows = nil
		for _, s := range broken {
			f.Flows = append(f.Flows, s.l.f.ID)
		}

	case checked > 0:
		ev = append(ev, fmt.Sprintf("the box rewrites SACK blocks too (%d checked)", checked))
	}
	f.Evidence = ev
	r.add(f)
}

type unmatchedJSON struct {
	Flow         string    `json:"flow"`
	Proto        string    `json:"proto"`
	First        time.Time `json:"first"`
	Packets      int64     `json:"packets"`
	SYNs         int       `json:"syns,omitempty"`
	PathEvidence bool      `json:"path_evidence,omitempty"`
	Why          string    `json:"why,omitempty"`
}

func protoName(p uint8) string {
	if p == 17 {
		return "udp"
	}
	return "tcp"
}

// classifyUnmatched lists the flows only one capture holds. A local flow
// counts as evidence of loss only if it started while the peer capture
// ran, went from this host to an address and port the peer capture
// recorded traffic of, and is not an investigation's.
func (r *report) classifyUnmatched() {
	matched := [2]map[*flowState]bool{{}, {}}
	remotes := map[netip.Addr]bool{}
	for _, m := range r.ms {
		matched[0][m.l], matched[1][m.p] = true, true
		remotes[r.lenv.Remote(m.l.f).Addr()] = true
	}
	peerPorts := map[[2]uint16]bool{}
	for _, pf := range r.a.sides[1].list {
		peerPorts[[2]uint16{uint16(pf.f.Proto), pf.f.Server.Port()}] = true
	}
	udpEvidence := map[int32]*group{}
	for s, sd := range r.a.sides {
		for _, fs := range sd.list {
			if matched[s][fs] {
				continue
			}
			f := fs.f
			r.unmTotal[s]++
			u := unmatchedJSON{Flow: f.ID, Proto: protoName(f.Proto), First: f.First, Packets: f.Packets[0] + f.Packets[1], SYNs: fs.synCount}
			switch {
			case s == 1:
				u.Why = "only in " + r.peerName()

			default:
				u.Why, u.PathEvidence = r.localEvidence(fs, remotes, peerPorts)
				if u.PathEvidence {
					switch {
					case f.Proto == 6:
						r.unmSYNs += fs.synCount
						r.unmSYNFlows++
						r.unmSYNIDs = append(r.unmSYNIDs, f.ID)
						if !r.unmSYNFrom.IsValid() {
							r.unmSYNFrom, r.unmSYNTo = f.Client.Addr(), f.Server.Addr()
						}

					default:
						udpEvidence[fs.idx] = r.unmatchedGroup(fs)
					}
				}
			}
			if len(r.unmatched[s]) < maxUnmatchedDetail {
				r.unmatched[s] = append(r.unmatched[s], u)
			}
		}
	}
	if len(udpEvidence) == 0 {
		return
	}
	L := r.a.sides[0]
	for i := range L.udp {
		x := &L.udp[i]
		g := udpEvidence[x.flow]
		if g == nil || x.ambiguous {
			continue
		}
		fs := L.list[x.flow]
		from, _ := fs.f.Client, fs.f.Server
		if x.dir == 1 {
			from = fs.f.Server
		}
		if from.Addr() != g.from || !r.cov.inPeer(x.t, endMargin) {
			continue
		}
		g.udpSent++
		g.udpLost++
	}
}

// localEvidence says why a local-only flow is or is not evidence of loss
// between the captures.
func (r *report) localEvidence(fs *flowState, remotes map[netip.Addr]bool, peerPorts map[[2]uint16]bool) (string, bool) {
	f := fs.f
	remote := r.lenv.Remote(f)
	switch {
	case r.lenv.Excluded(f) != "":
		return r.lenv.Excluded(f), false
	case !remotes[remote.Addr()]:
		return "not with a host whose traffic " + r.peerName() + " holds", false
	case !peerPorts[[2]uint16{uint16(f.Proto), remote.Port()}]:
		return "to a port " + r.peerName() + " holds no traffic of", false
	case !r.cov.inPeer(f.First.UnixNano(), endMargin):
		return "outside the time " + r.peerName() + " ran", false
	case f.Proto == 6 && (fs.synCount == 0 || r.lenv.Locality(f.Client.Addr()) != analyze.LocalityLocal):
		return "not opened by this host while both captures ran", false
	case f.Proto == 17 && r.lenv.Locality(f.Client.Addr()) != analyze.LocalityLocal && r.lenv.Locality(f.Server.Addr()) != analyze.LocalityLocal:
		return "neither end is this host", false
	}
	return "never reached " + r.peerName(), true
}

// unmatchedGroup is the group an unmatched local UDP flow's datagrams from
// this host count in.
func (r *report) unmatchedGroup(fs *flowState) *group {
	from, to := fs.f.Client, fs.f.Server
	if r.lenv.Locality(from.Addr()) != analyze.LocalityLocal {
		from, to = to, from
	}
	k := [2]netip.Addr{from.Addr(), to.Addr()}
	if i, ok := r.groupIdx[k]; ok {
		g := r.groups[i]
		g.udpUnmFlows++
		g.udpFlows = append(g.udpFlows, fs.f.ID)
		return g
	}
	g := &group{from: k[0], to: k[1], dscp: map[[2]uint8]int64{}, ecn: map[[2]uint8]int64{}, senderSide: analyze.SideLocal, udpUnmFlows: 1,
		udpFlows: []string{fs.f.ID}}
	r.groupIdx[k] = len(r.groups)
	r.groups = append(r.groups, g)
	return g
}

func (r *report) summary() string {
	var tcp, udp int
	for _, m := range r.ms {
		switch {
		case m.how == matchUDP:
			udp++

		default:
			tcp++
		}
	}
	parts := []string{fmt.Sprintf("%s matched (%d TCP, %d UDP) across %s and %s", count(len(r.ms), "flow", "flows"), tcp, udp, r.localName(), r.peerName())}
	switch {
	case !r.cov.known:
		parts = append(parts, "clock offset unknown")
	case r.cov.oneWay:
		parts = append(parts, fmt.Sprintf("clock offset %s ms (one direction only, so it includes the one-way delay)", ms(r.cov.off)))
	default:
		parts = append(parts, fmt.Sprintf("clock offset %s ms", ms(r.cov.off)))
	}
	fwd, rev, okF, okR, _, _ := r.hopCounts()
	switch {
	case okF && okR:
		parts = append(parts, fmt.Sprintf("forward %d hops, reverse %d", fwd, rev))
	case okF:
		parts = append(parts, fmt.Sprintf("forward %d hops", fwd))
	case okR:
		parts = append(parts, fmt.Sprintf("reverse %d hops", rev))
	}
	var c [4]int
	for _, f := range r.findings {
		c[f.Severity.Rank()]++
	}
	switch {
	case len(r.findings) == 0:
		parts = append(parts, "nothing changed between the captures")
	default:
		var s []string
		for _, x := range []struct {
			n    int
			name string
		}{{c[3], "critical"}, {c[2], "warning"}, {c[1], "info"}} {
			if x.n > 0 {
				s = append(s, fmt.Sprintf("%d %s", x.n, x.name))
			}
		}
		parts = append(parts, strings.Join(s, ", ")+plural(len(r.findings), " finding", " findings"))
	}
	return strings.Join(parts, "; ")
}

type detailJSON struct {
	ClockOffsetMs  *float64        `json:"clock_offset_ms"`
	ClockOneWay    bool            `json:"clock_offset_one_way,omitempty"`
	MinRTTMs       *float64        `json:"min_rtt_between_captures_ms"`
	OverlapS       float64         `json:"overlap_s"`
	Matched        []matchJSON     `json:"matched"`
	MatchedTotal   int             `json:"matched_total"`
	UnmatchedLocal []unmatchedJSON `json:"unmatched_local"`
	UnmatchedPeer  []unmatchedJSON `json:"unmatched_peer"`
	UnmatchedTotal [2]int          `json:"unmatched_total"`
	Bounded        bool            `json:"bounded"`
}

type natJSON struct {
	Local string `json:"local"`
	Peer  string `json:"peer"`
}

type matchJSON struct {
	LocalFlow     string    `json:"local_flow"`
	PeerFlow      string    `json:"peer_flow"`
	Proto         string    `json:"proto"`
	Match         string    `json:"match"`
	Strong        bool      `json:"strong,omitempty"`
	Excluded      string    `json:"excluded,omitempty"`
	NAT           *natJSON  `json:"nat,omitempty"`
	ServerNAT     *natJSON  `json:"server_nat,omitempty"`
	SeqOffset     []int64   `json:"seq_offset,omitempty"`
	SACKRewritten *bool     `json:"sack_rewritten"`
	Directions    []dirJSON `json:"directions"`
	SYNDiff       *optDiff  `json:"syn_diff,omitempty"`
	SYNACKDiff    *optDiff  `json:"synack_diff,omitempty"`
	MissingSYNs   int       `json:"missing_syns,omitempty"`
	problems      int
	order         int
}

type hopsJSON struct {
	Mode int `json:"mode"`
	Min  int `json:"min"`
	Max  int `json:"max"`
}

type dirJSON struct {
	From               string           `json:"from"`
	Hops               *hopsJSON        `json:"hops,omitempty"`
	DSCPMap            map[string]int64 `json:"dscp_map,omitempty"`
	ECNMap             map[string]int64 `json:"ecn_map,omitempty"`
	IPIDRewritten      bool             `json:"ipid_rewritten,omitempty"`
	SentBytes          *uint64          `json:"sent_bytes,omitempty"`
	ArrivedBytes       *uint64          `json:"arrived_bytes,omitempty"`
	LostBytes          *uint64          `json:"lost_bytes,omitempty"`
	SenderRetransBytes *uint64          `json:"sender_retrans_bytes,omitempty"`
	SpuriousBytes      *uint64          `json:"spurious_bytes,omitempty"`
	ReceiverMissed     uint64           `json:"receiver_capture_missed_bytes,omitempty"`
	SenderMissed       uint64           `json:"sender_capture_missed_bytes,omitempty"`
	SenderIncomplete   bool             `json:"sender_capture_incomplete,omitempty"`
	CoverageLossy      bool             `json:"coverage_lossy,omitempty"`
	UDP                *udpJSON         `json:"udp,omitempty"`
}

type udpJSON struct {
	Matched      int64    `json:"matched"`
	Sent         int64    `json:"sent"`
	Lost         int64    `json:"lost"`
	ReceiverOnly int64    `json:"receiver_only"`
	Duplicates   int64    `json:"duplicates"`
	Reordered    int64    `json:"reordered"`
	OWDMs        *owdJSON `json:"owd_ms,omitempty"`
	GSO          bool     `json:"gso,omitempty"`
}

type owdJSON struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	Max float64 `json:"max"`
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

func (r *report) detail() *detailJSON {
	d := &detailJSON{OverlapS: round1(r.cov.overlap().Seconds()), Matched: []matchJSON{},
		UnmatchedLocal: r.unmatched[0], UnmatchedPeer: r.unmatched[1], UnmatchedTotal: r.unmTotal,
		Bounded: r.a.sides[0].bounded || r.a.sides[1].bounded}
	if d.UnmatchedLocal == nil {
		d.UnmatchedLocal = []unmatchedJSON{}
	}
	if d.UnmatchedPeer == nil {
		d.UnmatchedPeer = []unmatchedJSON{}
	}
	if r.cov.known {
		v := round1(float64(r.cov.off) / 1e6)
		d.ClockOffsetMs, d.ClockOneWay = &v, r.cov.oneWay
	}
	if r.cov.haveRTT {
		v := round1(float64(r.cov.minRTT) / 1e6)
		d.MinRTTMs = &v
	}
	for _, s := range r.a.sides {
		for _, fs := range s.list {
			if fs.ctlOver > 0 || fs.udpOver > 0 {
				d.Bounded = true
			}
		}
	}
	for i, m := range r.ms {
		d.Matched = append(d.Matched, r.matchDetail(m, i))
	}
	d.MatchedTotal = len(d.Matched)
	slices.SortStableFunc(d.Matched, func(a, b matchJSON) int {
		if a.problems != b.problems {
			return b.problems - a.problems
		}
		return a.order - b.order
	})
	if len(d.Matched) > maxMatchedDetail {
		d.Matched = d.Matched[:maxMatchedDetail]
	}
	return d
}

func (r *report) matchDetail(m *match, order int) matchJSON {
	j := matchJSON{LocalFlow: m.l.f.ID, PeerFlow: m.p.f.ID, Proto: protoName(m.l.f.Proto), Match: m.how, Strong: m.strong,
		SYNDiff: m.synDiff, SYNACKDiff: m.synackDiff, MissingSYNs: m.missingSYNs, order: order, Directions: []dirJSON{}}
	if ex := r.lenv.Excluded(m.l.f); ex != "" {
		j.Excluded = ex
	}
	pc, ps := m.peerEnds()
	if pc != m.l.f.Client {
		j.NAT = &natJSON{Local: m.l.f.Client.String(), Peer: pc.String()}
	}
	if ps != m.l.f.Server {
		j.ServerNAT = &natJSON{Local: m.l.f.Server.String(), Peer: ps.String()}
	}
	if m.off != [2]uint32{} {
		j.SeqOffset = []int64{int64(int32(m.off[0])), int64(int32(m.off[1]))}
	}
	j.SACKRewritten = m.sackRewritten()
	if j.SACKRewritten != nil && !*j.SACKRewritten {
		j.problems += 2
	}
	if m.synDiff != nil || m.synackDiff != nil || m.missingSYNs > 0 {
		j.problems++
	}
	for d := range 2 {
		a := &m.dirs[d]
		if a.events == 0 && a.tcp == nil && a.udp == nil && len(a.hops) == 0 {
			continue
		}
		from, _ := endpoints(m, d)
		dj := dirJSON{From: r.lenv.Endpoint(from)}
		if len(a.hops) > 0 {
			h := &hopsJSON{Min: math.MaxInt, Max: math.MinInt}
			h.Mode, _ = modeInt(a.hops)
			for k := range a.hops {
				h.Min, h.Max = min(h.Min, k), max(h.Max, k)
			}
			dj.Hops = h
		}
		if len(a.dscp) > 0 {
			dj.DSCPMap = map[string]int64{}
			for k, n := range a.dscp {
				dj.DSCPMap[fmt.Sprintf("%d>%d", k[0], k[1])] = n
				if k[0] != k[1] {
					j.problems++
				}
			}
		}
		if len(a.ecn) > 0 {
			dj.ECNMap = map[string]int64{}
			for k, n := range a.ecn {
				dj.ECNMap[ecnKeys[k[0]]+">"+ecnKeys[k[1]]] = n
			}
		}
		if n := a.ipidSame + a.ipidDiff; n > 0 && float64(a.ipidDiff) >= ipidRewrittenShare*float64(n) {
			dj.IPIDRewritten = true
		}
		if t := a.tcp; t != nil {
			dj.SentBytes, dj.ArrivedBytes, dj.LostBytes = &t.sent, &t.arrived, &t.lost
			dj.SenderRetransBytes, dj.SpuriousBytes = &t.senderRetrans, &t.spurious
			dj.ReceiverMissed, dj.SenderMissed, dj.SenderIncomplete, dj.CoverageLossy = t.receiverMissed, t.senderMissed, t.senderIncomplete, t.lossy
			if t.lost > 0 {
				j.problems++
			}
		}
		if u := a.udp; u != nil {
			uj := &udpJSON{Matched: u.matched, Sent: u.sent, Lost: u.lost, ReceiverOnly: u.receiverOnly,
				Duplicates: u.duplicates, Reordered: u.reordered, GSO: u.gso}
			if u.owd.N() > 0 {
				lo := u.owd.Min()
				uj.OWDMs = &owdJSON{P50: round1(u.owd.Quantile(0.5) - lo), P95: round1(u.owd.Quantile(0.95) - lo), Max: round1(u.owd.Max() - lo)}
			}
			dj.UDP = uj
			if u.lost > 0 {
				j.problems++
			}
		}
		j.Directions = append(j.Directions, dj)
	}
	return j
}

// Package udpseq analyzes measurement sequence numbers for UDP delivery statistics.
package udpseq

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Name is the analyzer's name in reports.
const Name = "udp-seq"

// Factory makes the analyzer for the registry.
var Factory = analyze.Factory{Name: Name, New: func() analyze.Analyzer { return New() }}

// Finding kinds.
const (
	KindUpstreamLoss  = "udp-upstream-loss"
	KindSentGaps      = "udp-sent-gaps"
	KindReordered     = "udp-reordered"
	KindDuplicated    = "udp-duplicated"
	KindQueueing      = "udp-queueing"
	KindHostSendDelay = "udp-host-send-delay"
)

const (
	// dataFlags is the flags word of a stamped test datagram.
	dataFlags = common.FlagUDPTimestamp | common.FlagUDPChecksum
	// minStream: fewer datagrams than this are a handshake or a probe, too
	// few for a loss or delay figure.
	minStream = 20
	// maxSeqSpan bounds the sequence numbers one stream may span: beyond
	// it is either a stream longer than any test sends or not netsplain's.
	maxSeqSpan = 1 << 24
	// A sequence number below restartBelow after the stream reached
	// restartAfter starts a new stream on the same socket (the next leg
	// or the next per-DSCP run stamps from 0 again).
	restartBelow = 16
	restartAfter = 1024
	// startSlack: a stream whose first datagram came this long after the
	// capture started began while the capture ran, so datagrams before
	// its first were lost; netsplain stamps from 0.
	startSlack = time.Second
	// Loss thresholds as a share of datagrams sent: UDP has no recovery,
	// so 0.1% is already audible in real-time media, 1% degrades it and 5%
	// breaks it.
	lossInfo     = 0.001
	lossWarning  = 0.01
	lossCritical = 0.05
	// Reordering thresholds as a share of datagrams received: below 0.5%
	// a jitter buffer absorbs it, beyond 5% the path reorders routinely.
	reorderInfo    = 0.005
	reorderWarning = 0.05
	// Queueing thresholds on the 95th percentile delay above the fastest
	// datagram: 20 ms is a queue building, 100 ms is bufferbloat a call
	// or a game notices.
	queueInfo    = 20 * time.Millisecond
	queueWarning = 100 * time.Millisecond
	// sendDelayInfo: this host holding datagrams 5 ms before the capture
	// point means a full socket buffer or qdisc, not scheduling noise.
	sendDelayInfo = 5 * time.Millisecond
	// maxFindingFlows is how many flow ids a finding lists.
	maxFindingFlows = 10
)

// Analyzer is the udp-seq analyzer.
type Analyzer struct {
	dirs map[dirKey]*dirStreams
}

// New returns an analyzer for one capture.
func New() *Analyzer { return &Analyzer{dirs: make(map[dirKey]*dirStreams)} }

// Name implements analyze.Analyzer.
func (a *Analyzer) Name() string { return Name }

type dirKey struct {
	f *analyze.Flow
	d int
}

// dirStreams are the stream instances one direction of a flow carried, in
// order. One too short to judge is dropped when the next begins, so a flow
// that keeps restarting does not pile them up; short and started count them.
type dirStreams struct {
	gens           []*stream
	started, short int
}

// stream is one stamped stream: its sequence numbers seen, duplicates,
// reordering and delays.
type stream struct {
	// instance numbers the direction's streams from 1.
	instance                int
	first                   time.Time
	min, max                uint32
	seen                    seqSet
	unique, dups, reordered int64
	maxDisp                 uint32
	delay                   analyze.Samples // ms
	// bound is the sender's count from a control packet or End record.
	bound   uint32
	boundBy string
	lossy   bool
}

// Observe implements analyze.Analyzer.
func (a *Analyzer) Observe(p *analyze.Packet) {
	if p.UDP == nil || p.Flow == nil || len(p.Payload) < 8 {
		return
	}
	pl := p.Payload
	flags := binary.BigEndian.Uint32(pl[4:8])
	key := dirKey{f: p.Flow, d: p.Flow.Dir(p.FromClient)}
	switch {
	case flags == dataFlags && len(pl) >= 16 && p.PayloadLen >= common.UDPDataHeaderLen:
		sent := time.Unix(0, int64(binary.BigEndian.Uint64(pl[8:16])))
		a.data(key, binary.BigEndian.Uint32(pl[0:4]), p.Timestamp, sent)
	case flags == common.FlagUDPControl && p.PayloadLen == common.UDPControlPacketLen:
		a.bound(key, binary.BigEndian.Uint32(pl[0:4]), "control")
	case p.PayloadLen == common.UDPDownloadEndLen && len(pl) >= common.UDPDownloadEndLen:
		if end, ok := common.ParseUDPDownloadEnd(pl[:common.UDPDownloadEndLen]); ok {
			a.bound(key, end.PacketsSent, "end-record")
		}
	}
}

func (a *Analyzer) data(key dirKey, seq uint32, ts, sent time.Time) {
	ds := a.dirs[key]
	if ds == nil {
		ds = &dirStreams{}
		a.dirs[key] = ds
	}
	var cur *stream
	if n := len(ds.gens); n > 0 {
		cur = ds.gens[n-1]
	}
	if cur == nil || (seq < restartBelow && cur.max >= restartAfter) {
		if cur != nil && cur.tooShort() {
			ds.gens = ds.gens[:len(ds.gens)-1]
			ds.short++
		}
		ds.started++
		cur = &stream{instance: ds.started, first: ts, min: seq, max: seq, seen: seqSet{}}
		ds.gens = append(ds.gens, cur)
	}
	cur.add(seq, ts, sent)
}

// bound records the sender's own count for the direction's current
// stream. A count for a stream the capture saw nothing of is not a stream.
func (a *Analyzer) bound(key dirKey, n uint32, by string) {
	ds := a.dirs[key]
	if ds == nil || len(ds.gens) == 0 {
		return
	}
	s := ds.gens[len(ds.gens)-1]
	if n >= s.bound {
		s.bound, s.boundBy = n, by
	}
}

// tooShort reports whether the stream has too few datagrams to judge.
func (s *stream) tooShort() bool { return s.unique+s.dups < minStream }

func (s *stream) add(seq uint32, ts, sent time.Time) {
	lo, hi := min(s.min, seq), max(s.max, seq)
	if hi-lo >= maxSeqSpan {
		s.lossy = true
		return
	}
	if !s.seen.add(seq) {
		s.dups++
		return
	}
	s.unique++
	if seq < s.max {
		s.reordered++
		s.maxDisp = max(s.maxDisp, s.max-seq)
	}
	s.min, s.max = lo, hi
	s.delay.Add(float64(ts.Sub(sent)) / float64(time.Millisecond))
}

// seqSet is a bitmap of sequence numbers that holds only the words with a
// bit set, by sequence number / 64. Its size follows the datagrams seen,
// not the numbers in them, which anyone can forge.
type seqSet map[uint32]uint64

// add marks seq and reports whether it was new.
func (s seqSet) add(seq uint32) bool {
	word, bit := s[seq/64], uint64(1)<<(seq%64)
	if word&bit != 0 {
		return false
	}
	s[seq/64] = word | bit
	return true
}

// Detail is the analyzer's JSON detail.
type Detail struct {
	Streams []StreamDetail `json:"streams"`
	// Short counts streams of fewer than minStream datagrams, not judged.
	Short    int            `json:"short_streams,omitempty"`
	Excluded map[string]int `json:"excluded,omitempty"`
}

// StreamDetail is one stream.
type StreamDetail struct {
	Flow string `json:"flow"`
	// Instance numbers the streams of one flow direction from 1 when the
	// sequence restarted.
	Instance        int    `json:"instance,omitempty"`
	Label           string `json:"label,omitempty"`
	From            string `json:"from"`
	Sender          string `json:"sender"`
	Excluded        string `json:"excluded,omitempty"`
	FirstSeq        uint32 `json:"first_seq"`
	LastSeq         uint32 `json:"last_seq"`
	Expected        int64  `json:"expected"`
	Received        int64  `json:"received"`
	Missing         int64  `json:"missing"`
	Duplicates      int64  `json:"duplicates"`
	Reordered       int64  `json:"reordered"`
	MaxDisplacement uint32 `json:"max_displacement"`
	// BoundedBy says what the expected range's end comes from: the highest
	// sequence number seen ("seq"), the client's control packet
	// ("control") or the server's End record ("end-record").
	BoundedBy string      `json:"bounded_by"`
	DelayMs   DelayDetail `json:"delay_ms"`
	Lossy     bool        `json:"lossy,omitempty"`
}

// DelayDetail are capture time minus send stamp quantiles, relative to the
// stream's smallest (so clock offset cancels). Base is that smallest raw
// value, which includes the clock offset between the sender and the
// capture, so it is not comparable with the others.
type DelayDetail struct {
	Base float64 `json:"base"`
	P50  float64 `json:"p50"`
	P95  float64 `json:"p95"`
	P99  float64 `json:"p99"`
	Max  float64 `json:"max"`
}

// groupKey is what one finding covers.
type groupKey struct {
	kind       string
	remote     netip.Addr
	port       uint16
	sender     analyze.Locality
	fromClient bool
}

type group struct {
	key                             groupKey
	flow                            *analyze.Flow
	expected, missing, unique, dups int64
	reordered                       int64
	maxDisp                         uint32
	p95, maxDelay                   float64
	bounded, unbounded              int
	affected                        []affected
}

type affected struct {
	f      *analyze.Flow
	amount float64
}

// Finish implements analyze.Analyzer.
func (a *Analyzer) Finish(env *analyze.Env) analyze.Result {
	det := Detail{Streams: []StreamDetail{}, Excluded: map[string]int{}}
	byKey := map[groupKey]*group{}
	var groups []*group
	get := func(k groupKey, f *analyze.Flow) *group {
		if g := byKey[k]; g != nil {
			return g
		}
		g := &group{key: k, flow: f}
		byKey[k] = g
		groups = append(groups, g)
		return g
	}
	var streams, received int64

	for _, f := range env.Flows() {
		if f.Proto != 17 {
			continue
		}
		excl := env.Excluded(f)
		for d := range 2 {
			ds := a.dirs[dirKey{f: f, d: d}]
			if ds == nil {
				continue
			}
			fromClient := d == 0
			sender := env.SenderLocality(f, fromClient)
			det.Short += ds.short
			for _, s := range ds.gens {
				if s.tooShort() {
					det.Short++
					continue
				}
				sd := streamDetail(env, f, s, ds.started, fromClient, sender, excl)
				det.Streams = append(det.Streams, sd)
				if excl != "" {
					det.Excluded[excl]++
					continue
				}
				streams++
				received += sd.Received
				r := env.Remote(f)
				key := func(kind string) groupKey {
					return groupKey{kind: kind, remote: r.Addr(), port: f.Server.Port(), sender: sender, fromClient: fromClient}
				}
				add := func(kind string, amount float64) {
					g := get(key(kind), f)
					g.expected += sd.Expected
					g.missing += sd.Missing
					g.unique += sd.Received
					g.dups += sd.Duplicates
					g.reordered += sd.Reordered
					g.maxDisp = max(g.maxDisp, sd.MaxDisplacement)
					g.p95 = max(g.p95, sd.DelayMs.P95)
					g.maxDelay = max(g.maxDelay, sd.DelayMs.Max)
					switch {
					case sd.BoundedBy == "seq":
						g.unbounded++

					default:
						g.bounded++
					}
					if amount > 0 {
						g.affected = append(g.affected, affected{f: f, amount: amount})
					}
				}
				switch sender {
				case analyze.LocalityLocal:
					add(KindSentGaps, float64(sd.Missing))
					add(KindHostSendDelay, sd.DelayMs.P95)
				default:
					add(KindUpstreamLoss, float64(sd.Missing))
					add(KindDuplicated, float64(sd.Duplicates))
					add(KindQueueing, sd.DelayMs.P95)
				}
				add(KindReordered, float64(sd.Reordered))
			}
		}
	}
	if len(det.Excluded) == 0 {
		det.Excluded = nil
	}

	var findings []common.PCAPFinding
	var lossParts []string
	for _, g := range groups {
		if fd, ok := g.finding(env); ok {
			findings = append(findings, fd)
		}
		if g.key.kind == KindUpstreamLoss && g.expected > 0 {
			lossParts = append(lossParts, fmt.Sprintf("%s missing from %s", fmtPct(ratio(g.missing, g.expected)), groupNames(env, g).sender))
		}
	}
	summary := "no netsplain UDP test streams"
	if streams > 0 {
		summary = fmt.Sprintf("%s, %d datagrams received", plural(int64(streams), "UDP test stream"), received)
		if len(lossParts) > 0 {
			summary += "; " + strings.Join(lossParts, ", ")
		}
	}
	if n := len(det.Streams) - int(streams); n > 0 {
		summary += fmt.Sprintf("; %d excluded (investigations)", n)
	}
	return analyze.Result{Summary: summary, Findings: findings, Detail: det}
}

// streamDetail judges one stream: the range of sequence numbers the sender
// is known to have sent, and how many of them arrived. started is how many
// streams the flow direction carried.
func streamDetail(env *analyze.Env, f *analyze.Flow, s *stream, started int, fromClient bool, sender analyze.Locality, excl string) StreamDetail {
	lo, hi := s.min, s.max
	if lo > 0 && (s.instance > 1 || s.first.Sub(env.First) >= startSlack) {
		lo = 0
	}
	by := "seq"
	if s.bound > 0 {
		by = s.boundBy
		if s.bound-1 > hi {
			hi = s.bound - 1
		}
	}
	expected := int64(hi-lo) + 1
	sd := StreamDetail{
		Flow: f.ID, Label: f.Label, From: "client", Sender: sender.String(), Excluded: excl,
		FirstSeq: lo, LastSeq: hi, Expected: expected, Received: s.unique,
		Missing: max(0, expected-s.unique), Duplicates: s.dups, Reordered: s.reordered,
		MaxDisplacement: s.maxDisp, BoundedBy: by, Lossy: s.lossy,
	}
	if !fromClient {
		sd.From = "server"
	}
	if started > 1 {
		sd.Instance = s.instance
	}
	if s.delay.N() > 0 {
		m := s.delay.Min()
		sd.DelayMs = DelayDetail{
			Base: round(m),
			P50:  round(s.delay.Quantile(0.5) - m),
			P95:  round(s.delay.Quantile(0.95) - m),
			P99:  round(s.delay.Quantile(0.99) - m),
			Max:  round(s.delay.Max() - m),
		}
	}
	return sd
}

// names of a group's ends, as in findings.
type names struct {
	sender, receiver, peer string
	unknown                bool
}

func groupNames(env *analyze.Env, g *group) names {
	f := g.flow
	client, server := f.Client.Addr().String(), f.Server.String()
	if env.Locality(f.Client.Addr()) == analyze.LocalityLocal {
		client = "this host"
	}
	if env.Locality(f.Server.Addr()) == analyze.LocalityLocal {
		server = "this host"
	}
	n := names{sender: client, receiver: server, unknown: g.key.sender == analyze.LocalityUnknown}
	if !g.key.fromClient {
		n.sender, n.receiver = server, client
	}
	switch r := env.Remote(f); {
	case r == f.Server:
		n.peer = env.Endpoint(r)

	default:
		n.peer = r.Addr().String()
	}
	return n
}

func (g *group) finding(env *analyze.Env) (common.PCAPFinding, bool) {
	if len(g.affected) == 0 {
		return common.PCAPFinding{}, false
	}
	n := groupNames(env, g)
	fd := common.PCAPFinding{Kind: g.key.kind, Peer: n.peer}
	var sev common.Severity
	switch g.key.kind {
	case KindUpstreamLoss:
		pct := ratio(g.missing, g.expected)
		switch {
		case pct >= lossCritical:
			sev = common.SeverityCritical
		case pct >= lossWarning:
			sev = common.SeverityWarning
		case pct >= lossInfo:
			sev = common.SeverityInfo
		}
		switch {
		case n.unknown:
			fd.Summary = fmt.Sprintf("%s of the UDP datagrams %s > %s (%d of %d) did not pass the capture point: they were lost before it, on the path or in the sending host.",
				fmtPct(pct), n.sender, n.receiver, g.missing, g.expected)

		default:
			fd.Summary = fmt.Sprintf("%s of the UDP datagrams %s sent to this host (%d of %d) never reached it: lost on the path or at %s; datagrams this host dropped after capturing them (a full socket buffer) count as received here, so if the test result reports more loss, the rest was dropped inside this host.",
				fmtPct(pct), n.peer, g.missing, g.expected, n.peer)
		}
		fd.Evidence = append(fd.Evidence, boundEvidence(g, n.sender))
		fd.FixHint = fmt.Sprintf("Capture at %s too (--analyze-pcap-peer) to see which hop dropped them; loss that grows with the rate points to a policer or a full queue", n.peer)
		fd.Counts = map[string]int64{"missing": g.missing, "expected": g.expected}

	case KindSentGaps:
		sev = common.SeverityInfo
		fd.Summary = fmt.Sprintf("%d datagrams this host stamped for %s are missing from the capture: the capture missed them, or they were dropped before the wire (--impair, a full send queue).", g.missing, n.peer)
		fd.Evidence = append(fd.Evidence, boundEvidence(g, n.sender))
		fd.Counts = map[string]int64{"missing": g.missing, "expected": g.expected}

	case KindReordered:
		pct := ratio(g.reordered, g.unique)
		switch {
		case pct >= reorderWarning:
			sev = common.SeverityWarning
		case pct >= reorderInfo:
			sev = common.SeverityInfo
		}
		up := fmt.Sprintf("up to %s", plural(int64(g.maxDisp), "position"))
		switch {
		case g.key.sender == analyze.LocalityLocal:
			fd.Summary = fmt.Sprintf("%s of this host's datagrams to %s left this host out of order (%s).", fmtPct(pct), n.peer, up)
		default:
			fd.Summary = fmt.Sprintf("%s of %s datagrams to %s arrived out of order (%s).", fmtPct(pct), possessive(n.sender), n.receiver, up)
		}
		fd.Counts = map[string]int64{"reordered": g.reordered, "received": g.unique, "max_displacement": int64(g.maxDisp)}

	case KindDuplicated:
		sev = common.SeverityInfo
		fd.Summary = fmt.Sprintf("%s from %s arrived twice: the path duplicates packets.", plural(g.dups, "datagram"), n.sender)
		fd.Counts = map[string]int64{"duplicates": g.dups}

	case KindQueueing:
		p95 := time.Duration(g.p95 * float64(time.Millisecond))
		switch {
		case p95 >= queueWarning:
			sev = common.SeverityWarning
		case p95 >= queueInfo:
			sev = common.SeverityInfo
		}
		to := "this host"
		if n.unknown {
			to = n.receiver
		}
		fd.Summary = fmt.Sprintf("Datagrams from %s took up to %.0f ms (95th percentile %.0f ms) longer than the flow's fastest: a queue between the sender's application and %s (the sender's socket buffer or qdisc, or the path) fills under load.",
			n.sender, g.maxDelay, g.p95, to)
		fd.Evidence = append(fd.Evidence,
			fmt.Sprintf("delays are this capture's time minus %s send stamp; only differences from the stream's fastest datagram are used, so the two clocks' offset cancels", possessive(n.sender)),
			"the sender stamps a datagram before its own socket buffer and qdisc, so one capture cannot separate the sender's queueing from the path's")
		fd.FixHint = fmt.Sprintf("Add %s capture (--analyze-pcap-peer) to separate its own send delay from the path's; for a queue on the path, enable smart queue management (fq_codel or cake) with a shaper just below the link rate on the bottleneck", possessive(n.sender))
		fd.Counts = map[string]int64{"p95_ms": int64(math.Round(g.p95)), "max_ms": int64(math.Round(g.maxDelay))}

	case KindHostSendDelay:
		if time.Duration(g.p95*float64(time.Millisecond)) >= sendDelayInfo {
			sev = common.SeverityInfo
		}
		fd.Summary = fmt.Sprintf("This host held datagrams for %s up to %.0f ms (95th percentile %.0f ms) between stamping and the capture point (socket send buffer or qdisc).", n.peer, g.maxDelay, g.p95)
		fd.Counts = map[string]int64{"p95_ms": int64(math.Round(g.p95)), "max_ms": int64(math.Round(g.maxDelay))}
	}
	if sev == "" {
		return fd, false
	}
	fd.Severity = sev
	if n.unknown {
		fd.Evidence = append(fd.Evidence, analyze.UnknownSideEvidence)
	}
	af := g.affectedFlows()
	for _, a := range af[:min(len(af), maxFindingFlows)] {
		fd.Flows = append(fd.Flows, a.f.ID)
	}
	if l := commonLabel(af); l != "" {
		fd.Summary = withLabel(fd.Summary, l)
	}
	fd.Counts["streams"] = int64(len(af))
	return fd, true
}

// boundEvidence says how the expected count was found.
func boundEvidence(g *group, sender string) string {
	if g.unbounded == 0 {
		return fmt.Sprintf("the expected count comes from %s own count (its control packet or End record), so datagrams lost at the end are included", possessive(sender))
	}
	return "datagrams lost after the last one captured are not counted (no control packet or End record was captured)"
}

// affectedFlows are the group's affected flows, each once, most affected
// first.
func (g *group) affectedFlows() []affected {
	by := map[*analyze.Flow]int{}
	var out []affected
	for _, a := range g.affected {
		if i, ok := by[a.f]; ok {
			out[i].amount += a.amount
			continue
		}
		by[a.f] = len(out)
		out = append(out, a)
	}
	slices.SortStableFunc(out, func(x, y affected) int {
		switch {
		case x.amount > y.amount:
			return -1
		case x.amount < y.amount:
			return 1
		}
		return 0
	})
	return out
}

func commonLabel(af []affected) string {
	if len(af) == 0 {
		return ""
	}
	l := af[0].f.Label
	for _, a := range af[1:] {
		if a.f.Label != l {
			return ""
		}
	}
	return l
}

// withLabel puts " (<label>)" before the summary's first clause break, or
// before its final period.
func withLabel(s, label string) string {
	if i := strings.Index(s, ": "); i >= 0 {
		return s[:i] + " (" + label + ")" + s[i:]
	}
	if strings.HasSuffix(s, ".") {
		return s[:len(s)-1] + " (" + label + ")."
	}
	return s + " (" + label + ")"
}

func ratio(a, b int64) float64 {
	if b <= 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// fmtPct formats a share as a percentage, as every analyzer does.
func fmtPct(share float64) string { return analyze.FormatPercent(share) }

// plural is "1 position" or "3 positions".
func plural(n int64, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func possessive(s string) string {
	if s == "this host" {
		return "this host's"
	}
	return s + "'s"
}

func round(v float64) float64 {
	if v < 0 {
		return -round(-v)
	}
	return float64(int64(v*100+0.5)) / 100
}

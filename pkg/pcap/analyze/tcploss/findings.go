package tcploss

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Finding kinds.
const (
	KindRetransmissions = "tcp-retransmissions"
	KindRTOStalls       = "tcp-rto-stalls"
	KindUpstreamLoss    = "tcp-upstream-loss"
	KindReordering      = "tcp-reordering"
	KindSpurious        = "tcp-spurious-retransmissions"
	KindZeroWindow      = "tcp-zero-window"
	KindWindowLimited   = "tcp-window-limited"
	KindCaptureGaps     = "tcp-capture-gaps"
	KindDroppedHere     = "tcp-dropped-after-capture"
	KindResetInjected   = "tcp-reset-injected"
	KindReset           = "tcp-reset"
)

const (
	// Loss thresholds, as a share of the bytes sent: below 0.1% TCP
	// recovers without a visible cost, 1% already caps a Reno/CUBIC flow
	// well below a gigabit at internet RTTs, and 5% makes it crawl.
	lossInfo     = 0.001
	lossWarning  = 0.01
	lossCritical = 0.05
	// rtoStallCritical: two seconds of timer waits in one capture is a
	// user-visible hang, not a hiccup.
	rtoStallCritical = 2 * time.Second
	// Reordering thresholds, as a share of data segments (MSS-sized, since
	// segmentation offload and GRO put several in one captured packet):
	// occasional reordering is harmless, 1% means a path that reorders
	// routinely.
	reorderInfo    = 0.001
	reorderWarning = 0.01
	// spuriousShare and spuriousSegments: D-SACKs for a tenth of the
	// retransmissions, and at least ten segments' worth, is a pattern
	// rather than one late ACK.
	spuriousShare    = 0.10
	spuriousSegments = 10
	// dupArrivalInfo/Warning: duplicate arrivals (and bytes this host
	// dropped after the capture point) as a share of the bytes received,
	// and D-SACKed retransmissions as a share of the bytes sent.
	dupArrivalInfo    = 0.001
	dupArrivalWarning = 0.01
	// zeroWindowWarning: a receiver closed for 100 ms or more has stalled
	// the sender for several RTTs.
	zeroWindowWarning = 100 * time.Millisecond
	// windowLimitedShare: a sender held back by the receive window a fifth
	// of its active time is losing throughput to the receiver's buffer.
	windowLimitedShare = 0.20
	// windowLimitedMinActive keeps short connections, whose first flights
	// fill any window, out of the window-limited finding.
	windowLimitedMinActive = 500 * time.Millisecond
	// captureGapWarning: missing more than 1% of the bytes makes the loss
	// figures unreliable, not just lower bounds.
	captureGapWarning = 0.01
	// Reset injection: a RST whose TTL is at least injectedTTLDelta away
	// from the claimed sender's modal TTL, judged over at least
	// injectedMinPackets other packets that all stay within ±1 of it.
	injectedTTLDelta   = 2
	injectedMinPackets = 5
	// maxDetailFlows bounds the per-flow detail.
	maxDetailFlows = 256
	// maxFindingFlows is how many flow ids a finding lists.
	maxFindingFlows = 10
)

// Detail is the analyzer's JSON detail.
type Detail struct {
	Flows        []FlowDetail   `json:"flows"`
	FlowsOmitted int            `json:"flows_omitted"`
	Excluded     map[string]int `json:"excluded"`
	Totals       Totals         `json:"totals"`
}

// FlowDetail is one connection.
type FlowDetail struct {
	ID         string  `json:"id"`
	Label      string  `json:"label,omitempty"`
	Client     string  `json:"client"`
	Server     string  `json:"server"`
	Handshake  bool    `json:"handshake"`
	RTTMs      float64 `json:"rtt_ms"`
	RTTSource  string  `json:"rtt_source"`
	MSS        int     `json:"mss"`
	MSSAssumed bool    `json:"mss_assumed,omitempty"`
	// SegmentBytes is a full segment's payload (the MSS less the timestamp
	// option), the unit of retrans_mss_segments_est.
	SegmentBytes int               `json:"segment_bytes"`
	WScaleKnown  bool              `json:"wscale_known"`
	Trial        bool              `json:"trial,omitempty"`
	Excluded     string            `json:"excluded,omitempty"`
	Directions   []DirectionDetail `json:"directions"`
	Resets       []ResetDetail     `json:"resets,omitempty"`
}

// DirectionDetail is one direction of a connection.
type DirectionDetail struct {
	From                   string  `json:"from"`
	Sender                 string  `json:"sender"`
	DataPackets            int64   `json:"data_packets"`
	DataBytes              int64   `json:"data_bytes"`
	RetransPackets         int64   `json:"retrans_packets"`
	RetransBytes           int64   `json:"retrans_bytes"`
	RetransMSSSegmentsEst  int64   `json:"retrans_mss_segments_est"`
	FastRetrans            int64   `json:"fast_retrans"`
	RTORetrans             int64   `json:"rto_retrans"`
	RTOEvents              int64   `json:"rto_events"`
	ProbeRetrans           int64   `json:"probe_retrans"`
	RTOStallMs             float64 `json:"rto_stall_ms"`
	DSACKBytes             int64   `json:"dsack_bytes"`
	SpuriousAtSendBytes    int64   `json:"spurious_at_send_bytes"`
	DuplicateBytesReceived int64   `json:"duplicate_bytes_received"`
	// DroppedAfterCaptureBytes are duplicates whose first copy this host
	// did not keep: its ACKs skipped them and acknowledged the copy
	// without a D-SACK.
	DroppedAfterCaptureBytes int64 `json:"dropped_after_capture_bytes,omitempty"`
	Holes                    int64 `json:"holes"`
	HoleBytes                int64 `json:"hole_bytes"`
	HolesDropped             int64 `json:"holes_dropped,omitempty"`
	FilledReordered          int64 `json:"filled_reordered"`
	FilledLateBytes          int64 `json:"filled_late_bytes"`
	CaptureMissedBytes       int64 `json:"capture_missed_bytes"`
	UnfilledBytes            int64 `json:"unfilled_bytes"`
	DupACKRuns               int64 `json:"dupack_runs"`
	MaxDupACKRun             int   `json:"max_dupack_run"`
	SACKAcks                 int64 `json:"sack_acks"`
	// SACKBlocksInvalid are SACK blocks outside the data the direction
	// carried; when they are most of them, D-SACK is not used.
	SACKBlocksInvalid     int64   `json:"sack_blocks_invalid,omitempty"`
	ZeroWindowEvents      int64   `json:"zero_window_events"`
	ZeroWindowMs          float64 `json:"zero_window_ms"`
	WindowLimitedMs       float64 `json:"window_limited_ms"`
	WindowLimitedPct      float64 `json:"window_limited_pct"`
	TFOSYNDataResentBytes int64   `json:"tfo_syn_data_resent_bytes"`
	FIN                   bool    `json:"fin"`
}

// ResetDetail is one RST after the handshake.
type ResetDetail struct {
	From        string `json:"from"`
	Phase       string `json:"phase"`
	TTL         uint8  `json:"ttl"`
	ExpectedTTL uint8  `json:"expected_ttl,omitempty"`
	Injected    bool   `json:"injected"`
}

// Totals sum the connections that count (not excluded).
type Totals struct {
	Connections           int   `json:"connections"`
	DataBytes             int64 `json:"data_bytes"`
	LocalSentBytes        int64 `json:"local_sent_bytes"`
	LocalRetransBytes     int64 `json:"local_retrans_bytes"`
	RemoteSentBytes       int64 `json:"remote_sent_bytes"`
	LostUpstreamBytes     int64 `json:"lost_upstream_bytes"`
	RetransMSSSegmentsEst int64 `json:"retrans_mss_segments_est"`
	CaptureMissedBytes    int64 `json:"capture_missed_bytes"`
	Resets                int   `json:"resets"`
	InjectedResets        int   `json:"injected_resets"`
}

// stats is one direction's (or a group's) figures in Finish.
type stats struct {
	dataPkts, dataBytes    int64
	dataSegs               int64
	reorderSegs            int64
	retxBytes, retxSegs    int64
	fast, rto, probe       int64
	rtoEvents              int64
	rtoStall               time.Duration
	dsack, dupArrival      int64
	dropped, droppedGaps   int64
	sackBlocks, sackBad    int64
	sackForeign            int64
	reorderPkts            int64
	lateBytes, lateGaps    int64
	captureMissed, capGaps int64
	zeroEvents             int64
	zeroTotal              time.Duration
	winLimited, active     time.Duration
	maxRwnd                int64
	rttUnknownFills        bool
	mss                    int64
}

func (s *stats) add(o *stats) {
	s.dataPkts += o.dataPkts
	s.dataBytes += o.dataBytes
	s.dataSegs += o.dataSegs
	s.reorderSegs += o.reorderSegs
	s.retxBytes += o.retxBytes
	s.retxSegs += o.retxSegs
	s.fast += o.fast
	s.rto += o.rto
	s.probe += o.probe
	s.rtoEvents += o.rtoEvents
	s.rtoStall += o.rtoStall
	s.dsack += o.dsack
	s.dupArrival += o.dupArrival
	s.dropped += o.dropped
	s.droppedGaps += o.droppedGaps
	s.sackBlocks += o.sackBlocks
	s.sackBad += o.sackBad
	s.sackForeign += o.sackForeign
	s.reorderPkts += o.reorderPkts
	s.lateBytes += o.lateBytes
	s.lateGaps += o.lateGaps
	s.captureMissed += o.captureMissed
	s.capGaps += o.capGaps
	s.zeroEvents += o.zeroEvents
	s.zeroTotal += o.zeroTotal
	s.winLimited += o.winLimited
	s.active += o.active
	s.maxRwnd = max(s.maxRwnd, o.maxRwnd)
	s.rttUnknownFills = s.rttUnknownFills || o.rttUnknownFills
	s.mss = max(s.mss, o.mss)
}

// groupKey is what one finding covers: a kind, the remote endpoint's
// address and the server port, the sender's locality and the direction.
type groupKey struct {
	kind       string
	remote     netip.Addr
	port       uint16
	sender     analyze.Locality
	fromClient bool
}

// group gathers the flows of one finding. sum covers every flow of the
// group (so a percentage is of everything sent to that peer); affected are
// the flows that showed the problem, with how much of it.
type group struct {
	key      groupKey
	flow     *analyze.Flow // the first flow, for names
	total    int
	sum      stats
	affected []affected
	resets   []resetRef
}

type affected struct {
	f      *analyze.Flow
	amount float64
}

type resetRef struct {
	f        *analyze.Flow
	r        reset
	expected uint8
}

// groups keeps groups in the order they were first seen.
type groups struct {
	by    map[groupKey]*group
	order []*group
}

func (gs *groups) get(k groupKey, f *analyze.Flow) *group {
	if g := gs.by[k]; g != nil {
		return g
	}
	g := &group{key: k, flow: f}
	gs.by[k] = g
	gs.order = append(gs.order, g)
	return g
}

// Finish implements analyze.Analyzer.
func (a *Analyzer) Finish(env *analyze.Env) analyze.Result {
	gs := &groups{by: make(map[groupKey]*group)}
	detail := Detail{Excluded: map[string]int{}}
	type flowOut struct {
		d     FlowDetail
		f     *analyze.Flow
		bytes int64
	}
	var outs []flowOut
	var rtts []float64
	var localUnknownRetx, localUnknownData int64
	allLocal := true

	for _, f := range env.Flows() {
		st := a.flows[f]
		if f.Proto != 6 || st == nil {
			continue
		}
		excl := env.Excluded(f)
		fd := a.flowDetail(env, f, st, excl)
		outs = append(outs, flowOut{d: fd, f: f, bytes: st.dir[0].dataBytes + st.dir[1].dataBytes})
		if excl != "" {
			detail.Excluded[excl]++
			continue
		}
		t := &detail.Totals
		t.Connections++
		if rtt, src := st.rtt(); src != "unknown" {
			rtts = append(rtts, ms(rtt))
		}
		for d := range 2 {
			fromClient := d == 0
			s := dirStats(env, f, st, d)
			sender := env.SenderLocality(f, fromClient)
			t.DataBytes += s.dataBytes
			t.RetransMSSSegmentsEst += s.retxSegs
			t.CaptureMissedBytes += s.captureMissed
			switch sender {
			case analyze.LocalityLocal:
				t.LocalSentBytes += s.dataBytes
				t.LocalRetransBytes += s.retxBytes
			case analyze.LocalityRemote:
				t.RemoteSentBytes += s.dataBytes
				t.LostUpstreamBytes += s.lateBytes
			}
			if sender != analyze.LocalityRemote {
				localUnknownRetx += s.retxBytes
				localUnknownData += s.dataBytes
				if sender != analyze.LocalityLocal && s.dataBytes > 0 {
					allLocal = false
				}
			}
			addDirGroups(gs, env, f, st, fromClient, sender, &s)
		}
		for _, r := range fd.Resets {
			t.Resets++
			if r.Injected {
				t.InjectedResets++
			}
		}
		addResetGroups(gs, env, f, st)
	}

	var findings []common.PCAPFinding
	inFinding := map[*analyze.Flow]bool{}
	for _, g := range gs.order {
		fd, ok := g.finding(env)
		if !ok {
			continue
		}
		for _, af := range g.affected {
			inFinding[af.f] = true
		}
		findings = append(findings, fd)
	}

	sort.SliceStable(outs, func(i, j int) bool {
		fi, fj := inFinding[outs[i].f], inFinding[outs[j].f]
		if fi != fj {
			return fi
		}
		return outs[i].bytes > outs[j].bytes
	})
	if len(outs) > maxDetailFlows {
		detail.FlowsOmitted = len(outs) - maxDetailFlows
		outs = outs[:maxDetailFlows]
	}
	detail.Flows = make([]FlowDetail, 0, len(outs))
	for _, o := range outs {
		detail.Flows = append(detail.Flows, o.d)
	}

	return analyze.Result{
		Summary:  summary(&detail, rtts, localUnknownRetx, localUnknownData, allLocal),
		Findings: findings,
		Detail:   detail,
	}
}

// dirStats are direction d's figures, with locality applied: hole bytes
// the receiver acknowledged without the capture seeing them were missed by
// the capture when either end is this host, and are unexplained otherwise.
// A direction whose SACK blocks mostly lie outside its data has neither
// D-SACKs nor dropped bytes: they would be read from another sequence
// space.
func dirStats(env *analyze.Env, f *analyze.Flow, st *flowState, d int) stats {
	ds := &st.dir[d]
	mss := st.segSize(f)
	s := stats{
		dataPkts: ds.dataPkts, dataBytes: ds.dataBytes, dataSegs: ceilDiv(ds.dataBytes, int64(mss)),
		retxBytes: ds.retxBytes, retxSegs: ceilDiv(ds.retxBytes, int64(mss)),
		fast: ds.fast, rto: ds.rto, probe: ds.probe,
		rtoEvents: ds.rtoEvents, rtoStall: ds.rtoStall,
		dsack: ds.dsackBytes, dupArrival: ds.dupArrivalBytes - ds.droppedAfter,
		dropped: ds.droppedAfter, droppedGaps: ds.droppedAfterGaps,
		sackBlocks: ds.sackBlocks, sackBad: ds.sackInvalid,
		reorderPkts: ds.filledReorder, reorderSegs: ceilDiv(ds.filledReorderBytes, int64(mss)),
		lateBytes: ds.filledLateBytes, lateGaps: ds.lateGaps,
		zeroEvents: ds.zeroEvents, zeroTotal: ds.zeroTotal,
		winLimited: ds.winLimited, active: ds.active,
		maxRwnd:         ds.maxRwnd,
		rttUnknownFills: ds.rttUnknownFills,
		mss:             int64(mss),
	}
	if sackForeign(ds) {
		s.sackForeign = 1
		s.dsack, s.dropped, s.droppedGaps, s.dupArrival = 0, 0, 0, ds.dupArrivalBytes
	}
	if ds.zeroOpen && f.Last.After(ds.zeroSince) {
		s.zeroTotal += f.Last.Sub(ds.zeroSince)
	}
	if capturedHere(env, f) {
		s.captureMissed, s.capGaps = ds.ackedUnseen, ds.ackedUnseenGaps
	}
	return s
}

// sackForeign reports whether most of the receiver's SACK blocks lay
// outside the direction's data.
func sackForeign(ds *dirState) bool {
	return ds.sackBlocks > 0 && ratio(ds.sackInvalid, ds.sackBlocks) > sackForeignShare
}

// capturedHere reports whether one end of f is this host, so a byte
// acknowledged but never seen was missed by the capture.
func capturedHere(env *analyze.Env, f *analyze.Flow) bool {
	return env.Locality(f.Client.Addr()) == analyze.LocalityLocal || env.Locality(f.Server.Addr()) == analyze.LocalityLocal
}

// keyFor is the group key of a direction's finding of kind.
func keyFor(env *analyze.Env, f *analyze.Flow, kind string, sender analyze.Locality, fromClient bool) groupKey {
	r := env.Remote(f)
	return groupKey{kind: kind, remote: r.Addr(), port: f.Server.Port(), sender: sender, fromClient: fromClient}
}

// addDirGroups adds one direction to the groups of every kind that
// applies to its sender.
func addDirGroups(gs *groups, env *analyze.Env, f *analyze.Flow, st *flowState, fromClient bool, sender analyze.Locality, s *stats) {
	add := func(kind string, amount float64) {
		g := gs.get(keyFor(env, f, kind, sender, fromClient), f)
		g.total++
		g.sum.add(s)
		if amount > 0 {
			g.affected = append(g.affected, affected{f: f, amount: amount})
		}
	}
	local, remote := sender == analyze.LocalityLocal, sender == analyze.LocalityRemote
	if !remote {
		add(KindRetransmissions, float64(s.retxBytes))
		if st.scaleKnown() {
			add(KindWindowLimited, float64(s.winLimited))
		}
	}
	add(KindRTOStalls, float64(s.rtoStall))
	if remote {
		add(KindUpstreamLoss, float64(s.lateBytes))
	}
	if !local {
		add(KindReordering, float64(s.reorderSegs))
	}
	switch {
	case local:
		add(KindSpurious, float64(s.dsack))
	case remote:
		add(KindSpurious, float64(s.dupArrival))
		if env.Locality(addrOf(f, !fromClient)) == analyze.LocalityLocal {
			add(KindDroppedHere, float64(s.dropped))
		}
	}
	add(KindZeroWindow, float64(s.zeroEvents))
	add(KindCaptureGaps, float64(s.captureMissed))
}

// addResetGroups adds the connection's resets sent by a remote endpoint.
// RSTs this host sent are never findings: netsplain aborts its own
// bufferbloat load and trial connections on purpose. A TTL that gives an
// injected reset away does not depend on who captured, so with unknown
// locality resets are judged for injection too.
func addResetGroups(gs *groups, env *analyze.Env, f *analyze.Flow, st *flowState) {
	for _, r := range st.resets {
		from := f.Server.Addr()
		if r.fromClient {
			from = f.Client.Addr()
		}
		loc := env.Locality(from)
		if loc == analyze.LocalityLocal {
			continue
		}
		expected, injected := injectedTTL(&st.dir[f.Dir(r.fromClient)], r.ttl)
		var kind string
		switch {
		case injected:
			kind = KindResetInjected
		case loc == analyze.LocalityRemote && r.phase == "data":
			kind = KindReset
		default:
			continue
		}
		g := gs.get(keyFor(env, f, kind, loc, r.fromClient), f)
		g.resets = append(g.resets, resetRef{f: f, r: r, expected: expected})
		g.affected = append(g.affected, affected{f: f, amount: float64(f.Bytes[0] + f.Bytes[1])})
	}
}

// injectedTTL compares a RST's TTL with the claimed sender's other
// packets: their modal TTL, and whether the RST is far from it while they
// all agree.
func injectedTTL(ds *dirState, ttl uint8) (mode uint8, injected bool) {
	var total, best int64
	for t, n := range ds.ttls {
		total += n
		if n > best || (n == best && t > mode) {
			mode, best = t, n
		}
	}
	if total < injectedMinPackets {
		return mode, false
	}
	for t := range ds.ttls {
		if absDiff(t, mode) > 1 {
			return mode, false
		}
	}
	return mode, absDiff(ttl, mode) >= injectedTTLDelta
}

func absDiff(a, b uint8) int {
	if a > b {
		return int(a - b)
	}
	return int(b - a)
}

func (a *Analyzer) flowDetail(env *analyze.Env, f *analyze.Flow, st *flowState, excl string) FlowDetail {
	rtt, src := st.rtt()
	mss, assumed := st.mss(f)
	fd := FlowDetail{
		ID: f.ID, Label: f.Label, Client: f.Client.String(), Server: f.Server.String(),
		Handshake: st.synSeen && st.synAckSeen,
		RTTMs:     round(ms(rtt)), RTTSource: src,
		MSS: mss, MSSAssumed: assumed, SegmentBytes: st.segSize(f), WScaleKnown: st.scaleKnown(),
		Trial: f.Trial, Excluded: excl,
	}
	for d := range 2 {
		ds := &st.dir[d]
		s := dirStats(env, f, st, d)
		sender := env.SenderLocality(f, d == 0)
		dd := DirectionDetail{
			From: "client", Sender: sender.String(),
			DataPackets: ds.dataPkts, DataBytes: ds.dataBytes,
			RetransPackets: ds.retxPkts, RetransBytes: ds.retxBytes, RetransMSSSegmentsEst: s.retxSegs,
			FastRetrans: ds.fast, RTORetrans: ds.rto, RTOEvents: ds.rtoEvents, ProbeRetrans: ds.probe,
			RTOStallMs: round(ms(ds.rtoStall)), DSACKBytes: ds.dsackBytes, SpuriousAtSendBytes: ds.spuriousAtSend,
			Holes: ds.holesOpened, HoleBytes: ds.holeBytes, HolesDropped: ds.holesDropped,
			FilledReordered: ds.filledReorder, FilledLateBytes: ds.filledLateBytes,
			CaptureMissedBytes: s.captureMissed,
			DupACKRuns:         ds.dupRuns3, MaxDupACKRun: ds.maxDupRun, SACKAcks: ds.sackAcks,
			ZeroWindowEvents: ds.zeroEvents, ZeroWindowMs: round(ms(s.zeroTotal)),
			WindowLimitedMs:       round(ms(ds.winLimited)),
			TFOSYNDataResentBytes: ds.tfoResentBytes, FIN: ds.fin,
		}
		if d == 1 {
			dd.From = "server"
		}
		if sender != analyze.LocalityLocal {
			dd.DuplicateBytesReceived = ds.dupArrivalBytes
			dd.DroppedAfterCaptureBytes = s.dropped
		}
		dd.SACKBlocksInvalid = ds.sackInvalid
		if !capturedHere(env, f) {
			dd.UnfilledBytes = ds.ackedUnseen
		}
		if ds.active > 0 {
			dd.WindowLimitedPct = round(100 * float64(ds.winLimited) / float64(ds.active))
		}
		fd.Directions = append(fd.Directions, dd)
	}
	for _, r := range st.resets {
		from := "server"
		if r.fromClient {
			from = "client"
		}
		rd := ResetDetail{From: from, Phase: r.phase, TTL: r.ttl}
		if env.Locality(addrOf(f, r.fromClient)) != analyze.LocalityLocal {
			mode, inj := injectedTTL(&st.dir[f.Dir(r.fromClient)], r.ttl)
			rd.Injected = inj
			if inj {
				rd.ExpectedTTL = mode
			}
		}
		fd.Resets = append(fd.Resets, rd)
	}
	return fd
}

func addrOf(f *analyze.Flow, client bool) netip.Addr {
	if client {
		return f.Client.Addr()
	}
	return f.Server.Addr()
}

// names says who sent and who received a group's data, for findings.
type names struct {
	sender, receiver string
	peer             string
	unknown          bool
}

// groupNames names the ends of a group's direction: "this host" for the
// local one, the remote endpoint for the other (its address alone when it
// is the client, whose ports differ per connection), and both endpoints
// with unknown locality.
func groupNames(env *analyze.Env, g *group) names {
	f := g.flow
	client, server := f.Client.Addr().String(), f.Server.String()
	if env.Locality(f.Client.Addr()) == analyze.LocalityLocal {
		client = "this host"
	}
	if env.Locality(f.Server.Addr()) == analyze.LocalityLocal {
		server = "this host"
	}
	n := names{sender: client, receiver: server}
	if !g.key.fromClient {
		n.sender, n.receiver = server, client
	}
	switch r := env.Remote(f); {
	case r == f.Server:
		n.peer = env.Endpoint(r)

	default:
		n.peer = r.Addr().String()
	}
	n.unknown = g.key.sender == analyze.LocalityUnknown
	return n
}

// finding turns a group into its finding; ok is false when the group's
// figures stay below the kind's threshold.
func (g *group) finding(env *analyze.Env) (common.PCAPFinding, bool) {
	if len(g.affected) == 0 {
		return common.PCAPFinding{}, false
	}
	n := groupNames(env, g)
	s := &g.sum
	fd := common.PCAPFinding{Kind: g.key.kind, Peer: n.peer}
	conns := g.conns()
	var sev common.Severity
	switch g.key.kind {
	case KindRetransmissions:
		pct := ratio(s.retxBytes, s.dataBytes)

		dsack := min(s.dsack, s.retxBytes)
		sev = lossSeverity(ratio(s.retxBytes-dsack, s.dataBytes))
		amounts := fmt.Sprintf("%s of %s, about %d segments", common.FormatBytes(s.retxBytes), common.FormatBytes(s.dataBytes), s.retxSegs)
		switch {
		case n.unknown:
			fd.Summary = fmt.Sprintf("%s > %s: %s of the bytes sent were retransmitted (%s) on %s.", n.sender, n.receiver, fmtPct(pct), amounts, conns)

		default:
			fd.Summary = fmt.Sprintf("This host retransmitted %s of the bytes it sent to %s (%s) on %s.", fmtPct(pct), n.peer, amounts, conns)
		}
		fd.Evidence = append(fd.Evidence, fmt.Sprintf("%d fast retransmissions (after duplicate ACKs or SACK), %d after an RTO-like silence of at least 200 ms, %d tail-loss probes or early retransmissions",
			s.fast, s.rto, s.probe))
		if dsack > 0 {
			fd.Evidence = append(fd.Evidence, fmt.Sprintf("the receiver reported %s as received twice (D-SACK): those retransmissions were not needed", common.FormatBytes(dsack)))
		}
		if s.sackForeign > 0 {
			fd.Evidence = append(fd.Evidence, fmt.Sprintf("%d of %d SACK blocks from %s lay outside the bytes sent: a box on the path changes the sequence numbers without shifting SACK blocks back, so the sender cannot use them, and D-SACK was not used to judge these retransmissions",
				s.sackBad, s.sackBlocks, n.receiver))
		}
		switch {
		case n.unknown:
			fd.Evidence = append(fd.Evidence, fmt.Sprintf("the originals passed the capture point, so they were lost after it, between it and %s; one capture cannot say on which hop (add the other end's capture with --analyze-pcap-peer)", n.receiver))

		default:
			fd.Evidence = append(fd.Evidence, fmt.Sprintf("the segments were lost after leaving this host, somewhere between it and %s; one capture cannot say on which hop (add %s's capture with --analyze-pcap-peer)", n.peer, n.peer))
		}
		fd.FixHint = "Compare with the other end's capture to see which segments the path dropped; steady loss at low rates points to a congested or policed link, bursts after RTOs to a shallow queue"
		fd.Counts = map[string]int64{"retrans_bytes": s.retxBytes, "data_bytes": s.dataBytes, "retrans_mss_segments_est": s.retxSegs,
			"fast_retrans": s.fast, "rto_retrans": s.rto, "probe_retrans": s.probe, "dsack_bytes": dsack}

	case KindRTOStalls:
		sev = common.SeverityWarning
		if s.rtoStall >= rtoStallCritical {
			sev = common.SeverityCritical
		}
		what := fmt.Sprintf("%s stalled %s", plural(s.rtoEvents, "retransmission timeout"), conns)
		switch g.key.sender {
		case analyze.LocalityLocal:
			what += " to " + n.peer
		case analyze.LocalityRemote:
			what = fmt.Sprintf("%s at %s stalled %s to this host", plural(s.rtoEvents, "retransmission timeout"), n.peer, conns)
		default:
			what += fmt.Sprintf(" (%s > %s)", n.sender, n.receiver)
		}
		fd.Summary = fmt.Sprintf("%s for %d ms in total: a whole flight of segments, or a retransmission, was lost and TCP waited for its timer.", what, s.rtoStall.Milliseconds())
		fd.Evidence = append(fd.Evidence, fmt.Sprintf("each followed a silence of at least the RTT plus %d ms (Linux's shortest retransmission timeout) since the last data sent or ACK received; shorter waits, such as tail-loss probes after about two RTTs, are not counted", minRTO.Milliseconds()))
		if d := min(s.dsack, s.retxBytes); d > 0 {
			fd.Evidence = append(fd.Evidence, fmt.Sprintf("the receiver reported %s as received twice (D-SACK): some timeouts fired because ACKs were late, not because data was lost", common.FormatBytes(d)))
		}
		fd.Counts = map[string]int64{"rto_events": s.rtoEvents, "rto_retrans": s.rto, "rto_stall_ms": s.rtoStall.Milliseconds()}

	case KindUpstreamLoss:
		pct := ratio(s.lateBytes, s.dataBytes)
		sev = lossSeverity(pct)
		fd.Summary = fmt.Sprintf("%s of the bytes %s sent to this host were lost before reaching it (%s in %s later filled by retransmissions) on %s.",
			fmtPct(pct), n.peer, common.FormatBytes(s.lateBytes), plural(s.lateGaps, "gap"), conns)
		fd.Evidence = append(fd.Evidence, fmt.Sprintf("the loss is upstream of this capture: on the path or at %s; drops inside this host after the capture point are not visible here", n.peer))
		if s.rttUnknownFills {
			fd.Evidence = append(fd.Evidence, "RTT unknown: reordering not separated (no TCP timestamps either), so some of these gaps may have been reordered packets")
		}
		fd.FixHint = fmt.Sprintf("Capture at %s too (--analyze-pcap-peer) to tell path loss from sender-side drops", n.peer)
		fd.Counts = map[string]int64{"lost_bytes": s.lateBytes, "gaps": s.lateGaps, "data_bytes": s.dataBytes}

	case KindReordering:

		pct := ratio(s.reorderSegs, s.dataSegs)
		switch {
		case pct >= reorderWarning:
			sev = common.SeverityWarning
		case pct >= reorderInfo:
			sev = common.SeverityInfo
		}
		where := "on the path (link aggregation, ECMP or a multipath tunnel) or in this host's receive path (NIC queues, a virtual switch or bridge)"
		if n.unknown {
			where = "on the path (link aggregation, ECMP or a multipath tunnel) or in the receive path of the capturing host"
		}
		fd.Summary = fmt.Sprintf("%s of %s data segments to %s arrived out of order (about %s, the original after later ones, not a retransmission) on %s: they were reordered before this capture point, %s; reordering beyond three segments makes TCP retransmit without need.",
			fmtPct(pct), possessive(n.sender), n.receiver, plural(s.reorderSegs, "segment"), conns, where)
		fd.Evidence = append(fd.Evidence, fmt.Sprintf("counted in MSS-sized segments (%s carried, %d segments), since segmentation offload and GRO put several in one captured packet", common.FormatBytes(s.dataBytes), s.dataSegs))
		fd.FixHint = fmt.Sprintf("Add a capture at %s (--analyze-pcap-peer) to see whether the segments left it in order; when this capture runs inside a VM or container, one on the host's own interface tells its receive path from the network", n.sender)
		fd.Counts = map[string]int64{"reordered_segments_est": s.reorderSegs, "reordered_packets": s.reorderPkts, "data_segments_est": s.dataSegs}

	case KindSpurious:
		switch {
		case g.key.sender == analyze.LocalityLocal:

			dsack := min(s.dsack, s.retxBytes)
			if s.retxBytes == 0 || ratio(dsack, s.retxBytes) < spuriousShare || dsack < spuriousSegments*s.mss {
				return fd, false
			}

			switch pct := ratio(dsack, s.dataBytes); {
			case pct >= dupArrivalWarning:
				sev = common.SeverityWarning
			case pct >= dupArrivalInfo:
				sev = common.SeverityInfo
			}
			fd.Summary = fmt.Sprintf("%s of this host's retransmissions to %s were unnecessary: %s already had the data (D-SACK) on %s.",
				fmtPct(ratio(dsack, s.retxBytes)), n.peer, n.peer, conns)
			fd.Evidence = append(fd.Evidence, fmt.Sprintf("%s reported %s as received twice of %s retransmitted", n.peer, common.FormatBytes(dsack), common.FormatBytes(s.retxBytes)))
			fd.FixHint = "After RTOs this means ACKs are delayed or lost on the way back; with reordering, the reordering itself"
			fd.Counts = map[string]int64{"dsack_bytes": dsack, "retrans_bytes": s.retxBytes}

		default:
			pct := ratio(s.dupArrival, s.dataBytes)
			switch {
			case pct >= dupArrivalWarning:
				sev = common.SeverityWarning
			case pct >= dupArrivalInfo:
				sev = common.SeverityInfo
			}
			fd.Summary = fmt.Sprintf("This host received %s (%s) from %s twice on %s: %s resent data that had arrived, because reordering on the path set off fast retransmissions, its timers fire early, or this host's ACKs are lost or late on the way back.",
				common.FormatBytes(s.dupArrival), fmtPct(pct), n.peer, conns, n.peer)
			if s.sackBlocks == 0 {
				fd.Evidence = append(fd.Evidence, "without SACK, this host's ACKs cannot show whether it kept the first copies: if it dropped them after the capture point, those resends were needed")
			}
			fd.Counts = map[string]int64{"duplicate_bytes": s.dupArrival, "data_bytes": s.dataBytes}
		}

	case KindDroppedHere:
		pct := ratio(s.dropped, s.dataBytes)
		switch {
		case pct >= dupArrivalWarning:
			sev = common.SeverityWarning
		case pct >= dupArrivalInfo:
			sev = common.SeverityInfo
		}
		fd.Summary = fmt.Sprintf("This host dropped %s (%s) of what %s sent it after the capture saw it arrive, in %s on %s: %s had to resend it, so the loss is inside this host, not on the path.",
			common.FormatBytes(s.dropped), fmtPct(pct), n.peer, plural(s.droppedGaps, "range"), conns, n.peer)
		fd.Evidence = append(fd.Evidence,
			"this host's ACKs and SACK blocks left those bytes out while covering data that arrived after them, and it acknowledged the resent copy without a D-SACK: the copy was new to it",
			"drops between the capture point and the socket (receive-queue pruning, a full backlog, out-of-order queue drops, a netfilter INPUT rule) show nowhere else in a capture")
		fd.FixHint = "On Linux, check nstat -az TcpExtTCPRcvQDrop TcpExtTCPBacklogDrop TcpExtTCPOFODrop TcpExtPruneCalled TcpExtRcvPruned, raise net.ipv4.tcp_rmem and net.core.rmem_max, and check the drop counters of INPUT rules"
		fd.Counts = map[string]int64{"dropped_bytes": s.dropped, "ranges": s.droppedGaps, "data_bytes": s.dataBytes}

	case KindZeroWindow:
		sev = common.SeverityInfo
		if s.zeroTotal >= zeroWindowWarning {
			sev = common.SeverityWarning
		}
		fd.Summary = fmt.Sprintf("%s advertised a zero receive window %s on %s, %d ms in total: the receiving application did not read fast enough.",
			capitalize(n.receiver), times(s.zeroEvents), conns, s.zeroTotal.Milliseconds())
		fd.Counts = map[string]int64{"zero_window_events": s.zeroEvents, "zero_window_ms": s.zeroTotal.Milliseconds()}

	case KindWindowLimited:
		if s.active < windowLimitedMinActive {
			return fd, false
		}
		share := float64(s.winLimited) / float64(s.active)
		if share < windowLimitedShare {
			return fd, false
		}
		sev = common.SeverityWarning
		to := "to " + n.peer
		if n.unknown {
			to = fmt.Sprintf("from %s to %s", n.sender, n.receiver)
		}
		fd.Summary = fmt.Sprintf("Sending %s was limited by its receive window %s of the time (%d ms, largest window %s): raise the receiver's buffer (net.ipv4.tcp_rmem maximum) or drop --tcp-buffer.",
			to, fmtPct(share), s.winLimited.Milliseconds(), common.FormatBytes(s.maxRwnd))
		fd.Evidence = append(fd.Evidence, "the data in flight reached the advertised window, less one segment, before each of those pauses")
		fd.Counts = map[string]int64{"window_limited_ms": s.winLimited.Milliseconds(), "active_ms": s.active.Milliseconds(), "max_window_bytes": s.maxRwnd}

	case KindCaptureGaps:
		sev = common.SeverityInfo
		if ratio(s.captureMissed, s.dataBytes) > captureGapWarning {
			sev = common.SeverityWarning
		}
		fd.Summary = fmt.Sprintf("The capture missed %s in %s that the receiver acknowledged (%s > %s, %s): the capture fell behind, so the loss figures above are lower bounds.",
			common.FormatBytes(s.captureMissed), plural(s.capGaps, "gap"), n.sender, n.receiver, conns)
		fd.FixHint = "Capture with a smaller snapshot length or a larger buffer, or on a less loaded host"
		fd.Counts = map[string]int64{"capture_missed_bytes": s.captureMissed, "gaps": s.capGaps}

	case KindResetInjected:
		sev = common.SeverityWarning
		r := g.resets[0]
		for _, rr := range g.resets {
			if rr.r.phase == "data" {
				sev, r = common.SeverityCritical, rr
				break
			}
		}
		claimed := n.sender
		where := "a box on the path injected it"

		init, hops := common.GuessInitialTTL(int(r.r.ttl))
		if pinit, phops := common.GuessInitialTTL(int(r.expected)); pinit == init && phops > hops {
			where = fmt.Sprintf("a box on the path (about %d hops closer) injected it", phops-hops)
		}
		on := "on " + env.FlowName(r.f)
		if len(g.resets) > 1 {
			on = fmt.Sprintf("on %s (%d resets)", conns, len(g.resets))
		}
		fd.Summary = fmt.Sprintf("A reset %s claimed to come from %s but arrived with TTL %d while %s's packets arrive with TTL %d: %s.",
			on, claimed, r.r.ttl, claimed, r.expected, where)
		if r.r.phase == "data" {
			fd.Evidence = append(fd.Evidence, "it came while the connection was still open (data outstanding or no FIN yet), so it cut the transfer short")
		}
		fd.FixHint = "Look for a firewall, IPS or DPI device that resets connections"
		fd.Counts = map[string]int64{"resets": int64(len(g.resets)), "ttl": int64(r.r.ttl), "expected_ttl": int64(r.expected)}

	case KindReset:
		sev = common.SeverityInfo
		fd.Summary = fmt.Sprintf("%s reset %s while data was outstanding or before either end closed it.", capitalize(n.peer), conns)
		fd.Evidence = append(fd.Evidence, fmt.Sprintf("the resets' TTLs match %s other packets, so they came from %s or a box as far away", possessive(n.peer), n.peer))
		fd.FixHint = fmt.Sprintf("Check why %s aborted the connections (application errors, timeouts, connection limits)", n.peer)
		fd.Counts = map[string]int64{"resets": int64(len(g.resets))}
	}
	if sev == "" {
		return fd, false
	}
	fd.Severity = sev
	if n.unknown && g.key.kind != KindResetInjected {
		fd.Evidence = append(fd.Evidence, analyze.UnknownSideEvidence)
	}
	fd.Flows = g.flowIDs()
	if l := g.label(); l != "" {
		fd.Summary = withLabel(fd.Summary, l)
	}
	if fd.Counts != nil {
		fd.Counts["connections"] = int64(len(g.affectedFlows()))
	}
	return fd, true
}

// conns is "1 connection", "3 connections" or "2 of 5 connections".
func (g *group) conns() string {
	n := len(g.affectedFlows())
	unit := "connections"
	if n == 1 && g.total <= 1 {
		unit = "connection"
	}
	if g.total > n {
		return fmt.Sprintf("%d of %d %s", n, g.total, unit)
	}
	return fmt.Sprintf("%d %s", n, unit)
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

func (g *group) flowIDs() []string {
	af := g.affectedFlows()
	ids := make([]string, 0, min(len(af), maxFindingFlows))
	for _, a := range af[:min(len(af), maxFindingFlows)] {
		ids = append(ids, a.f.ID)
	}
	return ids
}

// label is the affected flows' common label, "" when they differ or have
// none.
func (g *group) label() string {
	af := g.affectedFlows()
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

// withLabel puts " (<label>)" before the summary's first sentence end, or
// at its end.
func withLabel(s, label string) string {
	if i := strings.Index(s, ": "); i >= 0 {
		return s[:i] + " (" + label + ")" + s[i:]
	}
	if strings.HasSuffix(s, ".") {
		return s[:len(s)-1] + " (" + label + ")."
	}
	return s + " (" + label + ")"
}

func summary(d *Detail, rtts []float64, retx, sent int64, allLocal bool) string {
	t := d.Totals
	if t.Connections == 0 {
		s := "no TCP connections"
		if n := excludedCount(d); n > 0 {
			s += fmt.Sprintf(" besides %d excluded", n)
		}
		return s
	}
	s := fmt.Sprintf("%s, %s carried", plural(int64(t.Connections), "TCP connection"), common.FormatBytes(t.DataBytes))
	var loss []string
	if sent > 0 {
		who := " (this host)"
		if !allLocal {
			who = ""
		}
		loss = append(loss, fmt.Sprintf("retransmitted %s%s", fmtPct(ratio(retx, sent)), who))
	}
	if t.RemoteSentBytes > 0 {
		loss = append(loss, fmt.Sprintf("%s lost upstream", fmtPct(ratio(t.LostUpstreamBytes, t.RemoteSentBytes))))
	}
	if len(loss) > 0 {
		s += "; " + strings.Join(loss, ", ")
	}
	if len(rtts) > 0 {
		s += fmt.Sprintf("; RTT %.1f ms median", median(rtts))
	}
	if n := excludedCount(d); n > 0 {
		s += fmt.Sprintf("; %d excluded (investigations and probes)", n)
	}
	return s
}

func excludedCount(d *Detail) int {
	n := 0
	for _, v := range d.Excluded {
		n += v
	}
	return n
}

func lossSeverity(pct float64) common.Severity {
	switch {
	case pct >= lossCritical:
		return common.SeverityCritical
	case pct >= lossWarning:
		return common.SeverityWarning
	case pct >= lossInfo:
		return common.SeverityInfo
	}
	return ""
}

func ratio(a, b int64) float64 {
	if b <= 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// fmtPct formats a share as a percentage, as every analyzer does.
func fmtPct(share float64) string { return analyze.FormatPercent(share) }

// plural is "1 gap" or "3 gaps".
func plural(n int64, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

// times is "once" or "3 times".
func times(n int64) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func possessive(s string) string {
	if s == "this host" {
		return "this host's"
	}
	return s + "'s"
}

func capitalize(s string) string {
	if strings.HasPrefix(s, "this host") {
		return "T" + s[1:]
	}
	return s
}

func ceilDiv(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	return (a + b - 1) / b
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func round(v float64) float64 { return float64(int64(v*100+0.5)) / 100 }

func median(v []float64) float64 {
	slices.Sort(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

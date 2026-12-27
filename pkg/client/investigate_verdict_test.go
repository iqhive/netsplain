package client

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// mkTrials builds n trials of arm, the first failures of them stalled.
func mkTrials(arm string, failures, n int, mut func(i int, t *trialRun)) []trialRun {
	out := make([]trialRun, n)
	for i := range out {
		t := trialRun{InvestigationTrial: common.InvestigationTrial{Arm: arm, Port: 5201, Outcome: common.TrialHealthy}}
		if armUsesTFO(arm) {
			t.SYNData = boolPtr(true)
			t.SYNBytes = 128
		}
		if i < failures {
			t.Outcome = common.TrialStalled
		}
		if mut != nil {
			mut(i, &t)
		}
		out[i] = t
	}
	return out
}

// pinnedPort is one port's outcome sequence: the seed trial then the
// pinned re-uses ('S' stalled, 'H' healthy).
func pinnedPort(port int, outcomes string) []trialRun {
	var out []trialRun
	for i, c := range outcomes {
		t := trialRun{InvestigationTrial: common.InvestigationTrial{Arm: common.TFOArmEarly, Port: 5201, LocalPort: port, Pinned: i > 0, Outcome: common.TrialHealthy, SYNData: boolPtr(true), SYNBytes: 128}}
		if c == 'S' {
			t.Outcome = common.TrialStalled
		}
		out = append(out, t)
	}
	return out
}

// hopProbe builds a walk probe; quoteOpts nil means an 8-byte quote.
func hopProbe(variant, outcome, addr string, quoteOpts *common.TCPOptions, payload int) common.HopProbe {
	p := common.HopProbe{Variant: variant, Outcome: outcome, Addr: addr}
	if outcome != "icmp" {
		return p
	}
	if quoteOpts == nil {
		p.QuoteLen = 8
		p.Quoted = &common.TCPHeaderInfo{SrcPort: 40000, DstPort: 5201, PayloadLen: -1}
		return p
	}
	hl := 40
	if quoteOpts.FastOpen {
		hl = 52
	}
	p.QuoteLen = hl + payload
	p.Quoted = &common.TCPHeaderInfo{SrcPort: 40000, DstPort: 5201, Flags: 2, Window: 32768, HeaderLen: hl, Options: quoteOpts, PayloadLen: payload}
	fo := quoteOpts.FastOpen
	p.FastOpenOption = &fo
	return p
}

var (
	optsPlain = &common.TCPOptions{MSS: 1460, WScale: 10, SACKPermitted: true, Timestamps: true, Summary: "MSS1460,SACKOK,TS,NOP,WS10"}
	optsTFO   = &common.TCPOptions{MSS: 1460, WScale: 10, SACKPermitted: true, Timestamps: true, FastOpen: true, FastOpenCookieLen: 8, Summary: "MSS1460,SACKOK,TS,NOP,WS10,TFO:8,NOP,NOP"}
)

// quotingHop is a hop that quoted the full SYNs; tfoKept says whether its
// tfo-syn quote still had option 34.
func quotingHop(ttl int, addr string, rtt float64, tfoKept bool) common.PathHop {
	tfoOpts := optsTFO
	if !tfoKept {
		tfoOpts = optsPlain
	}
	return common.PathHop{TTL: ttl, Addr: addr, RTTMs: rtt, ReplyTTL: 64 - ttl + 1, Probes: []common.HopProbe{
		hopProbe("plain-syn", "icmp", addr, optsPlain, 0),
		hopProbe("tfo-syn", "icmp", addr, tfoOpts, 24),
		hopProbe("tfo-nocookie-syn", "icmp", addr, optsPlain, 24),
	}}
}

// syntheticHops covers full, short and absent quotes on a five-hop example.
func syntheticHops() []common.PathHop {
	short := common.PathHop{TTL: 2, Addr: "198.51.100.2", RTTMs: 16, ReplyTTL: 64, Note: "8-byte quote", Probes: []common.HopProbe{
		hopProbe("plain-syn", "icmp", "198.51.100.2", nil, 0), hopProbe("tfo-syn", "icmp", "198.51.100.2", nil, 0), hopProbe("tfo-nocookie-syn", "icmp", "198.51.100.2", nil, 0)}}
	silent := common.PathHop{TTL: 4, Probes: []common.HopProbe{
		hopProbe("plain-syn", "silent", "", nil, 0), hopProbe("tfo-syn", "silent", "", nil, 0), hopProbe("tfo-nocookie-syn", "silent", "", nil, 0)}}
	dest := common.PathHop{TTL: 5, Addr: "203.0.113.50", RTTMs: 32, Destination: true, Probes: []common.HopProbe{
		hopProbe("plain-syn", "synack", "203.0.113.50", nil, 0), hopProbe("tfo-syn", "synack", "203.0.113.50", nil, 0), hopProbe("tfo-nocookie-syn", "synack", "203.0.113.50", nil, 0)}}
	return []common.PathHop{quotingHop(1, "192.0.2.1", 8, true), short, quotingHop(3, "198.51.100.3", 24, true), silent, dest}
}

// syntheticTrials combines a balanced failure rate, clean controls, mixed
// outcomes on reused ports, and mechanism arms with deliberately clear results.
func syntheticTrials() []trialRun {
	var trials []trialRun
	ports := [][]trialRun{
		pinnedPort(41000, "HSH"), pinnedPort(41001, "SHH"),
		pinnedPort(41002, "HHS"), pinnedPort(41003, "SHS"),
	}
	seedStalls := 0
	for _, p := range ports {
		trials = append(trials, p...)
		if p[0].Outcome == common.TrialStalled {
			seedStalls++
		}
	}
	trials = append(trials, mkTrials(common.TFOArmEarly, 30-seedStalls, 60-len(ports), nil)...)
	trials = append(trials, mkTrials(common.TFOArmPlain, 0, 30, nil)...)
	trials = append(trials, mkTrials(common.TFOArmSplit, 0, 20, func(i int, t *trialRun) { t.SYNBytes = 40 })...)
	trials = append(trials, mkTrials(common.TFOArmDelayedAck, 10, 10, nil)...)
	trials = append(trials, mkTrials(common.TFOArmAckTTL, 5, 10, func(i int, t *trialRun) { t.AckTTL = 1 })...)
	trials = append(trials, mkTrials(common.TFOArmAckTTL, 4, 10, func(i int, t *trialRun) { t.AckTTL = 2 })...)
	return trials
}

func nearTol(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

// (a) A synthetic distribution: the early-response race, located between
// this host and hop 1 by the handshake-ACK TTL test, per connection.
func TestVerdictSyntheticRace(t *testing.T) {
	ev := &tfoEvidence{Address: "203.0.113.50", Port: 5201, Criterion: failStall, Trials: syntheticTrials(), Hops: syntheticHops()}
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(ev, rep)

	if rep.Mechanism != common.TFOMechanismEarlyResponseRace {
		t.Fatalf("mechanism %q, want %q", rep.Mechanism, common.TFOMechanismEarlyResponseRace)
	}
	loc := rep.Location
	if loc == nil || loc.AfterHop != 0 || loc.UpToHop != 1 || loc.UpToAddr != "192.0.2.1" || loc.Method != "handshake-ACK TTL test" {
		t.Fatalf("location %+v", loc)
	}
	if !strings.HasPrefix(loc.Description, "between this host and hop 1 (192.0.2.1)") {
		t.Errorf("location description %q", loc.Description)
	}
	if rep.FlowBehaviour != common.FlowPerConnection || rep.FlowsAffected != nil {
		t.Errorf("flows %q %+v", rep.FlowBehaviour, rep.FlowsAffected)
	}
	early := rep.Rates[0]
	if early.Arm != common.TFOArmEarly || early.Failures != 30 || early.Trials != 60 || !nearTol(early.Lower, 0.377, 0.001) || !nearTol(early.Upper, 0.623, 0.001) {
		t.Errorf("tfo_early rate %+v, want 30/60 [37.7, 62.3]", early)
	}
	plain := rep.Rates[1]
	if plain.Arm != common.TFOArmPlain || plain.Failures != 0 || plain.Trials != 30 || !nearTol(plain.Upper, 0.114, 0.001) {
		t.Errorf("plain rate %+v, want 0/30 [0, 11.4]", plain)
	}
	if rep.PValue == nil || *rep.PValue >= 0.001 {
		t.Errorf("p-value %v, want < 0.001", rep.PValue)
	}
	if rep.Confidence != "high" || rep.Severity != common.SeverityCritical {
		t.Errorf("confidence %q severity %q", rep.Confidence, rep.Severity)
	}
	var arms []string
	for _, r := range rep.Rates {
		arms = append(arms, r.Label)
	}
	want := "TFO, request in SYN|plain TCP|TFO, 40 B in SYN (split)|TFO, handshake ACK held back|TFO, handshake ACK TTL 1|TFO, handshake ACK TTL 2"
	if strings.Join(arms, "|") != want {
		t.Errorf("rate rows %q, want %q", strings.Join(arms, "|"), want)
	}
	if !strings.Contains(rep.Verdict, "between this host and hop 1 (192.0.2.1)") || !strings.Contains(rep.Verdict, "50% [37.7-62.3%] (30/60)") {
		t.Errorf("verdict %q", rep.Verdict)
	}
	joined := strings.Join(rep.Findings, "\n")
	for _, s := range []string{"Holding back the handshake ACK (TCP_QUICKACK=0) stalled 10 of 10", "TTL 1 (192.0.2.1): 5 of 10 stalled", "SYN TTL walk: the TFO SYN reached hops 1, 3 with option 34 and its 24 B of data intact", "hop 2 quoted only 8 bytes", "both outcomes"} {
		if !strings.Contains(joined, s) {
			t.Errorf("findings miss %q:\n%s", s, joined)
		}
	}
	if len(rep.Fixes) < 3 || !strings.Contains(rep.Fixes[0], "192.0.2.1") || !strings.Contains(rep.Fixes[0], "nf_conntrack_tcp_be_liberal=1") || !strings.Contains(rep.Fixes[1], "--use-tcp-fast-open=false") || !strings.Contains(rep.Fixes[1], "ip tcp_metrics delete 203.0.113.50") {
		t.Errorf("fixes %q", rep.Fixes)
	}
	if len(rep.Trials) != len(ev.Trials) {
		t.Errorf("report carries %d trials, want %d", len(rep.Trials), len(ev.Trials))
	}
}

// A synthetic low-frequency race is not significant in the basic A/B test.
// Independent mechanism arms must still establish the race and its location.
func TestVerdictRareRaceFromMechanismArms(t *testing.T) {
	trials := mkTrials(common.TFOArmEarly, 1, 20, nil)
	trials = append(trials, mkTrials(common.TFOArmPlain, 0, 20, nil)...)
	trials = append(trials, mkTrials(common.TFOArmSplit, 0, 10, nil)...)
	trials = append(trials, mkTrials(common.TFOArmDelayedAck, 8, 8, nil)...)
	trials = append(trials, mkTrials(common.TFOArmCookieOnly, 0, 6, func(_ int, t *trialRun) { t.SYNData = boolPtr(false) })...)
	trials = append(trials, mkTrials(common.TFOArmAckTTL, 4, 8, func(_ int, t *trialRun) { t.AckTTL = 1 })...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "203.0.113.50", Port: 5201, Criterion: failStall, Trials: trials, Hops: syntheticHops()}, rep)
	if rep.PValue == nil || *rep.PValue < 0.05 {
		t.Fatalf("fixture: early vs plain p %v should not be significant", rep.PValue)
	}
	if rep.Mechanism != common.TFOMechanismEarlyResponseRace {
		t.Fatalf("mechanism %q, want the race the mechanism arms show", rep.Mechanism)
	}
	if loc := rep.Location; loc == nil || loc.AfterHop != 0 || loc.UpToHop != 1 || loc.Method != "handshake-ACK TTL test" {
		t.Fatalf("location %+v, want {0, 1} from the ACK TTL test", rep.Location)
	}
	if rep.Confidence != "medium" || rep.Severity != common.SeverityWarning {
		t.Errorf("confidence %q severity %q, want medium/warning at an 5%% rate", rep.Confidence, rep.Severity)
	}
	if !strings.Contains(rep.Verdict, "5% [0.9-23.6%] (1/20)") {
		t.Errorf("verdict %q should quote the synthetic rate", rep.Verdict)
	}

	quiet := mkTrials(common.TFOArmEarly, 0, 20, nil)
	quiet = append(quiet, trials[20:]...)
	rep = &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "203.0.113.50", Port: 5201, Criterion: failStall, Trials: quiet, Hops: syntheticHops()}, rep)
	if rep.Mechanism != common.TFOMechanismNotReproduced {
		t.Errorf("no natural stall: mechanism %q, want not-reproduced", rep.Mechanism)
	}
}

// (b) TFO and plain fail alike: path loss, not TFO.
func TestVerdictPathLoss(t *testing.T) {
	trials := append(mkTrials(common.TFOArmEarly, 10, 40, nil), mkTrials(common.TFOArmPlain, 5, 20, nil)...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "198.51.100.7", Criterion: failStall, Trials: trials}, rep)
	if rep.Mechanism != common.TFOMechanismPathLoss || rep.Location != nil {
		t.Fatalf("mechanism %q location %+v, want path-loss", rep.Mechanism, rep.Location)
	}
	if rep.PValue == nil || *rep.PValue < 0.05 {
		t.Errorf("p-value %v should not be significant", rep.PValue)
	}
	if rep.Severity != common.SeverityWarning || len(rep.Fixes) == 0 {
		t.Errorf("severity %q fixes %q", rep.Severity, rep.Fixes)
	}
}

// (c) No failures: not reproduced.
func TestVerdictNotReproduced(t *testing.T) {
	trials := append(mkTrials(common.TFOArmEarly, 0, 20, nil), mkTrials(common.TFOArmPlain, 0, 10, nil)...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "198.51.100.7", Trials: trials}, rep)
	if rep.Mechanism != common.TFOMechanismNotReproduced || rep.Severity != common.SeverityInfo || rep.Location != nil {
		t.Fatalf("mechanism %q severity %q location %+v", rep.Mechanism, rep.Severity, rep.Location)
	}
	if rep.Confidence != "medium" || !strings.Contains(rep.Verdict, "No TCP Fast Open failure reproduced") {
		t.Errorf("confidence %q verdict %q", rep.Confidence, rep.Verdict)
	}
}

// (d) Ports that always or never fail: per-flow load balancing.
func TestVerdictFlowSticky(t *testing.T) {
	var trials []trialRun
	trials = append(trials, pinnedPort(41001, "SSSS")...)
	trials = append(trials, pinnedPort(41002, "HHHH")...)
	trials = append(trials, pinnedPort(41003, "SSSS")...)
	trials = append(trials, pinnedPort(41004, "HHHH")...)
	trials = append(trials, mkTrials(common.TFOArmEarly, 10, 24, nil)...)
	trials = append(trials, mkTrials(common.TFOArmPlain, 0, 15, nil)...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "198.51.100.7", Trials: trials}, rep)
	if rep.FlowBehaviour != common.FlowSticky {
		t.Fatalf("flow behaviour %q, want flow-sticky", rep.FlowBehaviour)
	}
	f := rep.FlowsAffected
	if f == nil || f.Failures != 2 || f.Trials != 4 || f.Rate != 0.5 || f.Lower <= 0 || f.Upper >= 1 {
		t.Fatalf("flows affected %+v, want 2/4 with a Wilson interval", f)
	}
	if !strings.Contains(strings.Join(rep.Findings, "\n"), "per-flow load balancing") {
		t.Errorf("findings %q", rep.Findings)
	}
}

// (e) The TFO option kept at hop 2 and gone at hop 3, no cookie ever
// granted: option-stripped between hops 2 and 3.
func TestVerdictOptionStripped(t *testing.T) {
	hops := []common.PathHop{
		quotingHop(1, "192.0.2.1", 0.2, true),
		quotingHop(2, "192.0.2.9", 1.1, true),
		quotingHop(3, "198.51.100.1", 2.5, false),
		quotingHop(4, "198.51.100.77", 3.0, false),
	}
	trials := mkTrials(common.TFOArmEarly, 0, 20, func(i int, t *trialRun) {
		t.Outcome, t.SYNData, t.SYNBytes = common.TrialCookieUnavailable, boolPtr(false), 0
		t.FastOpenClientFail = common.FastOpenFailCookieUnavailable
	})
	trials = append(trials, mkTrials(common.TFOArmPlain, 0, 10, nil)...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "198.51.100.200", Criterion: failCookie, Trials: trials, Hops: hops}, rep)
	if rep.Mechanism != common.TFOMechanismOptionStripped {
		t.Fatalf("mechanism %q, want option-stripped", rep.Mechanism)
	}
	loc := rep.Location
	if loc == nil || loc.AfterHop != 2 || loc.UpToHop != 3 || loc.AfterAddr != "192.0.2.9" || loc.UpToAddr != "198.51.100.1" {
		t.Fatalf("location %+v, want {2 192.0.2.9 3 198.51.100.1}", loc)
	}
	if rep.Rates[0].Failures != 20 || rep.Confidence != "high" || !strings.Contains(rep.Fixes[0], "option 34") {
		t.Errorf("rates %+v confidence %q fixes %q", rep.Rates[0], rep.Confidence, rep.Fixes)
	}
}

// SYN data dropped at a hop: TFO SYNs vanish from TTL 3 on while plain
// ones are answered.
func TestVerdictSYNDataDropped(t *testing.T) {
	h3 := quotingHop(3, "198.51.100.1", 2.5, true)
	h3.Probes[1] = hopProbe("tfo-syn", "silent", "", nil, 0)
	h3.Probes[2] = hopProbe("tfo-nocookie-syn", "silent", "", nil, 0)
	h4 := common.PathHop{TTL: 4, Addr: "198.51.100.200", Destination: true, Probes: []common.HopProbe{
		hopProbe("plain-syn", "synack", "198.51.100.200", nil, 0), hopProbe("tfo-syn", "silent", "", nil, 0)}}
	hops := []common.PathHop{quotingHop(1, "192.0.2.1", 0.2, true), quotingHop(2, "192.0.2.9", 1.1, true), h3, h4}
	trials := mkTrials(common.TFOArmEarly, 0, 20, func(i int, t *trialRun) {
		if i < 18 {
			t.Outcome, t.Phase, t.SYNData = common.TrialSYNDataNotAcked, common.PhaseSYNData, boolPtr(false)
			t.FastOpenClientFail = common.FastOpenFailSYNRetransmitted
		}
	})
	trials = append(trials, mkTrials(common.TFOArmPlain, 0, 10, nil)...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "198.51.100.200", Criterion: failSYNData, Trials: trials, Hops: hops}, rep)
	if rep.Mechanism != common.TFOMechanismSYNDataDropped {
		t.Fatalf("mechanism %q", rep.Mechanism)
	}
	if loc := rep.Location; loc == nil || loc.AfterHop != 2 || loc.UpToHop != 3 {
		t.Fatalf("location %+v, want {2, 3}", loc)
	}
}

// A firewall at hop 3 that refuses SYNs carrying data with ICMP
// "administratively prohibited" while forwarding plain SYNs: its answers
// to the TFO probes must localise it, not count as quoted hops (or as a
// second path).
func TestVerdictTFOSYNRejected(t *testing.T) {
	rejected := func(variant, addr string) common.HopProbe {
		p := hopProbe(variant, "icmp", addr, nil, 0)
		p.Error = "icmp type 3 code 13 (no route to host)"
		return p
	}
	hop := func(ttl int, addr string) common.PathHop {
		return common.PathHop{TTL: ttl, Addr: addr, Probes: []common.HopProbe{
			hopProbe("plain-syn", "icmp", addr, optsPlain, 0),
			rejected("tfo-syn", "198.51.100.7"),
			rejected("tfo-nocookie-syn", "198.51.100.7"),
		}}
	}

	h3 := quotingHop(3, "198.51.100.7", 2.5, true)
	dest := common.PathHop{TTL: 5, Addr: "198.51.100.200", Destination: true, Probes: []common.HopProbe{
		hopProbe("plain-syn", "synack", "198.51.100.200", nil, 0), rejected("tfo-syn", "198.51.100.7"), rejected("tfo-nocookie-syn", "198.51.100.7")}}
	hops := []common.PathHop{quotingHop(1, "192.0.2.1", 0.2, true), quotingHop(2, "192.0.2.9", 1.1, true), h3, hop(4, "198.51.100.33"), dest}

	w := summarizeWalk(hops)
	if w.rejectedHop != 4 || w.rejectedAt != 3 || w.rejectedBy != "198.51.100.7" {
		t.Fatalf("walk %+v, want TFO SYNs rejected from TTL 4 by hop 3", w)
	}
	for _, ttl := range w.kept {
		if ttl >= 4 {
			t.Fatalf("a rejection at TTL %d was counted as a hop that kept the option: %v", ttl, w.kept)
		}
	}

	trials := mkTrials(common.TFOArmEarly, 0, 20, func(i int, t *trialRun) {
		if i < 3 {
			t.Outcome, t.Phase, t.SYNData = common.TrialSYNDataNotAcked, common.PhaseSYNData, boolPtr(false)
			t.FastOpenClientFail = common.FastOpenFailSYNRetransmitted
		}
	})
	trials = append(trials, mkTrials(common.TFOArmPlain, 0, 10, nil)...)
	rep := &common.InvestigationReport{}
	synthesizeTFOVerdict(&tfoEvidence{Address: "198.51.100.200", Criterion: failSYNData, Trials: trials, Hops: hops}, rep)
	if rep.Mechanism != common.TFOMechanismSYNDataDropped {
		t.Fatalf("mechanism %q", rep.Mechanism)
	}
	if loc := rep.Location; loc == nil || loc.AfterHop != 2 || loc.UpToHop != 3 || !strings.Contains(loc.Method, "rejected") {
		t.Fatalf("location %+v, want {2, 3} from the ICMP rejections", rep.Location)
	}
	if !strings.Contains(strings.Join(rep.Findings, " "), "rejected by 198.51.100.7") {
		t.Errorf("findings %q do not name the rejecting box", rep.Findings)
	}
}

// A synthetic timing separation includes one deliberately mislabeled outlier.
func TestRaceGapThresholdSynthetic(t *testing.T) {
	stalled := []float64{100, 120, 140, 160, 180, 200, 220, 240, 260, 280, 300, 800}
	healthy := []float64{600, 620, 640, 660, 680, 700, 720, 740, 760, 780, 800, 820, 840, 860, 880, 900, 920, 940}
	var trials []trialRun
	add := func(gs []float64, outcome string) {
		for _, g := range gs {
			g := g
			trials = append(trials, trialRun{InvestigationTrial: common.InvestigationTrial{Arm: common.TFOArmEarly, Outcome: outcome, RaceGapUs: &g}})
		}
	}
	add(stalled, common.TrialStalled)
	add(healthy, common.TrialHealthy)
	r := raceGapThreshold(trials)
	if r == nil || r.N != 30 || r.Explained != 29 || r.ThresholdUs < 300 || r.ThresholdUs > 600 {
		t.Fatalf("race threshold %+v, want 29 of 30 explained between 300 and 600 us", r)
	}
	loc := raceLocation(r, syntheticHops())
	if loc == nil || loc.AfterHop != 0 || loc.UpToHop != 1 || loc.Method != "pcap race timing" {
		t.Fatalf("race location %+v", loc)
	}
}

// The counts on either side of the threshold are the ones it was chosen
// for. They used to be taken again by comparing with it, which put a trial
// whose gap equals the threshold on the wrong side.
func TestRaceGapThresholdCountsFollowTheCut(t *testing.T) {
	type gap struct {
		us      float64
		stalled bool
	}
	for _, tt := range []struct {
		name      string
		gaps      []gap
		want      raceThreshold
		separates bool
	}{
		{"every stalled trial below the longest gap", []gap{{10, false}, {20, true}, {30, true}, {40, true}},
			raceThreshold{ThresholdUs: 40, Explained: 3, N: 4, Stalled: 3, Healthy: 1, Below: 4, BelowStalled: 3}, false},
		{"every healthy trial above the shortest gap", []gap{{10, false}, {20, false}, {30, true}},
			raceThreshold{ThresholdUs: 10, Explained: 2, N: 3, Stalled: 1, Healthy: 2, Above: 3, AboveHealthy: 2}, false},
		{"clean split", []gap{{10, true}, {20, true}, {40, false}, {50, false}},
			raceThreshold{ThresholdUs: 30, Explained: 4, N: 4, Stalled: 2, Healthy: 2, Below: 2, BelowStalled: 2, Above: 2, AboveHealthy: 2}, true},
		{"both outcomes at the same gap", []gap{{10, true}, {20, true}, {20, false}, {30, false}},
			raceThreshold{ThresholdUs: 15, Explained: 3, N: 4, Stalled: 2, Healthy: 2, Below: 1, BelowStalled: 1, Above: 3, AboveHealthy: 2}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var trials []trialRun
			for _, g := range tt.gaps {
				outcome := common.TrialHealthy
				if g.stalled {
					outcome = common.TrialStalled
				}
				trials = append(trials, trialRun{InvestigationTrial: common.InvestigationTrial{Arm: common.TFOArmEarly, Outcome: outcome, RaceGapUs: &g.us}})
			}
			r := raceGapThreshold(trials)
			if r == nil || *r != tt.want {
				t.Fatalf("got  %+v\nwant %+v", r, tt.want)
			}
			if r.BelowStalled+r.AboveHealthy != r.Explained {
				t.Errorf("%d stalled below and %d healthy above, but %d explained", r.BelowStalled, r.AboveHealthy, r.Explained)
			}
			if r.separates() != tt.separates || (raceLocation(r, syntheticHops()) != nil) != tt.separates {
				t.Errorf("separates %v, location %v; want both %v", r.separates(), raceLocation(r, syntheticHops()), tt.separates)
			}
		})
	}
}

// (f) The adaptive stop rule.
func TestABStopRule(t *testing.T) {
	cases := []struct {
		f, n int
		want bool
	}{
		{0, 19, false},
		{0, 20, true},
		{10, 20, false},
		{10, 44, false},
		{10, 45, true},
		{30, 60, true},
		{30, 61, true},
	}
	for _, tc := range cases {
		if got := abShouldStop(tc.f, tc.n, 20, 60, 0.12); got != tc.want {
			t.Errorf("abShouldStop(%d, %d) = %v, want %v", tc.f, tc.n, got, tc.want)
		}
	}

	stopAt := func(rate float64) int {
		f := 0
		for n := 1; ; n++ {
			if float64(f+1) <= rate*float64(n)+1e-9 {
				f++
			}
			if abShouldStop(f, n, 20, 60, 0.12) {
				return n
			}
		}
	}
	if n := stopAt(0.5); n != 60 {
		t.Errorf("balanced outcomes stop at %d, want 60", n)
	}
	if n := stopAt(0); n != 20 {
		t.Errorf("0%% stops at %d, want 20", n)
	}
}

// The ACK TTL test brackets a box beyond hop 1 when TTL 1 still stalls
// every trial.
func TestAckTTLLocationBeyondHop1(t *testing.T) {
	levels := []ackTTLLevel{{TTL: 1, Failures: 6, Trials: 6}, {TTL: 2, Failures: 2, Trials: 6}}
	loc := ackTTLLocation(levels, syntheticHops())
	if loc == nil || loc.AfterHop != 1 || loc.UpToHop != 2 || loc.AfterAddr != "192.0.2.1" {
		t.Fatalf("location %+v", loc)
	}
	levels = []ackTTLLevel{{TTL: 1, Failures: 6, Trials: 6}, {TTL: 2, Failures: 5, Trials: 6}}
	if loc := ackTTLLocation(levels, syntheticHops()); loc == nil || loc.AfterHop != 2 || loc.UpToHop != common.HopDestination {
		t.Fatalf("all-stalled location %+v", loc)
	}
}

// Server-assisted evidence: segments missing at the server with the
// server host dropping none means path loss; dropped by the host means
// its own firewall.
func TestServerEvidenceSummary(t *testing.T) {
	stalledView := func(hostDropped int64) trialRun {
		tr := mkTrials(common.TFOArmEarly, 1, 1, nil)[0]
		tr.RcvWScale = 10
		tr.ClientDataSegsOut, tr.ServerDataSegsIn = 80, 50
		tr.Server = &common.ServerConnInfo{
			SYN:              &common.SYNInfo{Family: 4, TTL: 60, Options: &common.TCPOptions{MSS: 1460, WScale: 10, FastOpen: true, FastOpenCookieLen: 8}, PayloadLen: 128},
			FastOpenAccepted: boolPtr(true),
			TCP:              &common.TCPKernelStats{DataSegsIn: 50},
			Host:             &common.HostCounterDelta{IPInReceives: 50 + hostDropped, IPInDelivers: 50},
		}
		return tr
	}
	s := summarizeServerEvidence([]trialRun{stalledView(0)}, syntheticHops(), nil)
	if s.synIntact != 1 || s.missingSegs != 30 || s.location != nil || !s.pathLossConfirmed {
		t.Fatalf("path-loss summary %+v", s)
	}
	s = summarizeServerEvidence([]trialRun{stalledView(30)}, syntheticHops(), nil)
	if s.location == nil || s.location.UpToHop != common.HopDestination || s.location.AfterHop != 3 {
		t.Fatalf("host-drop summary %+v", s.location)
	}

	v6 := stalledView(0)
	v6.Server.SYN.Family = 6
	s = summarizeServerEvidence([]trialRun{v6}, syntheticHops(), nil)
	if s.hostDroppedKnown != 0 || strings.Contains(strings.Join(s.findings, " "), "not by the server host") {
		t.Fatalf("IPv6 flow judged by IPv4 counters: %+v", s.findings)
	}
	v6 = stalledView(30)
	v6.Server.SYN = nil
	v6.Server.ClientAddr = "[2001:db8::5]:40000"
	if s = summarizeServerEvidence([]trialRun{v6}, syntheticHops(), nil); s.location != nil {
		t.Fatalf("IPv6 flow located by IPv4 counters: %+v", s.location)
	}

	for _, source := range []string{"SIO_TCP_INFO v2", "TCP_CONNECTION_INFO", "FreeBSD TCP_INFO"} {
		noSegs := stalledView(0)
		noSegs.Server.TCP = &common.TCPKernelStats{Source: source, NoRTOCounts: true}
		if s = summarizeServerEvidence([]trialRun{noSegs}, syntheticHops(), nil); s.stalledCompared != 0 || s.pathLossConfirmed || s.missingSegs != 0 {
			t.Fatalf("%s server's missing counters read as loss: %+v", source, s)
		}
	}

	bad := stalledView(0)
	bad.Server.SYN.Options.WScale = 7
	s = summarizeServerEvidence([]trialRun{bad}, nil, nil)
	if s.synIntact != 0 || !strings.Contains(strings.Join(s.findings, " "), "window scale 10 sent, 7 received") {
		t.Fatalf("rewritten SYN: %+v", s.findings)
	}
}

// The no-cookie arm sends data in a SYN without the TFO option, on purpose.
// A server that accepts it saw what was sent, not a SYN a middlebox altered.
func TestServerEvidenceNoCookieArmIsNotAltered(t *testing.T) {
	view := func(o *common.TCPOptions) func(int, *trialRun) {
		return func(_ int, tr *trialRun) {
			tr.Server = &common.ServerConnInfo{SYN: &common.SYNInfo{Family: 4, Options: o, PayloadLen: tr.SYNBytes}, FastOpenAccepted: boolPtr(true)}
		}
	}
	trials := mkTrials(common.TFOArmEarly, 0, 3, view(optsTFO))
	trials = append(trials, mkTrials(common.TFOArmNoCookie, 0, 4, view(optsPlain))...)
	s := summarizeServerEvidence(trials, nil, nil)
	if s.synSeen != 3 || s.synIntact != 3 || s.optionMissing != 0 {
		t.Errorf("%d of %d TFO SYNs intact, option missing from %d; want 3 of 3 and 0", s.synIntact, s.synSeen, s.optionMissing)
	}
	if got := strings.Join(s.findings, " "); strings.Contains(got, "altered") {
		t.Errorf("findings %q blame the path", got)
	}

	// The same view of an ordinary TFO SYN is a stripped option.
	s = summarizeServerEvidence(mkTrials(common.TFOArmEarly, 0, 4, view(optsPlain)), nil, nil)
	if s.optionMissing != 4 || s.synIntact != 0 {
		t.Errorf("option missing from %d of 4 TFO SYNs, %d intact; want 4 and 0", s.optionMissing, s.synIntact)
	}
}

// A first write longer than the kernel's SYN-data limit leaves in the SYN
// cut to that limit (cached MSS or path MTU, less 40 B of option space),
// the rest after the handshake: that SYN is as sent, while a cut below the
// limit or data stripped on the way is still reported.
func TestServerEvidenceSYNDataKernelLimit(t *testing.T) {
	cache := &tcpMetricsInfo{Found: true, CookieLen: 8, FastOpenMSS: 1460}
	for _, tc := range []struct {
		name    string
		sent    int
		got     int
		pmtu    uint32
		metrics *tcpMetricsInfo
		intact  bool
	}{
		{"cut to the cached MSS limit", 2048, 1420, 1500, cache, true},
		{"cut to the path MTU limit", 2048, 1320, 1400, cache, true},
		{"cut below the limit", 2048, 1000, 1500, cache, false},
		{"data stripped", 2048, 0, 1500, nil, false},
	} {
		tr := mkTrials(common.TFOArmEarly, 0, 1, nil)[0]
		tr.SYNBytes = tc.sent
		tr.Final = &common.TCPKernelStats{PMTU: tc.pmtu}
		tr.Server = &common.ServerConnInfo{
			SYN: &common.SYNInfo{Family: 4, Options: &common.TCPOptions{MSS: 1460, WScale: -1, FastOpen: true, FastOpenCookieLen: 8}, PayloadLen: tc.got},
		}
		s := summarizeServerEvidence([]trialRun{tr}, nil, tc.metrics)
		flagged := strings.Contains(strings.Join(s.findings, " "), fmt.Sprintf("SYN data %d B arrived as %d B", tc.sent, tc.got))
		if (s.synIntact == 1) != tc.intact || flagged == tc.intact {
			t.Errorf("%s: intact %d/%d, findings %q", tc.name, s.synIntact, s.synSeen, s.findings)
		}
	}
}

// The fingerprint: a stalled upload stops at SYN data + 1 + one window.
func TestStallFingerprint(t *testing.T) {
	tr := trialRun{InvestigationTrial: common.InvestigationTrial{Outcome: common.TrialStalled, SYNBytes: 128, InitialSndWnd: 32768, BytesAcked: 4096}, MSS: 1024, Delivered: 33409}
	if !stallFingerprint(tr) {
		t.Error("delivered 33409 within one MSS of a 32897 plateau should match")
	}
	tr.Delivered = 4096
	if stallFingerprint(tr) {
		t.Error("4096 delivered should not match")
	}
}

// cookieTrials are the TFO trials of a cookie-never-granted investigation:
// '-' went without a cookie, 'D' had its SYN data acknowledged, 'x' sent
// data that was not.
func cookieTrials(outcomes string) []trialRun {
	return mkTrials(common.TFOArmEarly, 0, len(outcomes), func(i int, t *trialRun) {
		switch outcomes[i] {
		case '-':
			t.Outcome, t.SYNData, t.SYNBytes = common.TrialCookieUnavailable, boolPtr(false), 0
			t.FastOpenClientFail = common.FastOpenFailCookieUnavailable
		case 'x':
			t.Outcome, t.SYNData = common.TrialSYNDataNotAcked, boolPtr(false)
			t.FastOpenClientFail = common.FastOpenFailDataNotAcked
		}
	})
}

// The first TFO connection to a server always goes without a cookie: it is
// how one is asked for. An investigation that then got the cookie has not
// reproduced the problem, and must not advise turning TFO off.
func TestVerdictCookieGrantedNow(t *testing.T) {
	stripped := []common.PathHop{quotingHop(1, "192.0.2.1", 0.2, true), quotingHop(2, "192.0.2.9", 1.1, false)}
	const (
		granted    = "The server grants TCP Fast Open cookies now: "
		never      = "No TCP Fast Open cookie was ever granted"
		workaround = "tcp_fastopen=0"
	)
	for _, tt := range []struct {
		name, trials string
		hops         []common.PathHop
		mechanism    string
		severity     common.Severity
		verdict      string
		failures     int
		workaround   bool
	}{
		{"granted at the first request", "-DDD", nil, common.TFOMechanismNotReproduced, common.SeverityInfo, granted + "3 of 4 connections got their SYN data acknowledged. ", 0, false},
		{"granted at the second request", "--DD", nil, common.TFOMechanismNotReproduced, common.SeverityInfo, granted + "2 of 4", 0, false},
		{"already cached", "DDDD", nil, common.TFOMechanismNotReproduced, common.SeverityInfo, granted + "4 of 4", 0, false},
		{"lost again at the end", "DDD-", nil, common.TFOMechanismNotReproduced, common.SeverityInfo, granted + "3 of 4", 1, false},
		{"one SYN lost", "-DxD", nil, common.TFOMechanismNotReproduced, common.SeverityInfo, granted + "2 of 4 connections got their SYN data acknowledged, 1 did not. ", 0, false},
		{"used, so no hop strips the option", "-DDD", stripped, common.TFOMechanismNotReproduced, common.SeverityInfo, granted + "3 of 4", 0, false},
		{"granted but the data is lost", "-xxx", nil, common.TFOMechanismUndetermined, common.SeverityWarning, "The server grants TCP Fast Open cookies now, but acknowledged the SYN data of none of the 3 connections that sent any.", 0, true},
		{"never granted", "----", nil, common.TFOMechanismUndetermined, common.SeverityWarning, never, 4, false},
		{"never granted, stripped on the way", "----", stripped, common.TFOMechanismOptionStripped, common.SeverityWarning, "the TFO option (TCP option 34) is stripped", 4, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rep := &common.InvestigationReport{}
			synthesizeTFOVerdict(&tfoEvidence{Address: "203.0.113.50", Criterion: failCookie, Trials: cookieTrials(tt.trials), Hops: tt.hops}, rep)
			if rep.Mechanism != tt.mechanism || rep.Severity != tt.severity {
				t.Errorf("mechanism %q, severity %q; want %q, %q", rep.Mechanism, rep.Severity, tt.mechanism, tt.severity)
			}
			if !strings.Contains(rep.Verdict, tt.verdict) {
				t.Errorf("verdict %q, want %q in it", rep.Verdict, tt.verdict)
			}
			// No plain control runs, so there is nothing to compare with.
			if strings.Contains(rep.Verdict, "plain TCP") {
				t.Errorf("verdict %q compares with a plain control that never ran", rep.Verdict)
			}
			if got := rep.Rates[0].Failures; got != tt.failures {
				t.Errorf("%d of %d trials failed, want %d", got, rep.Rates[0].Trials, tt.failures)
			}
			if got := strings.Contains(strings.Join(rep.Fixes, " "), workaround); got != tt.workaround {
				t.Errorf("advises turning TFO off: %v, want %v (%q)", got, tt.workaround, rep.Fixes)
			}
		})
	}
}

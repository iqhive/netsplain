package client

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// tcpMetricsInfo is the kernel's per-destination TCP metrics entry
// (`ip tcp_metrics show <addr>`): the TFO cookie and the SYN-data losses
// it recorded.
type tcpMetricsInfo struct {
	Found          bool
	CookieLen      int
	FastOpenMSS    int
	SYNDrops       int
	LastSYNDropAge time.Duration
	Age            time.Duration
	Source         string
}

// raceCapture times the early-response race of the trial flows at the
// NIC (privileged tier; see investigate_race_pcap.go).
type raceCapture interface {
	// Gap returns the race gap (server first data arrival minus client
	// handshake ACK departure, in microseconds) of the latest flow from
	// localPort, waiting up to wait for its packets; nil when not seen.
	Gap(localPort int, wait time.Duration) *float64
	Close()
}

// tfoEvidence is everything the verdict reads.
type tfoEvidence struct {
	Address   string
	Port      int
	Criterion string
	// Trigger lists the detected problem kinds that started the run.
	Trigger    []string
	Trials     []trialRun
	Hops       []common.PathHop
	Probe      *common.FastOpenProbe
	Metrics    *tcpMetricsInfo
	Techniques []common.TechniqueResult
	// Notes are runner observations reported as findings as they are.
	Notes []string
}

// tfoArmLabels name the arms in the "How often" table.
var tfoArmLabels = map[string]string{
	common.TFOArmEarly:      "TFO, request in SYN",
	common.TFOArmPlain:      "plain TCP",
	common.TFOArmSplit:      fmt.Sprintf("TFO, %d B in SYN (split)", trialSplitBytes),
	common.TFOArmDelayedAck: "TFO, handshake ACK held back",
	common.TFOArmCookieOnly: "TFO, cookie only (no data)",
	common.TFOArmNoCookie:   "TFO, data without cookie",
	common.TFOArmTLS:        "TLS with TFO",
	common.TFOArmTLSPlain:   "TLS without TFO",
}

// tfoAnalysis is the evidence digested into the quantities the rules use.
type tfoAnalysis struct {
	criterion                    string
	early, plain, split, delayed common.RateEstimate
	cookieOnly, noCookie         common.RateEstimate
	tls, tlsPlain                common.RateEstimate
	ackLevels                    []ackTTLLevel
	pValue                       *float64
	serverDisabled               bool
	// tfoTrials counts the TFO trials that tell whether a cookie was
	// granted. dataAcked and dataNotAcked are those that had one, by
	// whether the server acknowledged the data their SYN carried.
	tfoTrials, dataAcked, dataNotAcked int
	// noCookieEver: no TFO trial ever carried SYN data, every one for lack
	// of a cookie.
	noCookieEver bool
	// blackhole: the kernel's TFO blackhole detection triggered the run;
	// while it holds, the kernel itself sends no SYN data.
	blackhole bool
	walk      walkSummary
	race      *raceThreshold
	server    serverEvidenceSummary
	flows     flowResult
}

// ackTTLLevel is the handshake-ACK TTL test at one TTL.
type ackTTLLevel struct {
	TTL      int
	Failures int
	Trials   int
}

// nearlyAll is the ACK-TTL test's "about 100% stalled" (at least 5 of 6).
func (l ackTTLLevel) nearlyAll() bool {
	return l.Trials > 0 && l.Failures*6 >= 5*l.Trials
}

// synthesizeTFOVerdict fills rep from ev.
func synthesizeTFOVerdict(ev *tfoEvidence, rep *common.InvestigationReport) {
	a := analyzeTFOEvidence(ev)
	rep.Rates = tfoRates(a)
	rep.PValue = a.pValue
	rep.Hops = ev.Hops
	rep.FlowBehaviour = a.flows.behaviour
	rep.FlowsAffected = a.flows.affected
	rep.Trials = make([]common.InvestigationTrial, 0, len(ev.Trials))
	for _, t := range ev.Trials {
		rep.Trials = append(rep.Trials, t.InvestigationTrial)
	}

	rep.Mechanism = inferTFOMechanism(a)
	rep.Location = locateTFOFault(rep.Mechanism, a, ev.Hops)
	rep.Confidence = tfoConfidence(rep.Mechanism, a, rep.Location)
	rep.Severity = tfoSeverity(rep.Mechanism, a)
	rep.Verdict = tfoVerdictText(rep.Mechanism, a, rep.Location)
	rep.Findings = tfoFindings(ev, a, rep.Mechanism, rep.Location)
	rep.Fixes = tfoFixes(ev, a, rep.Mechanism, rep.Location)
	rep.Techniques = annotateTechniques(ev.Techniques, a)
}

func analyzeTFOEvidence(ev *tfoEvidence) *tfoAnalysis {
	crit := ev.Criterion
	if crit == "" {
		crit = failStall
	}
	a := &tfoAnalysis{criterion: crit}
	rate := func(arm string) common.RateEstimate {
		f, n := armCounts(ev.Trials, arm, crit, -1)
		return common.NewRateEstimate(arm, tfoArmLabels[arm], f, n)
	}
	a.early, a.plain = rate(common.TFOArmEarly), rate(common.TFOArmPlain)
	a.split, a.delayed = rate(common.TFOArmSplit), rate(common.TFOArmDelayedAck)
	a.cookieOnly, a.noCookie = rate(common.TFOArmCookieOnly), rate(common.TFOArmNoCookie)
	a.tls, a.tlsPlain = rate(common.TFOArmTLS), rate(common.TFOArmTLSPlain)
	if a.early.Trials > 0 && a.plain.Trials > 0 {
		p := common.FisherExactOneSided(a.early.Failures, a.early.Trials, a.plain.Failures, a.plain.Trials)
		a.pValue = &p
	}

	ttls := map[int]bool{}
	for _, t := range ev.Trials {
		if t.Arm == common.TFOArmAckTTL && t.AckTTL > 0 {
			ttls[t.AckTTL] = true
		}
	}
	for ttl := range ttls {
		f, n := armCounts(ev.Trials, common.TFOArmAckTTL, crit, ttl)
		if n > 0 {
			a.ackLevels = append(a.ackLevels, ackTTLLevel{TTL: ttl, Failures: f, Trials: n})
		}
	}
	sort.Slice(a.ackLevels, func(i, j int) bool { return a.ackLevels[i].TTL < a.ackLevels[j].TTL })

	if p := ev.Probe; p != nil && p.Server != nil {
		s := p.Server
		a.serverDisabled = (s.FastOpen.ServerEnabled != nil && !*s.FastOpen.ServerEnabled) || !s.FastOpenTCPListener
	}
	noCookie := 0
	for _, t := range ev.Trials {
		if !armUsesTFO(t.Arm) || t.Arm == common.TFOArmNoCookie || t.Arm == common.TFOArmCookieOnly {
			continue
		}
		if _, counted := trialFailed(t.InvestigationTrial, crit); !counted || t.Outcome == common.TrialConnectFailed {
			continue
		}
		a.tfoTrials++
		switch {
		case t.SYNData != nil && *t.SYNData:
			a.dataAcked++
		case t.Outcome == common.TrialSYNDataNotAcked:
			a.dataNotAcked++
		}
		if t.FastOpenClientFail == common.FastOpenFailCookieUnavailable && (t.SYNData == nil || !*t.SYNData) {
			noCookie++
		}
	}
	a.noCookieEver = a.dataAcked == 0 && a.tfoTrials > 0 && noCookie == a.tfoTrials
	for _, k := range ev.Trigger {
		if k == common.FastOpenProblemKernelBlackhole {
			a.blackhole = true
		}
	}

	a.walk = summarizeWalk(ev.Hops)
	a.race = raceGapThreshold(ev.Trials)
	a.server = summarizeServerEvidence(ev.Trials, ev.Hops, ev.Metrics)
	a.flows = classifyFlows(ev.Trials, crit)
	return a
}

// tfoRates lists the arms that ran, in a fixed order.
func tfoRates(a *tfoAnalysis) []common.RateEstimate {
	var out []common.RateEstimate
	for _, r := range []common.RateEstimate{a.early, a.plain, a.split, a.delayed, a.cookieOnly, a.noCookie} {
		if r.Trials > 0 {
			out = append(out, r)
		}
	}
	for _, l := range a.ackLevels {
		out = append(out, common.NewRateEstimate(common.TFOArmAckTTL, fmt.Sprintf("TFO, handshake ACK TTL %d", l.TTL), l.Failures, l.Trials))
	}
	for _, r := range []common.RateEstimate{a.tls, a.tlsPlain} {
		if r.Trials > 0 {
			out = append(out, r)
		}
	}
	return out
}

// significant reports whether TFO failed significantly more often than
// plain TCP (one-sided Fisher p < 0.05).
func (a *tfoAnalysis) significant() bool {
	return a.pValue != nil && *a.pValue < 0.05
}

// cookieGrantedNow reports whether an investigation into a cookie that was
// never granted got one.
func (a *tfoAnalysis) cookieGrantedNow() bool {
	return a.criterion == failCookie && a.dataAcked+a.dataNotAcked > 0
}

// raceArms reports the early-response-race signature of the mechanism
// arms: holding back the handshake ACK makes (nearly) every TFO upload
// stall, keeping the server from answering early (split request) makes
// (nearly) none stall.
func (a *tfoAnalysis) raceArms() bool {
	d, s := a.delayed, a.split
	return d.Trials >= 4 && d.Failures*6 >= 5*d.Trials && s.Trials >= 4 && s.Failures*6 <= s.Trials
}

// delayedSignificant reports whether the held-back handshake ACK arm
// stalled significantly more often than plain TCP (one-sided Fisher
// p < 0.01; 6 of 6 against 0 of 12 plain gives p ~ 5e-5).
func (a *tfoAnalysis) delayedSignificant() bool {
	d, p := a.delayed, a.plain
	if d.Trials == 0 || p.Trials == 0 {
		return false
	}
	return common.FisherExactOneSided(d.Failures, d.Trials, p.Failures, p.Trials) < 0.01
}

// inferTFOMechanism applies the mechanism rules.
func inferTFOMechanism(a *tfoAnalysis) string {
	if a.serverDisabled {
		return common.TFOMechanismServerDisabled
	}
	if a.criterion == failCookie || a.noCookieEver {
		switch {
		case a.dataAcked > 0:
			return common.TFOMechanismNotReproduced
		case a.dataNotAcked > 0:
			return common.TFOMechanismUndetermined
		case a.walk.firstStripped > 0:
			return common.TFOMechanismOptionStripped
		case a.early.Trials == 0:
			return common.TFOMechanismUndetermined
		case a.noCookieEver || a.early.Failures > 0:

			if a.server.optionMissing > 0 {
				return common.TFOMechanismOptionStripped
			}
			return common.TFOMechanismUndetermined
		}
		return common.TFOMechanismNotReproduced
	}
	if a.early.Trials == 0 {
		return common.TFOMechanismUndetermined
	}
	if a.early.Failures == 0 {
		return common.TFOMechanismNotReproduced
	}
	if a.criterion == failSYNData {
		if a.significant() || a.walk.tfoSilentHop > 0 || a.walk.truncatedHop > 0 || a.walk.rejectedHop > 0 {
			return common.TFOMechanismSYNDataDropped
		}
		if a.plain.Failures > 0 {
			return common.TFOMechanismPathLoss
		}
		return common.TFOMechanismUndetermined
	}
	if !a.significant() {
		if a.plain.Failures > 0 {
			return common.TFOMechanismPathLoss
		}

		if a.early.Failures > 0 && a.raceArms() && a.delayedSignificant() {
			return common.TFOMechanismEarlyResponseRace
		}
		return common.TFOMechanismUndetermined
	}
	if a.raceArms() {
		return common.TFOMechanismEarlyResponseRace
	}

	if a.split.Trials >= 4 && a.split.Rate >= a.early.Rate/2 {
		if a.walk.firstStripped > 0 {
			return common.TFOMechanismOptionStripped
		}
		return common.TFOMechanismSYNDataDropped
	}
	return common.TFOMechanismUndetermined
}

// locateTFOFault brackets the faulty element with the technique that fits
// the mechanism, falling back to weaker evidence.
func locateTFOFault(mech string, a *tfoAnalysis, hops []common.PathHop) *common.PathLocation {
	switch mech {
	case common.TFOMechanismEarlyResponseRace:
		if loc := ackTTLLocation(a.ackLevels, hops); loc != nil {
			return loc
		}
		if loc := raceLocation(a.race, hops); loc != nil {
			return loc
		}
	case common.TFOMechanismOptionStripped:
		if a.walk.firstStripped > 0 {
			return newLocation(a.walk.lastKept, a.walk.firstStripped, hops, "SYN TTL walk (quoted SYNs)")
		}
		if a.server.optionMissing > 0 {
			return newLocation(a.walk.lastKept, common.HopDestination, hops, "server's view of the SYN")
		}
	case common.TFOMechanismSYNDataDropped:
		if w := a.walk; w.rejectedHop > 0 {
			at := w.rejectedHop
			if w.rejectedAt > 0 {
				at = w.rejectedAt
			}
			return newLocation(at-1, at, hops, "SYN TTL walk (TFO SYNs rejected with ICMP)")
		}
		if a.walk.truncatedHop > 0 {
			return newLocation(a.walk.truncatedHop-1, a.walk.truncatedHop, hops, "SYN TTL walk (quoted SYN data)")
		}
		if a.walk.tfoSilentHop > 0 {
			return newLocation(a.walk.tfoSilentHop-1, a.walk.tfoSilentHop, hops, "SYN TTL walk (TFO SYNs unanswered)")
		}
	case common.TFOMechanismNotReproduced, common.TFOMechanismServerDisabled:
		return nil
	}
	return a.server.location
}

// ackTTLLocation reads the handshake-ACK TTL test: while the ACK expires
// before the box (TTL K short of it) every trial stalls, as with the ACK
// held back; at the first K that lets the ACK reach the box the rate drops
// back to the base rate. The box is after hop K-1 and at or before hop K.
func ackTTLLocation(levels []ackTTLLevel, hops []common.PathHop) *common.PathLocation {
	lastFull := 0
	for _, l := range levels {
		if l.Trials == 0 {
			continue
		}
		if !l.nearlyAll() {
			return newLocation(lastFull, l.TTL, hops, "handshake-ACK TTL test")
		}
		lastFull = l.TTL
	}
	if lastFull > 0 {
		return newLocation(lastFull, common.HopDestination, hops, "handshake-ACK TTL test")
	}
	return nil
}

// raceLocation compares the race threshold (the box's round trip from
// this host) with the hop RTTs: an ICMP RTT is never shorter than the
// data-plane round trip, so every hop answering faster than the threshold
// lies before the box.
func raceLocation(r *raceThreshold, hops []common.PathHop) *common.PathLocation {
	if !r.separates() {
		return nil
	}
	after, upTo := 0, 0
	for _, h := range sortedHops(hops) {
		if h.RTTMs <= 0 || h.Addr == "" {
			continue
		}
		if h.RTTMs*1000 < r.ThresholdUs {
			after = h.TTL
			continue
		}
		upTo = h.TTL
		break
	}
	if upTo == 0 {
		upTo = common.HopDestination
	}
	loc := newLocation(after, upTo, hops, "pcap race timing")
	loc.Description += fmt.Sprintf(" (race threshold %.0f us)", r.ThresholdUs)
	return loc
}

// newLocation builds a PathLocation with addresses from the hop walk.
func newLocation(after, upTo int, hops []common.PathHop, method string) *common.PathLocation {
	if after < 0 {
		after = common.HopThisHost
	}
	loc := &common.PathLocation{AfterHop: after, UpToHop: upTo, Method: method}
	if after > 0 {
		loc.AfterAddr = hopAddr(hops, after)
	}
	if upTo > 0 {
		loc.UpToAddr = hopAddr(hops, upTo)
	}
	paren := func(a string) string {
		if a == "" {
			return ""
		}
		return " (" + a + ")"
	}
	switch {
	case after == common.HopThisHost && upTo == common.HopDestination:
		loc.Description = "between this host and the server host, inclusive"
	case after == common.HopThisHost:
		loc.Description = fmt.Sprintf("between this host and hop %d%s, inclusive", upTo, paren(loc.UpToAddr))
	case upTo == common.HopDestination:
		loc.Description = fmt.Sprintf("after hop %d%s, up to and including the server host", after, paren(loc.AfterAddr))
	default:
		loc.Description = fmt.Sprintf("after hop %d%s and at or before hop %d%s", after, paren(loc.AfterAddr), upTo, paren(loc.UpToAddr))
	}
	return loc
}

func hopAddr(hops []common.PathHop, ttl int) string {
	for _, h := range hops {
		if h.TTL == ttl {
			return h.Addr
		}
	}
	return ""
}

func sortedHops(hops []common.PathHop) []common.PathHop {
	out := append([]common.PathHop(nil), hops...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].TTL < out[j].TTL })
	return out
}

func tfoConfidence(mech string, a *tfoAnalysis, loc *common.PathLocation) string {
	p := 1.0
	if a.pValue != nil {
		p = *a.pValue
	}
	switch mech {
	case common.TFOMechanismEarlyResponseRace:
		if p < 0.001 && a.delayed.Failures == a.delayed.Trials && a.split.Failures == 0 && loc != nil {
			return "high"
		}

		if p < 0.05 || (loc != nil && a.delayedSignificant()) {
			return "medium"
		}
	case common.TFOMechanismNotReproduced:
		if a.early.Trials >= tfoMinEarlyTrials || a.noCookieEver || a.cookieGrantedNow() {
			return "medium"
		}
	case common.TFOMechanismServerDisabled:
		return "high"
	case common.TFOMechanismOptionStripped:
		if a.walk.firstStripped > 0 {
			return "high"
		}
		return "medium"
	case common.TFOMechanismSYNDataDropped, common.TFOMechanismPathLoss:
		if p < 0.001 || (loc != nil && p < 0.05) {
			return "high"
		}
		if p < 0.05 || loc != nil {
			return "medium"
		}
	}
	return "low"
}

func tfoSeverity(mech string, a *tfoAnalysis) common.Severity {
	switch mech {
	case common.TFOMechanismNotReproduced:
		return common.SeverityInfo
	case common.TFOMechanismEarlyResponseRace, common.TFOMechanismSYNDataDropped:
		if a.early.Rate >= 0.2 {
			return common.SeverityCritical
		}
	case common.TFOMechanismUndetermined:
		if a.early.Failures == 0 && !a.noCookieEver && !a.cookieGrantedNow() {
			return common.SeverityInfo
		}
	}
	return common.SeverityWarning
}

// locationPhrase is the location for a verdict sentence (a trailing
// ", inclusive" is closed with a comma so the sentence reads on).
func locationPhrase(loc *common.PathLocation) string {
	if loc == nil {
		return "somewhere on the path (not localised)"
	}
	if strings.HasSuffix(loc.Description, ", inclusive") {
		return loc.Description + ","
	}
	return loc.Description
}

func tfoVerdictText(mech string, a *tfoAnalysis, loc *common.PathLocation) string {
	if a.cookieGrantedNow() && mech != common.TFOMechanismServerDisabled {
		if a.dataAcked == 0 {
			return fmt.Sprintf("The server grants TCP Fast Open cookies now, but acknowledged the SYN data of none of the %d connections that sent any.", a.dataNotAcked)
		}
		s := fmt.Sprintf("The server grants TCP Fast Open cookies now: %d of %d connections got their SYN data acknowledged", a.dataAcked, a.tfoTrials)
		if a.dataNotAcked > 0 {
			s += fmt.Sprintf(", %d did not", a.dataNotAcked)
		}
		return s + ". The first connection to a server always goes without data, to ask for the cookie."
	}
	e, p := common.FormatRatePercent(a.early), common.FormatRatePercent(a.plain)
	switch mech {
	case common.TFOMechanismEarlyResponseRace:
		return fmt.Sprintf("A stateful middlebox %s mishandles server data that arrives before the client's handshake ACK: it loses the window scale and drops the upload beyond one receive window. %s of TCP Fast Open uploads with the request in the SYN stall; plain TCP %s.",
			locationPhrase(loc), e, p)
	case common.TFOMechanismSYNDataDropped:
		return fmt.Sprintf("SYNs carrying data are dropped or their data is not acknowledged %s: %s of TCP Fast Open connections failed; plain TCP %s.",
			locationPhrase(loc), e, p)
	case common.TFOMechanismOptionStripped:
		return fmt.Sprintf("No TCP Fast Open cookie is granted because the TFO option (TCP option 34) is stripped from the SYN %s; every TFO connection falls back to a normal handshake.",
			locationPhrase(loc))
	case common.TFOMechanismServerDisabled:
		return "The server does not accept TCP Fast Open (its kernel or listener has it off), so every TFO connection falls back to a normal handshake; the path was not at fault."
	case common.TFOMechanismPathLoss:
		return fmt.Sprintf("TCP Fast Open and plain TCP fail alike (TFO %s, plain %s): the problem is loss on the path, not TFO-specific.", e, p)
	case common.TFOMechanismNotReproduced:
		if a.early.Trials == 0 {
			return "No TCP Fast Open trial completed, so nothing could be reproduced."
		}
		if a.plain.Trials == 0 {
			return fmt.Sprintf("No TCP Fast Open failure reproduced: %s of TFO trials failed; TFO works on this path now.", e)
		}
		return fmt.Sprintf("No TCP Fast Open failure reproduced: %s of TFO trials failed (plain %s); TFO works on this path now.", e, p)
	}
	if a.noCookieEver && a.blackhole {
		return "The kernel's TCP Fast Open blackhole detection has disabled active TFO on this host, so no trial could carry SYN data; the trials cannot measure the path until net.ipv4.tcp_fastopen_blackhole_timeout_sec has passed."
	}
	if a.noCookieEver {
		return "No TCP Fast Open cookie was ever granted, and the hop walk could not show where the option is lost: the server may have TFO off (older servers do not report it) or a box past the last hop that quotes the full SYN strips it."
	}
	if a.early.Failures > 0 {
		why := "the mechanism arms were inconclusive"
		if !a.significant() {
			why = "the difference from plain TCP is not significant"
		}
		return fmt.Sprintf("TCP Fast Open connections failed in %s of trials (plain TCP %s), but %s.", e, p, why)
	}
	return "The investigation could not determine whether TCP Fast Open fails on this path."
}

// walkSummary digests the hop walk.
type walkSummary struct {
	ran     bool
	destTTL int
	// TTLs whose tfo-syn quote kept / lost the TFO option, quoted only
	// 8 bytes, or stayed silent.
	kept, stripped, short, silent []int
	// firstStripped is the first TTL whose full quote lacked the option,
	// lastKept the last TTL before it whose quote had it.
	firstStripped, lastKept int
	// tfoSilentHop is the first TTL from which TFO SYNs went unanswered
	// while plain SYNs were answered (and stayed so beyond it).
	tfoSilentHop int
	// truncatedHop is the first TTL whose full quote held less SYN data
	// than other hops quoted.
	truncatedHop int
	payloadLen   int
	// rejectedHop is the first TTL at which a TFO SYN was refused with an
	// ICMP error other than Time Exceeded (destination unreachable,
	// administratively prohibited) while the plain SYN was not; rejectedBy
	// and rejectedHow name the sender and the error. rejectedAt is the
	// walk hop with the sender's address (it forwarded the plain SYNs),
	// which places the filter more exactly; 0 when it never showed.
	rejectedHop, rejectedAt int
	rejectedBy, rejectedHow string
}

func probeOf(h common.PathHop, variant string) *common.HopProbe {
	for i := range h.Probes {
		if h.Probes[i].Variant == variant {
			return &h.Probes[i]
		}
	}
	return nil
}

func answeredOutcome(p *common.HopProbe) bool {
	return p != nil && (p.Outcome == "icmp" || p.Outcome == "synack" || p.Outcome == "rst")
}

// rejectedByICMP reports a probe refused with an ICMP error other than
// Time Exceeded: the walk records those as outcome "icmp" with the type
// and code in Error.
func rejectedByICMP(p *common.HopProbe) bool {
	return p != nil && p.Outcome == "icmp" && p.Error != ""
}

func summarizeWalk(hops []common.PathHop) walkSummary {
	w := walkSummary{ran: len(hops) > 0}
	hs := sortedHops(hops)
	for _, h := range hs {
		if h.Destination && w.destTTL == 0 {
			w.destTTL = h.TTL
		}
		if w.rejectedHop == 0 && !rejectedByICMP(probeOf(h, "plain-syn")) {
			for _, v := range []string{"tfo-syn", "tfo-nocookie-syn"} {
				if rp := probeOf(h, v); rejectedByICMP(rp) {
					w.rejectedHop, w.rejectedBy, w.rejectedHow = h.TTL, rp.Addr, rp.Error
					break
				}
			}
		}
		p := probeOf(h, "tfo-syn")
		if p == nil || rejectedByICMP(p) {
			continue
		}
		switch {
		case p.Outcome == "silent":
			w.silent = append(w.silent, h.TTL)
		case p.Outcome == "icmp" && p.FastOpenOption == nil:
			w.short = append(w.short, h.TTL)
		case p.Outcome == "icmp" && *p.FastOpenOption:
			w.kept = append(w.kept, h.TTL)
		case p.Outcome == "icmp":
			w.stripped = append(w.stripped, h.TTL)
		}
		if q := p.Quoted; p.Outcome == "icmp" && q != nil && q.Options != nil && p.QuoteLen < fullQuoteLen && q.PayloadLen > w.payloadLen {
			w.payloadLen = q.PayloadLen
		}
	}
	if len(w.stripped) > 0 {
		w.firstStripped = w.stripped[0]
		for _, t := range w.kept {
			if t < w.firstStripped {
				w.lastKept = t
			}
		}
	}
	if w.rejectedHop > 0 && w.rejectedBy != "" {
		for _, h := range hs {
			if h.Addr == w.rejectedBy && h.TTL <= w.rejectedHop {
				w.rejectedAt = h.TTL
				break
			}
		}
	}
	if w.payloadLen > 0 {
		for _, h := range hs {
			p := probeOf(h, "tfo-syn")
			if p == nil || p.Outcome != "icmp" || p.Quoted == nil || p.Quoted.Options == nil || p.QuoteLen >= fullQuoteLen {
				continue
			}
			if p.Quoted.PayloadLen >= 0 && p.Quoted.PayloadLen < w.payloadLen {
				w.truncatedHop = h.TTL
				break
			}
		}
	}

	for i, h := range hs {
		plain, tfo := probeOf(h, "plain-syn"), probeOf(h, "tfo-syn")
		if !answeredOutcome(plain) || tfo == nil || tfo.Outcome != "silent" {
			continue
		}
		vanished := true
		for _, h2 := range hs[i+1:] {
			if answeredOutcome(probeOf(h2, "plain-syn")) && answeredOutcome(probeOf(h2, "tfo-syn")) {
				vanished = false
				break
			}
		}
		if vanished {
			w.tfoSilentHop = h.TTL
			break
		}
	}
	return w
}

// fullQuoteLen: a quote this long or longer may have been cut by the
// router's quoting limit (RFC 1812: up to 576 bytes of ICMP datagram), so
// a short payload in it is not evidence of truncation on the path.
const fullQuoteLen = 500

// raceThreshold is the race gap that best separates stalled from healthy
// tfo_early trials: the box's round trip from this host.
type raceThreshold struct {
	ThresholdUs float64
	// Explained is how many of N timed trials the threshold classifies
	// correctly (stalled below it, healthy above).
	Explained, N     int
	Stalled, Healthy int
	// Below / Above count the timed trials on either side of the
	// threshold; BelowStalled / AboveHealthy those that fit it.
	Below, BelowStalled, Above, AboveHealthy int
}

// separates reports whether there are trials on both sides. With all of
// them on one, the threshold is only the end of the range that was timed
// and places nothing.
func (r *raceThreshold) separates() bool { return r != nil && r.Below > 0 && r.Above > 0 }

func raceGapThreshold(trials []trialRun) *raceThreshold {
	type pt struct {
		g       float64
		stalled bool
	}
	var pts []pt
	r := &raceThreshold{}
	for _, t := range trials {
		if t.Arm != common.TFOArmEarly || t.RaceGapUs == nil {
			continue
		}
		switch t.Outcome {
		case common.TrialStalled:
			pts = append(pts, pt{*t.RaceGapUs, true})
			r.Stalled++
		case common.TrialHealthy:
			pts = append(pts, pt{*t.RaceGapUs, false})
			r.Healthy++
		}
	}
	r.N = len(pts)
	if r.N == 0 {
		return nil
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].g < pts[j].g })

	best, bestCut := -1, 0
	for cut := 0; cut <= len(pts); cut++ {
		if cut > 0 && cut < len(pts) && pts[cut-1].g == pts[cut].g {
			continue // no threshold lies between equal gaps
		}
		ok := 0
		for i, p := range pts {
			if (i < cut) == p.stalled {
				ok++
			}
		}
		if ok > best {
			best, bestCut = ok, cut
		}
	}
	r.Explained = best
	switch {
	case bestCut == 0:
		r.ThresholdUs = pts[0].g
	case bestCut == len(pts):
		r.ThresholdUs = pts[len(pts)-1].g
	default:
		r.ThresholdUs = (pts[bestCut-1].g + pts[bestCut].g) / 2
	}
	// By the cut, not by the threshold: at either end of the range that is
	// the gap of a trial, which lies on the side the cut put it.
	for i, p := range pts {
		switch {
		case i < bestCut:
			r.Below++
			if p.stalled {
				r.BelowStalled++
			}

		default:
			r.Above++
			if !p.stalled {
				r.AboveHealthy++
			}
		}
	}
	return r
}

// serverEvidenceSummary digests the server's per-connection views.
type serverEvidenceSummary struct {
	trials int
	// SYN as received by the server, for TFO trials whose SYN carried data.
	synSeen, synIntact int
	optionMissing      int
	mismatches         []string
	// Stalled trials with both ends' segment counts.
	stalledCompared   int
	missingSegs       int64
	hostDropped       int64
	hostDroppedKnown  int
	location          *common.PathLocation
	acceptedMismatch  int
	acceptedCompared  int
	findings          []string
	summary           string
	pathLossConfirmed bool
}

func summarizeServerEvidence(trials []trialRun, hops []common.PathHop, metrics *tcpMetricsInfo) serverEvidenceSummary {
	var s serverEvidenceSummary
	mismatch := map[string]int{}
	for _, t := range trials {
		sv := t.Server
		if sv == nil {
			continue
		}
		s.trials++
		tfoData := t.SYNData != nil && *t.SYNData
		if sv.FastOpenAccepted != nil && t.SYNData != nil {
			s.acceptedCompared++
			if *sv.FastOpenAccepted != *t.SYNData {
				s.acceptedMismatch++
			}
		}
		// The no-cookie arm's SYN has data and, on purpose, no TFO option.
		if syn := sv.SYN; syn != nil && armUsesTFO(t.Arm) && t.Arm != common.TFOArmNoCookie && tfoData {
			s.synSeen++
			ok := true
			switch {
			case syn.Options == nil || !syn.Options.FastOpen:
				s.optionMissing++
				mismatch["the TFO option was missing"]++
				ok = false

			case syn.Options.FastOpenCookieLen == 0:
				mismatch["the TFO cookie was missing"]++
				ok = false
			}
			if syn.PayloadLen >= 0 && t.SYNBytes > 0 && !synDataAsSent(syn.PayloadLen, t, sv, metrics) {
				mismatch[fmt.Sprintf("SYN data %d B arrived as %d B", t.SYNBytes, syn.PayloadLen)]++
				ok = false
			}
			if syn.Options != nil && syn.Options.WScale >= 0 && t.RcvWScale > 0 && syn.Options.WScale != int(t.RcvWScale) {
				mismatch[fmt.Sprintf("window scale %d sent, %d received", t.RcvWScale, syn.Options.WScale)]++
				ok = false
			}
			if ok {
				s.synIntact++
			}
		}
		if t.Outcome == common.TrialStalled && sv.TCP.SegmentCounts() && t.ClientDataSegsOut > 0 {
			s.stalledCompared++
			if miss := int64(t.ClientDataSegsOut - t.ServerDataSegsIn); miss > 0 {
				s.missingSegs += miss
			}

			if sv.Host != nil && sv.OverIPv4() {
				s.hostDroppedKnown++
				if d := sv.Host.HostDroppedPackets(); d > 0 {
					s.hostDropped += d
				}
			}
		}
	}
	for m, n := range mismatch {
		s.mismatches = append(s.mismatches, fmt.Sprintf("%s (%d trials)", m, n))
	}
	sort.Strings(s.mismatches)
	if s.trials == 0 {
		return s
	}
	var parts []string
	if s.synSeen > 0 {
		switch {
		case s.synIntact == s.synSeen:
			s.findings = append(s.findings, fmt.Sprintf("The server received the TFO SYN intact in %d of %d trials (option 34 with cookie, the SYN data and window scale as sent).", s.synIntact, s.synSeen))

		default:
			s.findings = append(s.findings, fmt.Sprintf("The server received %d of %d TFO SYNs altered: %s.", s.synSeen-s.synIntact, s.synSeen, strings.Join(s.mismatches, "; ")))
		}
		parts = append(parts, fmt.Sprintf("SYN intact %d/%d", s.synIntact, s.synSeen))
	}
	if s.acceptedMismatch > 0 {
		s.findings = append(s.findings, fmt.Sprintf("In %d of %d trials the server's TFO verdict disagreed with the client's.", s.acceptedMismatch, s.acceptedCompared))
	}
	if s.stalledCompared > 0 {
		parts = append(parts, fmt.Sprintf("%d stalled flows: %d data segments missing", s.stalledCompared, s.missingSegs))
		switch {
		case s.missingSegs > 0 && s.hostDroppedKnown > 0 && s.hostDropped*10 >= s.missingSegs*8:

			s.location = newLocation(lastAnsweringHop(hops), common.HopDestination, hops, "server-assisted counters")
			s.findings = append(s.findings, fmt.Sprintf("In the stalled flows %d data segments never reached the server's TCP, and the server host's IP layer dropped %d packets meanwhile: its own firewall/conntrack drops them.", s.missingSegs, s.hostDropped))
		case s.missingSegs > 0:
			s.pathLossConfirmed = true
			msg := fmt.Sprintf("In the stalled flows %d data segments the client sent never reached the server", s.missingSegs)
			if s.hostDroppedKnown > 0 {
				msg += fmt.Sprintf(" and the server host dropped only %d packets: they were lost on the path, not by the server host", s.hostDropped)
			}
			s.findings = append(s.findings, msg+".")
		}
	}
	s.summary = strings.Join(parts, "; ")
	return s
}

// Linux SYN-data sizing (net/ipv4/tcp_output.c tcp_send_syn_data): the
// MSS clamp is the MSS the TFO cache holds for the server, or
// TCP_MSS_DEFAULT when it holds none; the SYN carries at most the MSS of
// the path MTU under that clamp, less MAX_TCP_OPTION_SPACE, which the
// kernel reserves for options middleboxes may add.
const (
	linuxTCPMSSDefault     = 536
	linuxMaxTCPOptionSpace = 40
	tcpHeaderLen           = 20
	ipv4HeaderLen          = 20
	ipv6HeaderLen          = 40
)

// synDataAsSent reports whether the server's SYN payload of got bytes is
// what the client's kernel put in the SYN for a first write of
// t.SYNBytes. A write longer than the kernel's SYN-data limit is cut to
// that limit, the rest following the handshake, so a SYN that arrives at
// exactly the limit is as sent. The limit uses the cached MSS and the
// path MTU at the trial's end; the MTU the SYN left under may have been
// larger, so the limit from the cached MSS alone counts too. Without the
// cache entry the limit is unknown and a shorter, non-empty SYN payload is
// given the benefit of the doubt.
func synDataAsSent(got int, t trialRun, sv *common.ServerConnInfo, m *tcpMetricsInfo) bool {
	if got == t.SYNBytes {
		return true
	}
	if got > t.SYNBytes || got == 0 {
		return false
	}
	if m == nil || !m.Found {
		return true
	}
	clamp := m.FastOpenMSS
	if clamp <= 0 {
		clamp = linuxTCPMSSDefault
	}
	caps := []int{clamp - linuxMaxTCPOptionSpace}
	if t.Final != nil && t.Final.PMTU > 0 {
		hdr := ipv4HeaderLen + tcpHeaderLen
		if !sv.OverIPv4() {
			hdr = ipv6HeaderLen + tcpHeaderLen
		}
		caps = append(caps, min(clamp, int(t.Final.PMTU)-hdr)-linuxMaxTCPOptionSpace)
	}
	for _, c := range caps {
		if c > 0 && got == min(t.SYNBytes, c) {
			return true
		}
	}
	return false
}

func lastAnsweringHop(hops []common.PathHop) int {
	last := 0
	for _, h := range hops {
		if h.Addr != "" && !h.Destination && h.TTL > last {
			last = h.TTL
		}
	}
	return last
}

// flowResult is the flow-stickiness test's outcome.
type flowResult struct {
	behaviour            string
	affected             *common.RateEstimate
	ports, mixed, failed int
}

// classifyFlows groups the tfo_early trials of the pinned source ports
// (including the trial that first used the port): a port with both
// outcomes means the failure is per connection; every port uniform with
// both kinds of port present means per-flow load balancing with a bad
// member (flow-sticky).
func classifyFlows(trials []trialRun, crit string) flowResult {
	pinned := map[int]bool{}
	for _, t := range trials {
		if t.Pinned && t.Arm == common.TFOArmEarly && t.LocalPort > 0 {
			pinned[t.LocalPort] = true
		}
	}
	var r flowResult
	if len(pinned) == 0 {
		return r
	}
	type tally struct{ fail, ok int }
	byPort := map[int]*tally{}
	for _, t := range trials {
		if t.Arm != common.TFOArmEarly || !pinned[t.LocalPort] {
			continue
		}

		if crit == failStall && t.SYNData != nil && !*t.SYNData {
			continue
		}
		f, counted := trialFailed(t.InvestigationTrial, crit)
		if !counted || t.Outcome == common.TrialConnectFailed {
			continue
		}
		tl := byPort[t.LocalPort]
		if tl == nil {
			tl = &tally{}
			byPort[t.LocalPort] = tl
		}
		switch {
		case f:
			tl.fail++

		default:
			tl.ok++
		}
	}
	for _, tl := range byPort {
		if tl.fail+tl.ok < 2 {
			continue
		}
		r.ports++
		switch {
		case tl.fail > 0 && tl.ok > 0:
			r.mixed++
		case tl.fail > 0:
			r.failed++
		}
	}
	switch {
	case r.ports == 0:
		r.behaviour = common.FlowUndetermined
	case r.mixed > 0:
		r.behaviour = common.FlowPerConnection
	case r.failed > 0 && r.failed < r.ports:
		r.behaviour = common.FlowSticky
		est := common.NewRateEstimate("flows", "share of flows (source ports) that fail", r.failed, r.ports)
		r.affected = &est
	default:
		r.behaviour = common.FlowUndetermined
	}
	return r
}

// mechanismArmShort names the mechanism arms in the technique summary.
var mechanismArmShort = map[string]string{
	common.TFOArmSplit:      "split",
	common.TFOArmDelayedAck: "ACK held",
	common.TFOArmCookieOnly: "cookie-only",
	common.TFOArmNoCookie:   "no-cookie",
}

// annotateTechniques adds the verdict's per-technique summaries.
func annotateTechniques(ts []common.TechniqueResult, a *tfoAnalysis) []common.TechniqueResult {
	out := append([]common.TechniqueResult(nil), ts...)
	for i := range out {
		t := &out[i]
		if t.Status != common.TechniqueRan || t.Summary != "" {
			continue
		}
		switch t.Name {
		case "ab-trials":
			t.Summary = fmt.Sprintf("%d of %d TFO trials failed, %d of %d plain", a.early.Failures, a.early.Trials, a.plain.Failures, a.plain.Trials)
		case "server-evidence":
			t.Summary = a.server.summary
		case "pcap-race-timing":
			switch {
			case a.race.separates():
				t.Summary = fmt.Sprintf("threshold %.0f us explains %d of %d timed trials", a.race.ThresholdUs, a.race.Explained, a.race.N)
			case a.race != nil:
				t.Summary = fmt.Sprintf("no threshold separates the %d timed trials", a.race.N)
			}
		case "flow-stickiness":
			t.Summary = fmt.Sprintf("%d ports: %d mixed, %d always failing", a.flows.ports, a.flows.mixed, a.flows.failed)
		case "mechanism-arms":
			var parts []string
			for _, r := range []common.RateEstimate{a.split, a.delayed, a.cookieOnly, a.noCookie} {
				if r.Trials > 0 {
					parts = append(parts, fmt.Sprintf("%s %d/%d", mechanismArmShort[r.Arm], r.Failures, r.Trials))
				}
			}
			t.Summary = strings.Join(parts, ", ")
		case "ack-ttl-test":
			var parts []string
			for _, l := range a.ackLevels {
				parts = append(parts, fmt.Sprintf("TTL %d: %d/%d", l.TTL, l.Failures, l.Trials))
			}
			t.Summary = strings.Join(parts, ", ")
		}
	}
	return out
}

// tfoFindings lists the supporting observations, most important first.
func tfoFindings(ev *tfoEvidence, a *tfoAnalysis, mech string, loc *common.PathLocation) []string {
	var f []string
	what := "stalled"
	switch a.criterion {
	case failSYNData:
		what = "lost their SYN data"
	case failCookie:
		what = "got no cookie"
	}
	if a.early.Trials > 0 {
		s := fmt.Sprintf("TFO with the request in the SYN %s in %s of trials", what, common.FormatRatePercent(a.early))
		switch {
		case a.plain.Trials > 0:
			s += "; plain TCP in " + common.FormatRatePercent(a.plain)
		case a.criterion == failCookie:
			s += " (a plain connection never asks for a cookie, so no plain control ran)"
		}
		if a.pValue != nil {
			s += "; one-sided Fisher " + formatP(*a.pValue)
		}
		f = append(f, s+".")
	}
	if a.split.Trials > 0 || a.delayed.Trials > 0 {
		var parts []string
		if a.delayed.Trials > 0 {
			parts = append(parts, fmt.Sprintf("holding back the handshake ACK (TCP_QUICKACK=0) %s %d of %d TFO uploads", what, a.delayed.Failures, a.delayed.Trials))
		}
		if a.split.Trials > 0 {
			parts = append(parts, fmt.Sprintf("putting only %d request bytes in the SYN (no early response possible) %s %d of %d", trialSplitBytes, what, a.split.Failures, a.split.Trials))
		}
		s := strings.Join(parts, "; ")
		if mech == common.TFOMechanismEarlyResponseRace {
			s += ": the failure needs the server's data to overtake the handshake ACK"
		}
		f = append(f, upperFirst(s)+".")
	}
	if a.cookieOnly.Trials > 0 || a.noCookie.Trials > 0 {
		var parts []string
		if a.cookieOnly.Trials > 0 {
			parts = append(parts, fmt.Sprintf("cookie-only SYNs (no data) %s %d of %d", what, a.cookieOnly.Failures, a.cookieOnly.Trials))
		}
		if a.noCookie.Trials > 0 {
			nf := 0
			for _, t := range ev.Trials {
				if t.Arm == common.TFOArmNoCookie && t.FastOpenClientFail == common.FastOpenFailDataNotAcked {
					nf++
				}
			}
			s := fmt.Sprintf("SYN data without a cookie %s %d of %d", what, a.noCookie.Failures, a.noCookie.Trials)
			if nf > 0 {
				s += fmt.Sprintf(" (the server did not accept it without a cookie in %d)", nf)
			}
			parts = append(parts, s)
		}
		f = append(f, upperFirst(strings.Join(parts, "; "))+".")
	}
	if n, m := fingerprintCount(ev.Trials); n > 0 {
		f = append(f, fmt.Sprintf("In %d of %d stalled trials the upload stopped at the SYN data plus one server receive window (the first window the box let through): the window-scale-loss fingerprint.", n, m))
	}
	if len(a.ackLevels) > 0 {
		var parts []string
		for _, l := range a.ackLevels {
			addr := hopAddr(ev.Hops, l.TTL)
			if addr != "" {
				addr = " (" + addr + ")"
			}
			parts = append(parts, fmt.Sprintf("TTL %d%s: %d of %d stalled", l.TTL, addr, l.Failures, l.Trials))
		}
		s := "Handshake ACK sent with a limited TTL: " + strings.Join(parts, ", ")
		if loc != nil && loc.Method == "handshake-ACK TTL test" && loc.AfterHop == common.HopThisHost && loc.UpToHop == 1 {
			s += ". Unlike a held-back ACK, one that expires at hop 1 does not make every upload stall, so the box sees the ACK before it expires: it is the first-hop router or a firewall/bridge on this host's own segment"
		}
		f = append(f, s+".")
	}
	if r := a.race; r.separates() {
		s := fmt.Sprintf("Race timing at the NIC: of the trials whose server data arrived less than %.0f us after the handshake ACK left, %d of %d stalled; of the later ones %d of %d stayed healthy, so the box sits about %.0f us (round trip) from this host",
			r.ThresholdUs, r.BelowStalled, r.Below, r.AboveHealthy, r.Above, r.ThresholdUs)
		if h1 := firstAnsweringHop(ev.Hops); h1 != nil && h1.RTTMs > 0 {
			s += fmt.Sprintf("; hop %d (%s) answers in %.0f us", h1.TTL, h1.Addr, h1.RTTMs*1000)
			switch {
			case r.ThresholdUs < 25:
				s += ", so a box this close is more likely a bridge or firewall on this host"

			case r.ThresholdUs <= h1.RTTMs*1000:
				s += ", consistent with the box being that router"
			}
		}
		f = append(f, s+".")
	}
	f = append(f, walkFindings(a.walk, ev.Hops)...)
	f = append(f, a.server.findings...)
	switch a.flows.behaviour {
	case common.FlowPerConnection:
		f = append(f, fmt.Sprintf("Re-using the same source port gave both outcomes on %d of %d ports: the failure is decided per connection (a race), not by a per-flow hash (ECMP/LAG).", a.flows.mixed, a.flows.ports))
	case common.FlowSticky:
		f = append(f, fmt.Sprintf("Each source port either always or never failed (%d of %d ports always failed): per-flow load balancing with one bad member (ECMP, LAG or a firewall cluster).", a.flows.failed, a.flows.ports))
	}
	if a.tls.Trials > 0 {
		s := fmt.Sprintf("TLS with TFO %s in %d of %d trials", what, a.tls.Failures, a.tls.Trials)
		if a.tlsPlain.Trials > 0 {
			s += fmt.Sprintf(" (without TFO %d of %d)", a.tlsPlain.Failures, a.tlsPlain.Trials)
		}
		if mech == common.TFOMechanismEarlyResponseRace && a.tls.Failures*2 < a.tls.Trials {
			s += ": the server's TLS first flight comes later, so it rarely wins the race"
		}
		f = append(f, s+".")
	}
	if m := ev.Metrics; m != nil {
		addr := ev.Address
		switch {
		case !m.Found:
			f = append(f, fmt.Sprintf("The kernel's TCP metrics cache has no entry for %s (no TFO cookie cached).", addr))

		default:
			s := fmt.Sprintf("Kernel TFO cache for %s (ip tcp_metrics): ", addr)
			switch {
			case m.CookieLen > 0:
				s += fmt.Sprintf("cookie cached (%d B)", m.CookieLen)

			default:
				s += "no cookie cached"
			}
			if m.FastOpenMSS > 0 {
				s += fmt.Sprintf(", fo_mss %d", m.FastOpenMSS)
			}
			switch {
			case m.SYNDrops > 0:
				s += fmt.Sprintf(", %d SYN-data drops recorded (last %s ago)", m.SYNDrops, m.LastSYNDropAge.Round(time.Second))

			default:
				s += ", no SYN-data drops recorded"
			}
			f = append(f, s+".")
		}
	}
	if mech == common.TFOMechanismEarlyResponseRace {
		f = append(f, "The rate depends on how fast the server answers and how loaded this host is: a faster server loses the race more often, so expect it to vary between runs.")
	}
	f = append(f, ev.Notes...)
	return f
}

func fingerprintCount(trials []trialRun) (matching, stalled int) {
	for _, t := range trials {
		if t.Arm != common.TFOArmEarly || t.Outcome != common.TrialStalled {
			continue
		}
		stalled++
		if stallFingerprint(t) {
			matching++
		}
	}
	return matching, stalled
}

func firstAnsweringHop(hops []common.PathHop) *common.PathHop {
	for _, h := range sortedHops(hops) {
		if h.Addr != "" && h.RTTMs > 0 {
			hh := h
			return &hh
		}
	}
	return nil
}

// walkFindings describes what the quoted TFO SYNs showed.
func walkFindings(w walkSummary, hops []common.PathHop) []string {
	if !w.ran {
		return nil
	}
	var parts []string
	list := func(ttls []int) string {
		s := make([]string, len(ttls))
		for i, t := range ttls {
			s[i] = fmt.Sprintf("%d", t)
		}
		return strings.Join(s, ", ")
	}
	if len(w.kept) > 0 {
		s := "the TFO SYN reached hop"
		if len(w.kept) > 1 {
			s += "s"
		}
		s += " " + list(w.kept) + " with option 34"
		if w.payloadLen > 0 && w.truncatedHop == 0 {
			s += fmt.Sprintf(" and its %d B of data intact", w.payloadLen)
		}
		parts = append(parts, s)
	}
	if len(w.stripped) > 0 {
		parts = append(parts, "hop "+list(w.stripped)+" quoted it without the option")
	}
	if len(w.short) > 0 {
		parts = append(parts, "hop "+list(w.short)+" quoted only 8 bytes (cannot tell)")
	}
	if len(w.silent) > 0 {
		parts = append(parts, "hop "+list(w.silent)+" stayed silent")
	}
	if w.truncatedHop > 0 {
		parts = append(parts, fmt.Sprintf("hop %d quoted less SYN data than earlier hops", w.truncatedHop))
	}
	if w.tfoSilentHop > 0 {
		parts = append(parts, fmt.Sprintf("from TTL %d TFO SYNs went unanswered while plain SYNs were answered", w.tfoSilentHop))
	}
	if w.rejectedHop > 0 {
		by := w.rejectedBy
		if by == "" {
			by = "an unknown sender"
		}
		parts = append(parts, fmt.Sprintf("from TTL %d TFO SYNs were rejected by %s (%s) while plain SYNs passed", w.rejectedHop, by, w.rejectedHow))
	}
	switch {
	case w.destTTL > 0:
		parts = append(parts, fmt.Sprintf("the server answered at TTL %d", w.destTTL))

	default:
		parts = append(parts, "the walk did not reach the server")
	}
	return []string{"SYN TTL walk: " + strings.Join(parts, "; ") + "."}
}

// tfoFixes are the suggestions, most effective first.
func tfoFixes(ev *tfoEvidence, a *tfoAnalysis, mech string, loc *common.PathLocation) []string {
	device := "the stateful router/firewall on the path"
	if loc != nil {
		switch {
		case loc.UpToHop == 1 && loc.AfterHop == common.HopThisHost && loc.UpToAddr != "":
			device = fmt.Sprintf("the stateful device %s (likely router/firewall %s, or a firewall on this host's own segment)", loc.Description, loc.UpToAddr)
		case loc.UpToHop == common.HopDestination:
			device = "the firewall on the server host or just before it (" + loc.Description + ")"
		default:
			device = "the stateful device " + loc.Description
		}
	}
	server := ev.Address
	clientWorkaround := fmt.Sprintf("Client workaround: run netsplain with --use-tcp-fast-open=false; system-wide, `ip tcp_metrics delete %s` and clear bit 0x1 of net.ipv4.tcp_fastopen (e.g. sysctl -w net.ipv4.tcp_fastopen=0) on this host.", server)
	switch mech {
	case common.TFOMechanismEarlyResponseRace:
		return []string{
			fmt.Sprintf("Update the firmware/OS of %s, or relax its TCP window tracking (Linux/netfilter: sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=1, or narrow the rule that drops conntrack INVALID packets).", device),
			clientWorkaround,
			"Server workaround: delay the first reply until the client's handshake ACK has arrived (this gives up TFO's one-round-trip response).",
			"Re-test after any change: the failure is a race, so its rate depends on how fast the server answers.",
		}
	case common.TFOMechanismSYNDataDropped:
		return []string{
			fmt.Sprintf("Update or reconfigure %s to pass TCP SYNs that carry data (RFC 7413).", device),
			clientWorkaround,
		}
	case common.TFOMechanismOptionStripped:
		return []string{
			fmt.Sprintf("Have %s stop stripping TCP option 34 (TCP Fast Open) from SYNs.", device),
			"Until then TFO cannot work on this path: --use-tcp-fast-open=false avoids the wasted cookie requests.",
		}
	case common.TFOMechanismServerDisabled:
		hint := ""
		if ev.Probe != nil && ev.Probe.Server != nil {
			hint = ev.Probe.Server.FastOpen.ServerFixHint()
		}
		if hint == "" {
			hint = "on the server: make net.ipv4.tcp_fastopen include 0x2 and check its log for the TCP_FASTOPEN listener error"
		}
		return []string{upperFirst(hint) + "."}
	case common.TFOMechanismPathLoss:
		return []string{"Not TCP Fast Open specific: investigate general loss on the path (see the UDP, MTU and bufferbloat results)."}
	case common.TFOMechanismUndetermined:
		if a.noCookieEver && a.blackhole {
			return []string{
				"Wait for net.ipv4.tcp_fastopen_blackhole_timeout_sec to pass (or set it to 0 to stop the kernel disabling TFO) and re-run with --investigate to localise the drop.",
				clientWorkaround,
			}
		}
		if a.noCookieEver {
			return []string{
				"Check the server's net.ipv4.tcp_fastopen includes 0x2 (or upgrade it to a netsplain build that reports its TFO readiness).",
				"If the server is TFO-ready, a box past the last hop that quotes the full SYN strips option 34: re-run with root for a capture.",
			}
		}
		if a.cookieGrantedNow() {
			return []string{"Run the tests again: with a cookie granted, the investigation looks into the SYN data.", clientWorkaround}
		}
		if a.early.Failures > 0 {
			return []string{"Re-run with --investigate (as root for the packet-capture tier) to collect more trials.", clientWorkaround}
		}
	}
	return nil
}

func formatP(p float64) string {
	switch {
	case p < 0.001:
		return "p < 0.001"
	case p >= 0.995:
		return "p = 1"
	}
	return fmt.Sprintf("p = %.3f", p)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

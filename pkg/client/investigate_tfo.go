package client

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// tfoPathMode is the TCP Fast Open path investigation: it measures how
// often TFO connections fail compared with plain ones (adaptive randomised
// A/B trials with Wilson intervals), what mechanism breaks them (split
// request, delayed handshake ACK, cookie-only and no-cookie arms), whether
// the failure follows the 5-tuple, and where on the path it happens
// (SYN TTL walk, handshake-ACK TTL test, server-assisted evidence, and the
// privileged pcap race timing when available), then writes the verdict.
//
// Every technique records whether it ran, was skipped, unavailable, not
// applicable or ran out of budget, with a reason, so the investigation
// degrades gracefully: without server-assisted diagnostics, without root, on a path
// where the failure does not reproduce.
type tfoPathMode struct{}

func (tfoPathMode) Name() string { return common.InvestigationModeTFOPath }

func (tfoPathMode) Detect(c *Client, in *investigationInput) []common.DetectedProblem {
	return detectFastOpenProblems(c, in)
}

// Technique names (common.TechniqueResult.Name), in report order.
const (
	techABTrials       = "ab-trials"
	techMechanismArms  = "mechanism-arms"
	techSYNWalk        = "syn-ttl-walk"
	techAckTTL         = "ack-ttl-test"
	techServerEvidence = "server-evidence"
	techPcapRace       = "pcap-race-timing"
	techTCPMetrics     = "tcp-metrics"
	techStickiness     = "flow-stickiness"
)

// tfoTechniqueTiers lists the techniques in report order with their tier.
var tfoTechniqueTiers = []struct{ name, tier string }{
	{techABTrials, common.TierUnprivileged},
	{techMechanismArms, common.TierUnprivileged},
	{techSYNWalk, common.TierUnprivileged},
	{techAckTTL, common.TierUnprivileged},
	{techServerEvidence, common.TierServerAssisted},
	{techPcapRace, common.TierPrivileged},
	{techTCPMetrics, common.TierUnprivileged},
	{techStickiness, common.TierUnprivileged},
}

// pcapNeedsRoot is the reason the privileged tier gives when it cannot
// open a capture.
const pcapNeedsRoot = "needs root (CAP_NET_RAW) and libpcap"

// tfoBudgetReserve is kept back from the deadline for the verdict.
const tfoBudgetReserve = time.Second

func (tfoPathMode) Run(ctx context.Context, c *Client, in *investigationInput, trigger []common.DetectedProblem, forced bool) (*common.TestResult, error) {
	start := time.Now()
	res := newInvestigationResult(common.InvestigationModeTFOPath, "")
	rep := res.Investigation
	skip := func(reason string) (*common.TestResult, error) {
		rep.Status, rep.Reason = common.InvestigationSkipped, reason
		return res, nil
	}
	if !trialsSupported() || !isTCPFastOpenSupported() {
		return skip(fmt.Sprintf("TCP Fast Open client support is Linux-only (TCP_FASTOPEN_CONNECT, TCP_INFO); this host runs %s", runtime.GOOS))
	}
	if c.fastOpenDisabledByConfig() {
		return skip("TCP Fast Open is disabled by --use-tcp-fast-open=false")
	}
	if host := common.ReadFastOpenHostInfo(); host.ClientEnabled != nil && !*host.ClientEnabled {
		return skip(fmt.Sprintf("this host's kernel does not send TCP Fast Open (net.ipv4.tcp_fastopen=%d lacks 0x1); fix: %s", host.Sysctl, host.ClientFixHint()))
	}
	if in.TCPPort <= 0 {
		return skip("no server TCP port")
	}
	ip, err := resolveInvestigationIP(ctx, in.Address, c.useIPv6)
	if err != nil {
		return skip(fmt.Sprintf("cannot resolve %s: %v", in.Address, err))
	}
	probe := in.Probe
	if probe == nil {
		probe = c.FastOpenReadiness(ctx, in.Address)
	}
	if probe != nil && !probe.Reachable {
		d := net.Dialer{Timeout: tfoTrialConnectTimeout}
		conn, derr := d.DialContext(ctx, "tcp", joinHostPort(ip.String(), in.TCPPort))
		if derr != nil {
			return skip(fmt.Sprintf("server unreachable on %s: %v", joinHostPort(ip.String(), in.TCPPort), derr))
		}
		_ = conn.Close()
	}

	deadline := in.Deadline
	if deadline.IsZero() {
		deadline = start.Add(DefaultInvestigationBudget)
	}
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	r := &tfoRunner{
		ctx:       ctx,
		in:        in,
		ip:        ip,
		addr:      ip.String(),
		port:      in.TCPPort,
		tlsPort:   in.TLSPort,
		probe:     probe,
		criterion: criterionFor(trigger),
		deadline:  deadline,
		rng:       rand.New(rand.NewPCG(uint64(start.UnixNano()), 0x7f0)),
	}
	if probe != nil && probe.Server != nil {
		for _, cp := range probe.Server.Capabilities {
			if cp == common.CapServerConn {
				r.serverConn = true
			}
		}
	}
	if r.port > 0 && r.port <= 65535 {
		r.localIP, _ = localIPForDestination(ip, uint16(r.port))
	}
	for _, t := range tfoTechniqueTiers {
		r.tech = append(r.tech, common.TechniqueResult{Name: t.name, Tier: t.tier})
	}
	r.run()

	ev := &tfoEvidence{
		Address:    in.Address,
		Port:       in.TCPPort,
		Criterion:  r.criterion,
		Trials:     r.trials,
		Hops:       r.hops,
		Probe:      probe,
		Metrics:    r.metrics,
		Techniques: r.tech,
		Notes:      r.notes,
	}
	for _, p := range trigger {
		ev.Trigger = append(ev.Trigger, p.Kind)
	}
	synthesizeTFOVerdict(ev, rep)
	rep.TrafficBytes = r.traffic
	rep.Status, rep.Reason = r.status()
	rep.ElapsedSeconds = time.Since(start).Seconds()
	res.EndTime = time.Now()
	res.Duration = rep.ElapsedSeconds
	return res, nil
}

// criterionFor picks the failure criterion from the problems that
// triggered the run: stalls by default (and when forced).
func criterionFor(trigger []common.DetectedProblem) string {
	kinds := map[string]bool{}
	for _, p := range trigger {
		kinds[p.Kind] = true
	}
	switch {
	case kinds[common.FastOpenProblemStall]:
		return failStall
	case kinds[common.FastOpenProblemSYNDataDropped], kinds[common.FastOpenProblemKernelBlackhole]:
		return failSYNData
	case kinds[common.FastOpenProblemCookieNeverGranted]:
		return failCookie
	}
	return failStall
}

// resolveInvestigationIP returns address as an IP (resolving a host name,
// IPv4 first unless the client prefers IPv6).
func resolveInvestigationIP(ctx context.Context, address string, preferV6 bool) (net.IP, error) {
	host := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if (ip.To4() == nil) == preferV6 {
			return ip, nil
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return ips[0], nil
}

// tfoRunner runs the techniques of one tfo-path investigation within its
// time and traffic budget.
type tfoRunner struct {
	ctx       context.Context
	in        *investigationInput
	ip        net.IP
	addr      string
	port      int
	tlsPort   int
	probe     *common.FastOpenProbe
	criterion string
	deadline  time.Time
	rng       *rand.Rand

	trials  []trialRun
	seq     int
	traffic int64
	minRTT  time.Duration
	// avgTrial / avgTraffic are running estimates of one trial's cost.
	avgTrial   time.Duration
	avgTraffic int64
	// skipResult records that the server does not answer half-close promptly,
	// so healthy trials can avoid repeating that wait.
	skipResult bool
	// serverConn: the server reports its view of each connection.
	serverConn   bool
	stalledViews int
	connFails    int
	aborted      string

	// localIP is this host's source address towards the server.
	localIP net.IP
	race    raceCapture
	hops    []common.PathHop
	metrics *tcpMetricsInfo
	tech    []common.TechniqueResult
	notes   []string
	// abComplete is set when the A/B stop rule was reached.
	abComplete bool
	abAttempts int
	// portUsed is when each local port's last trial ended (flow-stickiness
	// re-uses ports only once their old connection is surely gone).
	portUsed map[int]time.Time
}

func (r *tfoRunner) technique(name string) *common.TechniqueResult {
	for i := range r.tech {
		if r.tech[i].Name == name {
			return &r.tech[i]
		}
	}
	r.tech = append(r.tech, common.TechniqueResult{Name: name})
	return &r.tech[len(r.tech)-1]
}

func setTechnique(t *common.TechniqueResult, status, reason string) {
	t.Status, t.Reason = status, reason
}

// timeLeft is the budget left before the verdict reserve.
func (r *tfoRunner) timeLeft() time.Duration {
	return time.Until(r.deadline) - tfoBudgetReserve
}

// canAfford reports whether n more trials fit the time and traffic budget.
func (r *tfoRunner) canAfford(n int) bool {
	if r.ctx.Err() != nil || r.aborted != "" {
		return false
	}
	per := r.avgTrial
	if per <= 0 {
		per = 400 * time.Millisecond
	}
	if r.timeLeft() < time.Duration(n)*per {
		return false
	}
	traffic := r.avgTraffic
	if traffic <= 0 {
		traffic = int64(tfoTrialUploadBytes) + 32<<10
	}
	return r.traffic+int64(n)*traffic <= tfoTrafficCap
}

// budgetReason says which budget ran out.
func (r *tfoRunner) budgetReason() string {
	switch {
	case r.aborted != "":
		return r.aborted
	case r.ctx.Err() != nil:
		return "investigation budget exhausted"
	case r.traffic >= tfoTrafficCap-int64(tfoTrialUploadBytes):
		return fmt.Sprintf("traffic budget (%d MB) exhausted", tfoTrafficCap>>20)
	}
	return "time budget exhausted"
}

// trial runs one trial and folds its cost into the estimates.
func (r *tfoRunner) trial(sp trialSpec) trialRun {
	r.seq++
	sp.Seq, sp.Addr = r.seq, r.addr
	if sp.Port == 0 {
		sp.Port = r.port
	}
	sp.MinRTT = r.minRTT
	sp.SkipResult = r.skipResult
	if r.serverConn && r.stalledViews < 3 && r.timeLeft() > 20*time.Second {
		sp.WaitResultOnStall = true
	}
	t0 := time.Now()
	tr := runTFOTrial(r.ctx, sp)
	if r.race != nil && !sp.TLS && sp.Port == r.port && tr.LocalPort > 0 && tr.Outcome != common.TrialConnectFailed && tr.Outcome != common.TrialError {
		tr.RaceGapUs = r.race.Gap(tr.LocalPort, 100*time.Millisecond)
	}
	if tr.Traffic == 0 {
		tr.Traffic = int64(tr.BytesAcked)
	}
	r.traffic += tr.Traffic
	if tr.MinRTT > 0 && (r.minRTT == 0 || tr.MinRTT < r.minRTT) {
		r.minRTT = tr.MinRTT
	}
	if tr.ResultChecked && !tr.ResultOnEOF && !r.serverConn {
		r.skipResult = true
	}
	if tr.Server != nil && tr.Outcome == common.TrialStalled {
		r.stalledViews++
	}
	switch tr.Outcome {
	case common.TrialConnectFailed:
		r.connFails++
		if r.connFails >= 5 {
			r.aborted = "the server stopped accepting connections: " + tr.Error
		}
	case common.TrialError:
	default:
		r.connFails = 0
	}
	r.trials = append(r.trials, tr)
	if tr.LocalPort > 0 {
		if r.portUsed == nil {
			r.portUsed = make(map[int]time.Time)
		}
		r.portUsed[tr.LocalPort] = time.Now()
	}
	select {
	case <-r.ctx.Done():
	case <-time.After(tfoTrialGap):
	}
	cost := time.Since(t0)
	switch {
	case r.avgTrial == 0:
		r.avgTrial, r.avgTraffic = cost, tr.Traffic

	default:
		r.avgTrial = (r.avgTrial*7 + cost*3) / 10
		r.avgTraffic = (r.avgTraffic*7 + tr.Traffic*3) / 10
	}
	if r.seq%10 == 0 {
		ef, en := armCounts(r.trials, common.TFOArmEarly, r.criterion, -1)
		pf, pn := armCounts(r.trials, common.TFOArmPlain, r.criterion, -1)
		r.in.Progress("%d trials: TFO %d/%d failed, plain %d/%d", r.seq, ef, en, pf, pn)
	}
	return tr
}

func (r *tfoRunner) shuffle(specs []trialSpec) {
	r.rng.Shuffle(len(specs), func(i, j int) { specs[i], specs[j] = specs[j], specs[i] })
}

// run executes the techniques in the budget order: the A/B minimum, the
// mechanism arms (and TLS arms), the SYN walk, the kernel cache, the ACK
// TTL test, flow stickiness, then the rest of the A/B trials up to the
// stop rule. Server evidence and race timing ride on the trials.
func (r *tfoRunner) run() {
	r.openRace()
	defer r.closeRace()

	r.in.Progress("A/B trials: TFO vs plain TCP")
	r.runAB(false)
	r.runMechanism()
	r.runTLS()
	r.runWalk()
	r.runMetrics()
	r.runAckTTL()
	r.runStickiness()
	r.runAB(true)
	r.finishServerEvidence()
}

// runAB runs randomised blocks of [tfo_early, tfo_early, plain]: up to the
// minimum first, then (finish) until the stop rule or the budget.
func (r *tfoRunner) runAB(finish bool) {
	t := r.technique(techABTrials)
	for r.abBlock(finish) {
	}
	switch {
	case len(r.trials) > 0:
		t.Status = common.TechniqueRan
		t.Reason = ""
		if finish && !r.abComplete {
			t.Reason = "stopped before the stop rule: " + r.budgetReason()
		}

	case finish:
		setTechnique(t, common.TechniqueBudgetExceeded, r.budgetReason())
	}
}

// abBlock runs one randomised A/B block unless the minimum (!finish) or
// the stop rule (finish) is reached or the budget is out, and reports
// whether it ran one.
func (r *tfoRunner) abBlock(finish bool) bool {
	ef, en := armCounts(r.trials, common.TFOArmEarly, r.criterion, -1)
	if r.criterion == failCookie {
		return r.cookieBlock(finish, en)
	}
	if !finish && en >= tfoMinEarlyTrials {
		return false
	}
	if finish && abShouldStop(ef, en, tfoMinEarlyTrials, tfoMaxEarlyTrials, tfoTargetHalfWidth) {
		r.abComplete = true
		return false
	}
	if r.abAttempts > 3*tfoMaxEarlyTrials || !r.canAfford(3) {
		return false
	}
	block := []trialSpec{{Arm: common.TFOArmEarly, TFO: true}, {Arm: common.TFOArmEarly, TFO: true}}
	pf, pn := armCounts(r.trials, common.TFOArmPlain, r.criterion, -1)
	if pf > 0 || pn < tfoPlainCapClean {
		block = append(block, trialSpec{Arm: common.TFOArmPlain})
	}
	r.shuffle(block)
	for _, sp := range block {
		r.abAttempts++
		r.trial(sp)
	}
	return true
}

// cookieBlock is the A/B phase of a cookie-never-granted investigation:
// a few TFO trials to confirm that no cookie comes back, and no plain
// control. A plain connection never asks for a cookie, so its "failure
// rate" and the Fisher p-value against it would be zero and significant by
// construction, and the TFO rate is not a race to estimate: without a
// cookie every TFO connection fails the criterion. The SYN walk and the
// kernel's cookie cache are what localise this problem.
func (r *tfoRunner) cookieBlock(finish bool, en int) bool {
	if finish || en >= tfoCookieTrials {
		r.abComplete = r.abComplete || finish
		return false
	}
	if r.abAttempts > 3*tfoCookieTrials || !r.canAfford(1) {
		return false
	}
	r.abAttempts++
	r.trial(trialSpec{Arm: common.TFOArmEarly, TFO: true})
	return true
}

// runMechanism runs the arms that tell the mechanisms apart.
func (r *tfoRunner) runMechanism() {
	t := r.technique(techMechanismArms)
	ef, _ := armCounts(r.trials, common.TFOArmEarly, r.criterion, -1)
	switch {
	case r.noCookieSoFar():
		setTechnique(t, common.TechniqueNotApplicable, "no TFO cookie is granted, so the TFO variants cannot differ")
		return
	case r.criterion == failCookie:
		setTechnique(t, common.TechniqueNotApplicable, "the problem was a TFO cookie that was not granted, which the TFO variants cannot tell apart")
		return
	case ef == 0:
		setTechnique(t, common.TechniqueNotApplicable, "no TFO failure to explain")
		return
	}
	r.in.Progress("mechanism arms")
	var specs []trialSpec
	for i := 0; i < tfoMechanismTrials; i++ {
		specs = append(specs, trialSpec{Arm: common.TFOArmSplit, TFO: true, SplitBytes: trialSplitBytes})
		if r.criterion == failStall {
			specs = append(specs, trialSpec{Arm: common.TFOArmDelayedAck, TFO: true, DelayedAck: true})
		}
	}
	for i := 0; i < tfoOptionalTrials; i++ {
		specs = append(specs,
			trialSpec{Arm: common.TFOArmCookieOnly, CookieOnly: true},
			trialSpec{Arm: common.TFOArmNoCookie, NoCookie: true})
	}
	r.shuffle(specs)
	for _, sp := range specs {
		if !r.canAfford(1) {
			setTechnique(t, common.TechniqueBudgetExceeded, r.budgetReason())
			return
		}
		r.trial(sp)
	}
	t.Status = common.TechniqueRan
}

// noCookieSoFar reports whether no tfo_early trial got SYN data, every
// one for lack of a cookie.
func (r *tfoRunner) noCookieSoFar() bool {
	n, none := 0, 0
	for _, t := range r.trials {
		if t.Arm != common.TFOArmEarly || t.Outcome == common.TrialError || t.Outcome == common.TrialConnectFailed {
			continue
		}
		n++
		if (t.SYNData == nil || !*t.SYNData) && t.FastOpenClientFail == common.FastOpenFailCookieUnavailable {
			none++
		}
	}
	return n > 0 && none == n
}

// runTLS adds TLS arms (with and without TFO) when the TLS port answers.
func (r *tfoRunner) runTLS() {
	if r.tlsPort <= 0 || !r.canAfford(tfoTLSTrials+tfoTLSPlainTrials) {
		return
	}
	if ok, why := r.tlsReachable(); !ok {
		r.notes = append(r.notes, fmt.Sprintf("TLS port %d %s: the TLS arms were skipped.", r.tlsPort, why))
		return
	}
	var specs []trialSpec
	for i := 0; i < tfoTLSTrials; i++ {
		specs = append(specs, trialSpec{Arm: common.TFOArmTLS, Port: r.tlsPort, TLS: true, TFO: true})
	}
	for i := 0; i < tfoTLSPlainTrials; i++ {
		specs = append(specs, trialSpec{Arm: common.TFOArmTLSPlain, Port: r.tlsPort, TLS: true})
	}
	r.shuffle(specs)
	for _, sp := range specs {
		if !r.canAfford(1) {
			return
		}
		r.trial(sp)
	}
}

// tlsReachable reports whether the TLS port takes connections: from the
// server's own report when it gives one, else with a plain connect.
func (r *tfoRunner) tlsReachable() (bool, string) {
	if p := r.probe; p != nil && p.Server != nil {
		if p.Server.TLSPort == 0 {
			return false, "is not served (the server runs without its TLS listener)"
		}
		if p.Server.TLSPort != r.tlsPort {
			return false, fmt.Sprintf("is not the server's TLS port (%d)", p.Server.TLSPort)
		}
		return true, ""
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(r.ctx, "tcp", joinHostPort(r.addr, r.tlsPort))
	if err != nil {
		why := "did not accept connections"
		if strings.Contains(err.Error(), "refused") {
			why = "refused connections (an older server without a TLS listener)"
		}
		return false, why
	}
	_ = conn.Close()
	return true, ""
}

// runWalk runs the unprivileged SYN TTL walk.
func (r *tfoRunner) runWalk() {
	t := r.technique(techSYNWalk)
	if !walkSupported() {
		setTechnique(t, common.TechniqueUnavailable, "needs Linux (IP_RECVERR on a connecting TCP socket)")
		return
	}
	if r.ctx.Err() != nil || r.timeLeft() < 6*time.Second {
		setTechnique(t, common.TechniqueBudgetExceeded, r.budgetReason())
		return
	}
	r.in.Progress("SYN TTL walk")
	wctx, cancel := context.WithTimeout(r.ctx, min(r.timeLeft()-2*time.Second, 25*time.Second))
	defer cancel()
	payload, _ := json.Marshal(common.ProbeRequest{Type: common.ProbeTest})
	hops, traffic, err := runSYNWalk(wctx, r.ip, r.port, append(payload, '\n'))
	r.traffic += traffic
	r.hops = hops
	if err != nil && len(hops) == 0 {
		setTechnique(t, common.TechniqueUnavailable, err.Error())
		return
	}
	t.Status = common.TechniqueRan
	dest := "the server did not answer"
	for _, h := range hops {
		if h.Destination {
			dest = fmt.Sprintf("server at TTL %d", h.TTL)
		}
	}
	t.Summary = fmt.Sprintf("%d TTLs, %s", len(hops), dest)
	if err != nil {
		t.Reason = "cut short: " + err.Error()
	}
}

// runMetrics reads the kernel's TFO cache entry for the server.
func (r *tfoRunner) runMetrics() {
	t := r.technique(techTCPMetrics)
	m, err := readTCPMetrics(r.ip, r.localIP)
	if err != nil {
		setTechnique(t, common.TechniqueUnavailable, err.Error())
		return
	}
	r.metrics = m
	t.Status = common.TechniqueRan
	switch {
	case !m.Found:
		t.Summary = "no entry"
	case m.CookieLen > 0:
		t.Summary = fmt.Sprintf("cookie %d B, fo_mss %d, %d SYN-data drops", m.CookieLen, m.FastOpenMSS, m.SYNDrops)
	default:
		t.Summary = fmt.Sprintf("no cookie, %d SYN-data drops", m.SYNDrops)
	}
}

// runAckTTL runs the handshake-ACK TTL test when the mechanism arms showed
// the early-response race: from K=1 up, until a TTL lets the base rate
// back.
func (r *tfoRunner) runAckTTL() {
	t := r.technique(techAckTTL)
	if r.criterion != failStall {
		setTechnique(t, common.TechniqueNotApplicable, "only localises uploads that stall after the handshake")
		return
	}
	a := analyzeTFOEvidence(&tfoEvidence{Criterion: r.criterion, Trials: r.trials})
	if a.early.Failures == 0 {
		setTechnique(t, common.TechniqueNotApplicable, "no TFO failure to localise")
		return
	}
	if !a.raceArms() {
		setTechnique(t, common.TechniqueNotApplicable, "the mechanism arms did not show the early-response race")
		return
	}
	if a.early.Rate < 0.05 || a.early.Rate > 0.85 {
		setTechnique(t, common.TechniqueNotApplicable, fmt.Sprintf("base rate %.0f%% is outside 5-85%%, so a TTL that lets the ACK through would look the same", a.early.Rate*100))
		return
	}
	if r.minRTT < 400*time.Microsecond {
		setTechnique(t, common.TechniqueNotApplicable, fmt.Sprintf("min RTT %v is below 400 us, too short to change the TTL between the SYN and the SYN-ACK", r.minRTT))
		return
	}
	maxK := tfoAckTTLMaxHop
	for _, h := range r.hops {
		if h.Destination {
			maxK = min(maxK, h.TTL-1)
		}
	}
	if maxK < 1 {
		setTechnique(t, common.TechniqueNotApplicable, "the server is the first hop")
		return
	}
	r.in.Progress("handshake-ACK TTL test")
	for k := 1; k <= maxK; k++ {
		for i := 0; i < tfoAckTTLTrials; i++ {
			if !r.canAfford(1) {
				setTechnique(t, common.TechniqueBudgetExceeded, r.budgetReason())
				return
			}
			r.trial(trialSpec{Arm: common.TFOArmAckTTL, TFO: true, AckTTL: k})
		}
		f, n := armCounts(r.trials, common.TFOArmAckTTL, r.criterion, k)
		if n > 0 && f*6 < 5*n {
			break
		}
	}
	t.Status = common.TechniqueRan
}

// runStickiness re-uses the source ports of earlier trials (two that
// stalled, the rest healthy) to tell a per-connection race from per-flow
// load balancing.
func (r *tfoRunner) runStickiness() {
	t := r.technique(techStickiness)
	ef, en := armCounts(r.trials, common.TFOArmEarly, r.criterion, -1)
	if en == 0 {
		setTechnique(t, common.TechniqueNotApplicable, "no TFO trials completed")
		return
	}
	if rate := float64(ef) / float64(en); rate < 0.10 || rate > 0.90 {
		setTechnique(t, common.TechniqueNotApplicable, fmt.Sprintf("base rate %.0f%% is outside 10-90%%: every flow would look the same", rate*100))
		return
	}
	ports := r.stickyPorts()
	if len(ports) < 2 {
		setTechnique(t, common.TechniqueNotApplicable, "not enough completed trials to re-use their ports")
		return
	}
	r.in.Progress("flow stickiness")
	for i := 0; i < tfoStickyTrials; i++ {
		for _, p := range ports {
			if !r.coolPort(p) || !r.canAfford(1) {
				setTechnique(t, common.TechniqueBudgetExceeded, r.budgetReason())
				return
			}
			r.trial(trialSpec{Arm: common.TFOArmEarly, TFO: true, LocalPort: p})
		}
	}
	t.Status = common.TechniqueRan
}

// tfoPortCooldown is how long a port rests before a pinned trial re-uses
// it. A stalled flow's RST can be dropped by the very box that lost the
// window, and the server keeps such a connection for its one-second
// duration plus a two-second drain: a SYN on the same 4-tuple before then
// can collide with that connection.
var tfoPortCooldown = 3500 * time.Millisecond

// coolPort waits until port's last trial is tfoPortCooldown old, filling
// the wait with the remaining A/B trials; false when the budget cannot
// cover the wait.
func (r *tfoRunner) coolPort(port int) bool {
	for {
		wait := tfoPortCooldown - time.Since(r.portUsed[port])
		if wait <= 0 {
			return true
		}
		if r.timeLeft() < wait+time.Second {
			return false
		}
		if r.abBlock(true) {
			continue
		}
		select {
		case <-r.ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
}

// stickyPorts picks the source ports of up to two stalled and then healthy
// recent tfo_early trials (never one whose handshake ACK was TTL-limited).
func (r *tfoRunner) stickyPorts() []int {
	var stalled, healthy []int
	seen := map[int]bool{}
	v6 := r.ip.To4() == nil
	for i := len(r.trials) - 1; i >= 0; i-- {
		t := r.trials[i]
		if t.Arm != common.TFOArmEarly || t.Pinned || t.LocalPort == 0 || seen[t.LocalPort] {
			continue
		}

		if t.SYNData == nil || !*t.SYNData {
			continue
		}
		seen[t.LocalPort] = true
		if !portBindable(t.LocalPort, v6) {
			continue
		}
		f, counted := trialFailed(t.InvestigationTrial, r.criterion)
		if !counted || t.Outcome == common.TrialConnectFailed {
			continue
		}
		switch {
		case f:
			stalled = append(stalled, t.LocalPort)

		default:
			healthy = append(healthy, t.LocalPort)
		}
	}
	var out []int
	out = append(out, stalled[:min(2, len(stalled))]...)
	for _, p := range healthy {
		if len(out) >= tfoStickyPorts {
			break
		}
		out = append(out, p)
	}
	for _, p := range stalled[min(2, len(stalled)):] {
		if len(out) >= tfoStickyPorts {
			break
		}
		out = append(out, p)
	}
	return out
}

// openRace starts the privileged race capture when it can.
func (r *tfoRunner) openRace() {
	t := r.technique(techPcapRace)
	if r.port <= 0 || r.port > 65535 {
		setTechnique(t, common.TechniqueNotApplicable, "no TCP port")
		return
	}
	local := r.localIP
	if local == nil {
		setTechnique(t, common.TechniqueUnavailable, "no route to the server")
		return
	}
	capture, err := openRaceCapture(local, r.ip, r.port)
	if err != nil {
		msg := err.Error()
		switch {
		case os.Geteuid() != 0 || strings.Contains(msg, "permission") || strings.Contains(msg, "not permitted") || strings.Contains(msg, "no packet capture"):
			setTechnique(t, common.TechniqueSkipped, pcapNeedsRoot)

		default:
			setTechnique(t, common.TechniqueUnavailable, "capture failed")
		}
		t.Summary = msg
		return
	}
	r.race = capture
}

// closeRace stops the capture and records whether it timed any trial.
func (r *tfoRunner) closeRace() {
	if r.race == nil {
		return
	}
	r.race.Close()
	r.race = nil
	t := r.technique(techPcapRace)
	for _, tr := range r.trials {
		if tr.RaceGapUs != nil {
			t.Status = common.TechniqueRan
			return
		}
	}
	setTechnique(t, common.TechniqueUnavailable, "the capture saw no trial handshake")
}

// finishServerEvidence records whether the server reported its view.
func (r *tfoRunner) finishServerEvidence() {
	t := r.technique(techServerEvidence)
	for _, tr := range r.trials {
		if tr.Server != nil {
			t.Status = common.TechniqueRan
			return
		}
	}
	p := r.probe
	switch {
	case p != nil && p.LegacyServer:
		setTechnique(t, common.TechniqueUnavailable, "older server: predates per-connection diagnostics")
	case p != nil && p.Server != nil && !r.serverConn:
		setTechnique(t, common.TechniqueUnavailable, "the server does not report per-connection diagnostics")
	case p != nil && p.Server != nil:
		setTechnique(t, common.TechniqueUnavailable, "no trial result carried the server's view")
	default:
		reason := "server readiness unknown"
		if p != nil && p.Error != "" {
			reason += " (probe: " + p.Error + ")"
		}
		setTechnique(t, common.TechniqueUnavailable, reason+"; no trial result carried the server's view")
	}
}

// status is the investigation's overall status: failed when no TFO trial
// completed, partial when a technique or the A/B rule ran out of budget.
func (r *tfoRunner) status() (common.InvestigationStatus, string) {
	_, en := armCounts(r.trials, common.TFOArmEarly, r.criterion, -1)
	if en == 0 {
		reason := "no TCP Fast Open trial completed"
		switch {
		case r.aborted != "":
			reason += ": " + r.aborted

		case len(r.trials) > 0 && r.trials[len(r.trials)-1].Error != "":
			reason += ": " + r.trials[len(r.trials)-1].Error
		}
		return common.InvestigationFailed, reason
	}
	var short []string
	for _, t := range r.tech {
		if t.Status == common.TechniqueBudgetExceeded {
			short = append(short, t.Name)
		}
	}
	if !r.abComplete {
		short = append(short, "ab-trials (stop rule not reached)")
	}
	if len(short) > 0 {
		return common.InvestigationPartial, r.budgetReason() + ": " + strings.Join(short, ", ")
	}
	return common.InvestigationCompleted, ""
}

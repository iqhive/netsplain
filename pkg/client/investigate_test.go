package client

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// fakeMode stands in for a registered mode so the framework can be tested
// without sending traffic.
type fakeMode struct {
	name     string
	problems []common.DetectedProblem
	runs     *int
}

func (f fakeMode) Name() string { return f.name }

func (f fakeMode) Detect(c *Client, in *investigationInput) []common.DetectedProblem {
	return f.problems
}

func (f fakeMode) Run(ctx context.Context, c *Client, in *investigationInput, trigger []common.DetectedProblem, forced bool) (*common.TestResult, error) {
	*f.runs++
	return newInvestigationResult(f.name, "ok"), nil
}

// withFakeModes swaps the registry for fakes with the real mode names.
func withFakeModes(t *testing.T, problems map[string][]common.DetectedProblem) map[string]*int {
	t.Helper()
	saved := investigationModes
	runs := map[string]*int{}
	var fakes []investigationMode
	for _, m := range saved {
		n := new(int)
		runs[m.Name()] = n
		fakes = append(fakes, fakeMode{name: m.Name(), problems: problems[m.Name()], runs: n})
	}
	investigationModes = fakes
	t.Cleanup(func() { investigationModes = saved })
	return runs
}

// TestInvestigationRegistryGating pins the framework contract: off runs
// nothing, auto runs only modes whose detector asked, all runs every mode,
// and each (address, mode) runs at most once per Client.
func TestInvestigationRegistryGating(t *testing.T) {
	withFakeModes(t, nil)
	c := NewClient("192.0.2.1", 1, 2, 3, 4, 53, "", false, false, false, false, false, nil)
	ctx := context.Background()

	if p, r := c.RunInvestigations(ctx, InvestigationOptions{Mode: common.InvestigateOff}); p != nil || r != nil {
		t.Fatalf("off ran something: %v %v", p, r)
	}

	if _, r := c.RunInvestigations(ctx, InvestigationOptions{Mode: common.InvestigateAuto}); len(r) != 0 {
		t.Fatalf("auto ran %d investigations without a detected problem", len(r))
	}
	_, r := c.RunInvestigations(ctx, InvestigationOptions{Mode: common.InvestigateAll})
	if len(r) != len(investigationModes) {
		t.Fatalf("all ran %d investigations, want %d", len(r), len(investigationModes))
	}
	for i, res := range r {
		inv := res.Investigation
		if inv == nil || inv.Mode != investigationModes[i].Name() || !inv.Forced || res.Address != "192.0.2.1" {
			t.Fatalf("result %d not stamped: %+v", i, res)
		}
		if res.Type != investigationTestType(inv.Mode) {
			t.Fatalf("result %d type %q for mode %q", i, res.Type, inv.Mode)
		}
	}
	if _, r := c.RunInvestigations(ctx, InvestigationOptions{Mode: common.InvestigateAll}); len(r) != 0 {
		t.Fatalf("second run repeated %d investigations for the same address", len(r))
	}
	if _, r := c.RunInvestigations(ctx, InvestigationOptions{Mode: common.InvestigateAll, Address: "192.0.2.2", Modes: []string{common.InvestigationModeTFOPath}}); len(r) != 1 {
		t.Fatalf("mode filter / new address: got %d results, want 1", len(r))
	}
}

// TestInvestigationAutoTrigger: under auto only a path problem
// (Investigate set) starts its mode; a host-configuration problem is
// reported but investigates nothing.
func TestInvestigationAutoTrigger(t *testing.T) {
	runs := withFakeModes(t, map[string][]common.DetectedProblem{
		common.InvestigationModeTFOPath: {
			{Kind: common.FastOpenProblemServerDisabled, Severity: common.SeverityWarning},
			{Kind: common.FastOpenProblemStall, Severity: common.SeverityCritical, Investigate: true},
		},
	})
	c := NewClient("192.0.2.1", 1, 2, 3, 4, 53, "", false, false, false, false, false, nil)
	problems, results := c.RunInvestigations(context.Background(), InvestigationOptions{Mode: common.InvestigateAuto, Address: "192.0.2.9"})
	if len(problems) != 2 || problems[0].Address != "192.0.2.9" || problems[0].Mode != common.InvestigationModeTFOPath {
		t.Fatalf("problems %+v", problems)
	}
	if len(results) != 1 || *runs[common.InvestigationModeTFOPath] != 1 || *runs[common.InvestigationModeMSSClamp] != 0 {
		t.Fatalf("auto ran %d results (tfo %d, mss %d)", len(results), *runs[common.InvestigationModeTFOPath], *runs[common.InvestigationModeMSSClamp])
	}
	inv := results[0].Investigation
	if inv.Forced || len(inv.Trigger) != 1 || inv.Trigger[0].Kind != common.FastOpenProblemStall {
		t.Fatalf("trigger %+v forced %v", inv.Trigger, inv.Forced)
	}

	withFakeModes(t, map[string][]common.DetectedProblem{
		common.InvestigationModeTFOPath: {{Kind: common.FastOpenProblemClientDisabled}},
	})
	if _, r := c.RunInvestigations(context.Background(), InvestigationOptions{Mode: common.InvestigateAuto, Address: "192.0.2.10"}); len(r) != 0 {
		t.Fatalf("a hint-only problem started %d investigations", len(r))
	}
}

// requireLoopbackFastOpen skips unless this kernel both sends and accepts
// TCP Fast Open (net.ipv4.tcp_fastopen has 0x1 and 0x2).
func requireLoopbackFastOpen(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_fastopen")
	if err != nil {
		t.Skipf("cannot read tcp_fastopen: %v", err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || v&0x3 != 0x3 {
		t.Skipf("net.ipv4.tcp_fastopen=%q lacks 0x1|0x2", strings.TrimSpace(string(b)))
	}
}

// startInvestigationServer runs an in-process server on loopback with
// ephemeral ports (TLS listener on, to cover the TLS arms).
func startInvestigationServer(t *testing.T) *server.Server {
	t.Helper()
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("starting server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

// shrinkTFOKnobs makes a tfo-path run short enough for a unit test.
func shrinkTFOKnobs(t *testing.T) {
	t.Helper()
	ints := []*int{&tfoMinEarlyTrials, &tfoMaxEarlyTrials, &tfoPlainCapClean, &tfoMechanismTrials, &tfoOptionalTrials,
		&tfoTLSTrials, &tfoTLSPlainTrials, &tfoAckTTLTrials, &tfoStickyPorts, &tfoStickyTrials, &tfoTrialUploadBytes}
	saved := make([]int, len(ints))
	for i, p := range ints {
		saved[i] = *p
	}
	t.Cleanup(func() {
		for i, p := range ints {
			*p = saved[i]
		}
	})
	tfoMinEarlyTrials, tfoMaxEarlyTrials, tfoPlainCapClean = 6, 8, 3
	tfoMechanismTrials, tfoOptionalTrials = 2, 1
	tfoTLSTrials, tfoTLSPlainTrials = 2, 1
	tfoAckTTLTrials, tfoStickyPorts, tfoStickyTrials = 2, 2, 1
	tfoTrialUploadBytes = 64 << 10
}

// TestRunInvestigationsForcedLoopback runs the real tfo-path mode against
// an in-process server: nothing breaks TFO on loopback, so the verdict is
// not-reproduced, every technique reports its status, and the server's
// per-connection view arrives.
func TestRunInvestigationsForcedLoopback(t *testing.T) {
	requireLoopbackFastOpen(t)
	shrinkTFOKnobs(t)
	s := startInvestigationServer(t)
	c := NewClient("127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), 53, "", false, false, false, false, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var progress []string
	problems, results := c.RunInvestigations(ctx, InvestigationOptions{
		Mode:     common.InvestigateAll,
		Modes:    []string{common.InvestigationModeTFOPath},
		Budget:   time.Minute,
		Progress: func(mode, status string) { progress = append(progress, mode+": "+status) },
	})
	if len(problems) != 0 {
		t.Errorf("loopback problems: %+v", problems)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results", len(results))
	}
	res := results[0]
	inv := res.Investigation
	b, _ := json.MarshalIndent(inv, "", "  ")
	t.Logf("progress: %q", progress)
	t.Logf("%s", common.FormatInvestigationResults(results))
	if inv.Status != common.InvestigationCompleted && inv.Status != common.InvestigationPartial {
		t.Fatalf("status %q (%s)\n%s", inv.Status, inv.Reason, b)
	}
	if res.Type != common.TFOInvestigation || inv.Mechanism != common.TFOMechanismNotReproduced || !inv.Forced {
		t.Fatalf("type %q mechanism %q forced %v", res.Type, inv.Mechanism, inv.Forced)
	}
	if len(inv.Rates) == 0 || inv.Rates[0].Arm != common.TFOArmEarly || inv.Rates[0].Trials < tfoMinEarlyTrials || inv.Rates[0].Failures != 0 {
		t.Fatalf("rates %+v", inv.Rates)
	}
	status := map[string]string{}
	for _, tr := range inv.Techniques {
		status[tr.Name] = tr.Status
		if tr.Status != common.TechniqueRan && tr.Reason == "" {
			t.Errorf("technique %s is %s without a reason", tr.Name, tr.Status)
		}
	}
	for _, name := range []string{techABTrials, techSYNWalk, techTCPMetrics, techServerEvidence} {
		if status[name] != common.TechniqueRan {
			t.Errorf("technique %s: %q, want ran (%+v)", name, status[name], inv.Techniques)
		}
	}
	if status[techMechanismArms] != common.TechniqueNotApplicable || status[techAckTTL] != common.TechniqueNotApplicable {
		t.Errorf("mechanism/ack-ttl should not apply without failures: %+v", inv.Techniques)
	}
	if len(inv.Hops) != 1 || !inv.Hops[0].Destination {
		t.Errorf("hops %+v", inv.Hops)
	}
	tls := 0
	for _, tr := range inv.Trials {
		if tr.Arm == common.TFOArmTLS || tr.Arm == common.TFOArmTLSPlain {
			tls++
		}
	}
	if tls == 0 {
		t.Errorf("no TLS trials ran against a server with a TLS listener")
	}
	if inv.TrafficBytes <= 0 || inv.ElapsedSeconds <= 0 || inv.Address != "127.0.0.1" {
		t.Errorf("traffic %d elapsed %.1f address %q", inv.TrafficBytes, inv.ElapsedSeconds, inv.Address)
	}
	if !strings.Contains(inv.Verdict, "No TCP Fast Open failure reproduced") {
		t.Errorf("verdict %q", inv.Verdict)
	}
}

// TestWrappedModesLoopback: the forced-only wrappers run their tests (or
// skip with a reason) and do not repeat a test that already ran.
func TestWrappedModesLoopback(t *testing.T) {
	s := startInvestigationServer(t)
	c := NewClient("127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), 53, "", false, false, false, false, false, nil)
	ctx := context.Background()
	in := &investigationInput{Address: "127.0.0.1", TCPPort: s.GetTCPPort(), Deadline: time.Now().Add(time.Minute)}

	res, err := dscpMapMode{}.Run(ctx, c, in, nil, true)
	if err != nil {
		t.Fatalf("dscp-map: %v", err)
	}
	if res.Type != common.QoSTest || res.Investigation.Status != common.InvestigationCompleted || !strings.HasPrefix(res.Investigation.Verdict, "64 DSCP values") {
		t.Fatalf("dscp-map result %+v", res.Investigation)
	}

	in.Results = []common.TestResult{*res}
	if again, _ := (dscpMapMode{}).Run(ctx, c, in, nil, true); again.Investigation.Status != common.InvestigationSkipped {
		t.Fatalf("dscp-map repeated: %+v", again.Investigation)
	}

	in.Results = []common.TestResult{{Type: common.MSSClampTest}}
	if r, _ := (mssClampMode{}).Run(ctx, c, in, nil, true); r.Investigation.Status != common.InvestigationSkipped || !strings.Contains(r.Investigation.Reason, "already ran") {
		t.Fatalf("mss-clamp repeated: %+v", r.Investigation)
	}
	in.Results = nil
	r, err := mssClampMode{}.Run(ctx, c, in, nil, true)
	if err != nil {
		t.Fatalf("mss-clamp: %v", err)
	}
	switch r.Investigation.Status {
	case common.InvestigationSkipped:
		if !strings.Contains(r.Investigation.Reason, "root") {
			t.Fatalf("mss-clamp skipped without the privilege reason: %q", r.Investigation.Reason)
		}
	case common.InvestigationCompleted:
		if r.Type != common.MSSClampTest || r.Investigation.Verdict == "" {
			t.Fatalf("mss-clamp result %+v", r.Investigation)
		}
	default:
		t.Fatalf("mss-clamp status %q", r.Investigation.Status)
	}
}

// A cookie-never-granted investigation confirms the missing cookie with a
// few TFO trials and runs no plain control: a plain connection never asks
// for a cookie, so a plain rate and a Fisher p-value against it would be
// tautological, and the A/B frequency trials would only cost traffic.
func TestCookieInvestigationRunsNoPlainControl(t *testing.T) {
	requireLoopbackFastOpen(t)
	shrinkTFOKnobs(t)
	s := startInvestigationServer(t)
	c := NewClient("127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), 53, "", false, false, false, false, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	in := c.newInvestigationInput("127.0.0.1", nil, time.Now().Add(45*time.Second), nil)
	trigger := []common.DetectedProblem{{Kind: common.FastOpenProblemCookieNeverGranted, Severity: common.SeverityWarning, Investigate: true}}
	res, err := tfoPathMode{}.Run(ctx, c, in, trigger, false)
	if err != nil || res == nil || res.Investigation == nil {
		t.Fatalf("run: %v %+v", err, res)
	}
	inv := res.Investigation
	early, plain := 0, 0
	for _, tr := range inv.Trials {
		switch tr.Arm {
		case common.TFOArmEarly:
			early++
		case common.TFOArmPlain:
			plain++
		}
	}
	if plain != 0 || early != tfoCookieTrials {
		t.Fatalf("cookie investigation ran %d TFO and %d plain trials, want %d and 0", early, plain, tfoCookieTrials)
	}
	if inv.PValue != nil {
		t.Errorf("p-value %v against a plain control that cannot fail", *inv.PValue)
	}
	for _, r := range inv.Rates {
		if r.Arm == common.TFOArmPlain {
			t.Errorf("plain rate reported: %+v", r)
		}
	}
	if strings.Contains(strings.Join(inv.Findings, " "), "plain TCP in") {
		t.Errorf("findings compare with plain TCP: %q", inv.Findings)
	}
}

// The trial marker identifies deliberate resets for debug logging.
// It leads the request so even the tfo_split SYN contains it when a trial
// ends before the remaining request arrives.
func TestTrialRequestMarksTrial(t *testing.T) {
	for _, tfo := range []bool{false, true} {
		req := trialRequest(tfo)
		if !strings.HasSuffix(string(req), "\n") {
			t.Fatalf("request %q is not one line", req)
		}
		var got map[string]any
		if err := json.Unmarshal(req, &got); err != nil {
			t.Fatalf("decode %q: %v", req, err)
		}
		if got["trial"] != true || got["type"] != string(common.TCPTest) || got["use-fast-open"] != tfo || got["duration"] != float64(1) {
			t.Errorf("request %q: want a one-second tcp test marked as a trial", req)
		}
		if !strings.HasPrefix(string(req), common.TrialRequestPrefix) {
			t.Errorf("the trial marker must open the request (%q): %q", common.TrialRequestPrefix, req)
		}
		if len(common.TrialRequestPrefix) > trialSplitBytes {
			t.Errorf("the marker (%d bytes) does not fit in the split arm's %d SYN bytes", len(common.TrialRequestPrefix), trialSplitBytes)
		}
		if len(req) <= trialSplitBytes {
			t.Errorf("request is %d bytes, the split arm needs more than %d", len(req), trialSplitBytes)
		}
	}
}

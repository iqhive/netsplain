package client

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// DefaultInvestigationBudget bounds the wall time all investigations for
// one address may take together.
const DefaultInvestigationBudget = 2 * time.Minute

// InvestigationOptions configures RunInvestigations.
type InvestigationOptions struct {
	// Mode is off, auto (detector-triggered) or all (--investigate).
	Mode common.InvestigateMode
	// Address is the server IP literal the Results were measured against;
	// "" means the Client's own server address.
	Address string
	// Results are this address's results from the normal tests (detector
	// input; TCPStreams in particular).
	Results []common.TestResult
	// Modes restricts the run to these mode names; empty means all.
	Modes []string
	// Budget bounds this address's investigations; 0 means
	// DefaultInvestigationBudget.
	Budget time.Duration
	// Progress, when set, receives one-line status updates.
	Progress func(mode, status string)
}

// investigationInput is what a mode's detector and investigation see.
type investigationInput struct {
	Address string
	TCPPort int
	TLSPort int
	Results []common.TestResult
	// Probe is the cached startup TCP Fast Open probe for Address (nil
	// when none ran, e.g. TFO disabled).
	Probe *common.FastOpenProbe
	// Deadline is when the address's investigation budget runs out.
	Deadline time.Time

	mode     string
	progress func(mode, status string)
}

// Progress reports a one-line status update for the running mode.
func (in *investigationInput) Progress(format string, args ...any) {
	if in.progress != nil {
		in.progress(in.mode, fmt.Sprintf(format, args...))
	}
}

// investigationMode is one registered investigation.
type investigationMode interface {
	// Name is the common.InvestigationMode* constant.
	Name() string
	// Detect returns the problems this mode covers, from in alone; it must
	// not send traffic. A problem with Investigate set triggers Run under
	// InvestigateAuto.
	Detect(c *Client, in *investigationInput) []common.DetectedProblem
	// Run performs the investigation and returns its result (Type set,
	// Investigation filled). trigger holds the problems that fired it
	// (empty when forced). An error is reported as a failed investigation;
	// a mode that cannot run here (platform, privilege, server) returns a
	// result with Status skipped and Reason instead of an error.
	Run(ctx context.Context, c *Client, in *investigationInput, trigger []common.DetectedProblem, forced bool) (*common.TestResult, error)
}

// budgetHinter is implemented by modes that need a minimum slice of the
// shared budget; modes that run before them leave it.
type budgetHinter interface {
	budgetHint() time.Duration
}

// investigationModes is the registry, in run order.
var investigationModes = []investigationMode{
	tfoPathMode{},
	mssClampMode{},
	dscpMapMode{},
}

// InvestigationModeNames lists the registered modes in run order.
func InvestigationModeNames() []string {
	names := make([]string, 0, len(investigationModes))
	for _, m := range investigationModes {
		names = append(names, m.Name())
	}
	return names
}

// investigationState remembers which (address, mode) pairs already ran.
type investigationState struct {
	mu   sync.Mutex
	done map[string]bool
}

// claim marks (address, mode) as run and reports whether it was new.
func (s *investigationState) claim(address, mode string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = make(map[string]bool)
	}
	key := address + "|" + mode
	if s.done[key] {
		return false
	}
	s.done[key] = true
	return true
}

// selectedModes returns the registered modes named in names (all when
// names is empty).
func selectedModes(names []string) []investigationMode {
	if len(names) == 0 {
		return investigationModes
	}
	var out []investigationMode
	for _, m := range investigationModes {
		for _, n := range names {
			if m.Name() == n {
				out = append(out, m)
				break
			}
		}
	}
	return out
}

func (c *Client) newInvestigationInput(address string, results []common.TestResult, deadline time.Time, progress func(mode, status string)) *investigationInput {
	if address == "" {
		address = c.serverAddr
	}
	return &investigationInput{
		Address:  address,
		TCPPort:  c.serverTCPPort,
		TLSPort:  c.serverTLSPort,
		Results:  results,
		Probe:    c.FastOpenProbeFor(address),
		Deadline: deadline,
		progress: progress,
	}
}

// DetectProblems runs every registered detector over results measured
// against address (no traffic) and returns what they found, stamped with
// the address.
func (c *Client) DetectProblems(address string, results []common.TestResult) []common.DetectedProblem {
	in := c.newInvestigationInput(address, results, time.Time{}, nil)
	return detectWith(c, in, investigationModes)
}

func detectWith(c *Client, in *investigationInput, modes []investigationMode) []common.DetectedProblem {
	var problems []common.DetectedProblem
	for _, m := range modes {
		in.mode = m.Name()
		for _, p := range m.Detect(c, in) {
			p.Address = in.Address
			if p.Mode == "" {
				p.Mode = m.Name()
			}
			problems = append(problems, p)
		}
	}
	return problems
}

// RunInvestigations runs the detectors over opts.Results and then each
// mode whose detector asked for it (or every mode under InvestigateAll),
// each at most once per address per Client, within opts.Budget. It returns
// the detected problems (also when nothing was investigated) and one
// result per investigation that ran, was skipped or failed. With
// InvestigateOff it does nothing.
func (c *Client) RunInvestigations(ctx context.Context, opts InvestigationOptions) ([]common.DetectedProblem, []common.TestResult) {
	if opts.Mode == common.InvestigateOff {
		return nil, nil
	}
	budget := opts.Budget
	if budget <= 0 {
		budget = DefaultInvestigationBudget
	}
	deadline := time.Now().Add(budget)
	in := c.newInvestigationInput(opts.Address, opts.Results, deadline, opts.Progress)
	modes := selectedModes(opts.Modes)
	problems := detectWith(c, in, modes)
	forced := opts.Mode == common.InvestigateAll

	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	type pending struct {
		m       investigationMode
		trigger []common.DetectedProblem
	}
	var runs []pending
	for _, m := range modes {
		var trigger []common.DetectedProblem
		for _, p := range problems {
			if p.Mode == m.Name() && p.Investigate {
				trigger = append(trigger, p)
			}
		}
		if !forced && len(trigger) == 0 {
			continue
		}
		if !c.inv.claim(in.Address, m.Name()) {
			continue
		}
		runs = append(runs, pending{m, trigger})
	}

	var results []common.TestResult
	for i, run := range runs {
		m, trigger := run.m, run.trigger
		// Leave the modes still to come the slice of the budget they ask
		// for, so an open-ended mode (tfo-path keeps adding trials up to
		// its deadline) cannot starve them.
		var reserve time.Duration
		for _, later := range runs[i+1:] {
			if h, ok := later.m.(budgetHinter); ok {
				reserve += h.budgetHint()
			}
		}
		in.Deadline = deadline.Add(-reserve)
		if time.Until(in.Deadline) < 0 {
			in.Deadline = time.Now()
		}
		in.mode = m.Name()
		start := time.Now()
		var res *common.TestResult
		var err error
		switch {
		case ctx.Err() != nil:
			res = newInvestigationResult(m.Name(), "")
			res.Investigation.Status = common.InvestigationSkipped
			res.Investigation.Reason = "investigation budget exhausted before this mode could start"

		default:
			in.Progress("starting")
			res, err = m.Run(ctx, c, in, trigger, forced)
		}
		if err != nil || res == nil {
			res = newInvestigationResult(m.Name(), "")
			res.Investigation.Status = common.InvestigationFailed
			if err != nil {
				res.Investigation.Reason = err.Error()
			}
		}
		if res.Investigation == nil {
			res.Investigation = &common.InvestigationReport{Mode: m.Name(), Status: common.InvestigationCompleted}
		}
		res.SetAddress(in.Address)
		inv := res.Investigation
		inv.Address = in.Address
		inv.Forced = forced
		inv.Trigger = trigger
		if inv.ElapsedSeconds == 0 {
			inv.ElapsedSeconds = time.Since(start).Seconds()
		}
		if res.StartTime.IsZero() {
			res.StartTime = start
		}
		if res.EndTime.IsZero() {
			res.EndTime = time.Now()
		}
		in.Progress("%s", inv.Status)
		results = append(results, *res)
	}
	return problems, results
}

// investigationTestType is the TestResult.Type an investigation result
// carries: the TFO investigation has its own; the wrapped existing tests
// keep their test's type so the existing renderers can show their data.
func investigationTestType(mode string) common.TestType {
	switch mode {
	case common.InvestigationModeMSSClamp:
		return common.MSSClampTest
	case common.InvestigationModeDSCPMap:
		return common.QoSTest
	}
	return common.TFOInvestigation
}

// newInvestigationResult returns an empty result for mode with its report
// attached (Status completed, Verdict as given).
func newInvestigationResult(mode, verdict string) *common.TestResult {
	now := time.Now()
	return &common.TestResult{
		Type:      investigationTestType(mode),
		StartTime: now,
		Investigation: &common.InvestigationReport{
			Mode:    mode,
			Status:  common.InvestigationCompleted,
			Verdict: verdict,
		},
	}
}

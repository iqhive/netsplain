package client

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// mssClampMode wraps the MSS clamp hop walk (runMSSClampTestWithRequest).
// It needs raw sockets: without the privilege it returns a skipped result.
type mssClampMode struct{}

func (mssClampMode) Name() string { return common.InvestigationModeMSSClamp }

func (mssClampMode) Detect(c *Client, in *investigationInput) []common.DetectedProblem {
	return nil
}

// budgetHint: the clamp walk usually reaches the server in a few seconds;
// silent hops cost up to mssClampProbeBudget each.
func (mssClampMode) budgetHint() time.Duration { return 15 * time.Second }

// mssClampProbeBudget is what one silent TTL of the clamp walk can cost.
const mssClampProbeBudget = mssProbeTimeout + 500*time.Millisecond

func (mssClampMode) Run(ctx context.Context, c *Client, in *investigationInput, trigger []common.DetectedProblem, forced bool) (*common.TestResult, error) {
	mode := common.InvestigationModeMSSClamp
	for _, r := range in.Results {
		if r.Type == common.MSSClampTest {
			return skippedInvestigation(mode, "already ran as a test in this run (--tcp-mss-clamp-detect)"), nil
		}
	}

	maxTTL := defaultMSSClampMaxTTL
	if !in.Deadline.IsZero() {
		fit := int(time.Until(in.Deadline) / mssClampProbeBudget)
		if fit < 1 {
			return skippedInvestigation(mode, "investigation budget exhausted"), nil
		}
		maxTTL = min(maxTTL, fit)
	}
	cc := c.clientFor(in.Address)
	req := cc.investigationRequest(in.Address).WithMSSClampParams(common.MSSClampTestParams{MaxTTL: maxTTL})
	res, err := cc.runMSSClampTestWithRequest(req, nil)
	if err != nil {
		if isPrivilegeError(err) {
			return skippedInvestigation(mode, "needs root (CAP_NET_RAW) for raw SYN probes and their capture"), nil
		}
		return nil, err
	}
	res.Investigation = &common.InvestigationReport{
		Mode:    mode,
		Status:  common.InvestigationCompleted,
		Verdict: mssClampVerdict(res, cc.serverAddr),
	}
	return res, nil
}

// mssClampVerdict summarises the clamp walk in one sentence.
func mssClampVerdict(r *common.TestResult, server string) string {
	if r.MSSClampDetected {
		for _, h := range r.MSSClampResults {
			if h.TTL == r.MSSClampHop {
				addr := ""
				if h.HopAddress != "" {
					addr = " (" + h.HopAddress + ")"
				}
				return fmt.Sprintf("The TCP MSS is clamped at hop %d%s: %d sent, %d seen there.", h.TTL, addr, h.OriginalMSS, h.ReceivedMSS)
			}
		}
		return fmt.Sprintf("The TCP MSS is clamped at hop %d.", r.MSSClampHop)
	}
	var kept, silent, unknown []string
	dest := 0
	mss := 0
	for _, h := range r.MSSClampResults {
		ttl := fmt.Sprintf("%d", h.TTL)
		switch {
		case h.HopAddress != "" && h.HopAddress == server:
			dest = h.TTL
		case h.Error != "":
			silent = append(silent, ttl)
		case h.ReceivedMSS > 0:
			kept = append(kept, ttl)
			mss = h.OriginalMSS
		default:
			unknown = append(unknown, ttl)
		}
	}
	if len(kept) == 0 {
		return "No hop quoted the MSS back, so clamping could not be checked."
	}
	v := fmt.Sprintf("No MSS clamping: hop %s quoted the %d-byte MSS unchanged", strings.Join(kept, ", "), mss)
	var notes []string
	if len(silent) > 0 {
		notes = append(notes, "hop "+strings.Join(silent, ", ")+" silent")
	}
	if len(unknown) > 0 {
		notes = append(notes, "hop "+strings.Join(unknown, ", ")+" quoted too little to tell")
	}
	if dest > 0 {
		notes = append(notes, fmt.Sprintf("the server answered at TTL %d", dest))
	}
	if len(notes) > 0 {
		v += " (" + strings.Join(notes, "; ") + ")"
	}
	return v + "."
}

// dscpMapMode wraps the QoS test with all 64 DSCP values (AllDSCP).
type dscpMapMode struct{}

func (dscpMapMode) Name() string { return common.InvestigationModeDSCPMap }

func (dscpMapMode) Detect(c *Client, in *investigationInput) []common.DetectedProblem {
	return nil
}

// budgetHint: eight bursts of 64 packets, the echo wait and the result
// exchange.
func (dscpMapMode) budgetHint() time.Duration { return 10 * time.Second }

func (dscpMapMode) Run(ctx context.Context, c *Client, in *investigationInput, trigger []common.DetectedProblem, forced bool) (*common.TestResult, error) {
	mode := common.InvestigationModeDSCPMap
	for i := range in.Results {
		if in.Results[i].Type == common.QoSTest && qosCoversAllDSCP(&in.Results[i]) {
			return skippedInvestigation(mode, "already ran as a test in this run (--qos-all-dscp)"), nil
		}
	}
	if !in.Deadline.IsZero() && time.Until(in.Deadline) < 10*time.Second {
		return skippedInvestigation(mode, "investigation budget exhausted"), nil
	}
	cc := c.clientFor(in.Address)
	req := cc.investigationRequest(in.Address).WithQoSParams(common.QoSTestParams{
		Mode:           "default",
		Duration:       5,
		NumDSCPPackets: 8,
		AllDSCP:        true,
	})
	res, err := cc.runQoSTestWithRequest(req, nil)
	if err != nil {
		return nil, err
	}
	res.Investigation = &common.InvestigationReport{
		Mode:    mode,
		Status:  common.InvestigationCompleted,
		Verdict: dscpMapVerdict(res),
	}
	return res, nil
}

// qosDSCPStats returns a QoS result's per-DSCP match statistics.
func qosDSCPStats(r *common.TestResult) ([]common.DSCPMatchStat, bool) {
	burst, ok := r.QoSResults["burst"].(map[string]interface{})
	if !ok {
		return nil, false
	}
	stats, ok := burst["dscp_match"].([]common.DSCPMatchStat)
	return stats, ok
}

// qosCoversAllDSCP reports whether a QoS result already mapped all 64
// DSCP values.
func qosCoversAllDSCP(r *common.TestResult) bool {
	stats, ok := qosDSCPStats(r)
	if !ok {
		return false
	}
	seen := map[int]bool{}
	for _, s := range stats {
		seen[s.DSCP] = true
	}
	return len(seen) >= len(common.AllDSCPValues)
}

// dscpMapVerdict summarises the remarking map in one sentence.
func dscpMapVerdict(r *common.TestResult) string {
	stats, ok := qosDSCPStats(r)
	if !ok || len(stats) == 0 {
		return "The server did not report which DSCP values arrived (older server or the report was lost); see the QoS table."
	}
	unchanged, lost, notMarked := 0, 0, 0
	var remarked []string
	for _, s := range stats {
		switch {
		case s.Remarked > 0:
			remarked = append(remarked, fmt.Sprintf("%d", s.DSCP))
		case s.NotMarked > 0:
			notMarked++
		case s.Sent > 0 && s.Matched >= s.Sent:
			unchanged++
		}
		if s.Sent > 0 && s.Received < s.Sent {
			lost++
		}
	}
	v := fmt.Sprintf("%d DSCP values: %d delivered unchanged", len(stats), unchanged)
	if len(remarked) > 0 {
		v += fmt.Sprintf(", %d remarked (%s)", len(remarked), strings.Join(remarked, ", "))
	}
	if lost > 0 {
		v += fmt.Sprintf(", %d with packets lost", lost)
	}
	if notMarked > 0 {
		return v + fmt.Sprintf(", %d not marked by this host. Values it did not mark say nothing about the path.", notMarked)
	}
	return v + "."
}

// skippedInvestigation is a mode's result when it cannot run here.
func skippedInvestigation(mode, reason string) *common.TestResult {
	r := newInvestigationResult(mode, "")
	r.Investigation.Status = common.InvestigationSkipped
	r.Investigation.Reason = reason
	return r
}

// isPrivilegeError reports whether a raw-socket/capture error is a missing
// privilege rather than a path problem.
func isPrivilegeError(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"needs root", "operation not permitted", "permission denied", "cap_net_raw", "don't have permission"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// investigationRequest is the base request a wrapped test runs with,
// aimed at address.
func (c *Client) investigationRequest(address string) *common.TestRequest {
	return common.ConfigToTestRequest(
		address, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	)
}

// clientFor returns c when it already targets address, else a client for
// address with the same settings (the MSS clamp walk probes the client's
// own server address).
func (c *Client) clientFor(address string) *Client {
	if address == "" || address == c.serverAddr {
		return c
	}
	cc := NewClient(address, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config)
	cc.ctx = c.ctx
	return cc
}

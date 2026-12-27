package client

import (
	"crypto/rand"
	"encoding/json"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// A TCP Fast Open trial uses the normal one-way TCP measurement protocol:
// a request, ready acknowledgement, short upload, and half-close for a
// connection result. Trial arms vary connection setup: TFO, SYN payload,
// handshake ACK delay or ACK TTL. Comparable payloads isolate these factors.
// Package variables allow tests to reduce trial durations.
var (
	// tfoTrialUploadBytes is each trial's upload: more than two of the
	// initial receive-window budget, so a
	// connection whose window scale a middlebox lost stalls inside it.
	tfoTrialUploadBytes = 256 << 10
	// tfoTrialVerdictCap bounds the upload observation window after the ready ack.
	tfoTrialVerdictCap = 500 * time.Millisecond
	// tfoTrialSampleEvery is the TCP_INFO polling interval of the
	// early-verdict rule.
	tfoTrialSampleEvery = 5 * time.Millisecond
	// tfoTrialStallFloor is the minimum time without ACK progress before
	// the early-verdict rule fires (10 x min_rtt when that is longer).
	tfoTrialStallFloor = 50 * time.Millisecond
	// tfoTrialConnectTimeout bounds the dial and the wait for the ready ack.
	tfoTrialConnectTimeout = 3 * time.Second
	// tfoTrialResultWait bounds the result wait after half-close, including
	// servers that wait for the requested one-second duration.
	tfoTrialResultWait = 1500 * time.Millisecond
	// tfoTrialGap separates consecutive trials so they never overlap.
	tfoTrialGap = 20 * time.Millisecond

	// A/B frequency stop rule: at least tfoMinEarlyTrials tfo_early
	// trials, then stop once the Wilson 95% half-width is at most
	// tfoTargetHalfWidth or at tfoMaxEarlyTrials. The plain control runs one per two
	// TFO trials, capped at tfoPlainCapClean while it has no failures
	// (Wilson upper bound ~20%).
	tfoMinEarlyTrials  = 20
	tfoMaxEarlyTrials  = 60
	tfoTargetHalfWidth = 0.12
	tfoPlainCapClean   = 15
	// tfoCookieTrials is the whole A/B phase of a cookie-never-granted
	// investigation: enough TFO trials to confirm no cookie is granted
	// (the probe already saw two fail), no plain control.
	tfoCookieTrials = 4

	// Mechanism arms: split request and delayed handshake ACK (6 each; the
	// chance of 6/6 stalls at a 36% base rate is 0.2%), cookie-only and
	// no-cookie (4 each).
	tfoMechanismTrials = 6
	tfoOptionalTrials  = 4
	// TLS arms when the TLS port answers.
	tfoTLSTrials      = 6
	tfoTLSPlainTrials = 3
	// Handshake-ACK TTL test: trials per TTL and the highest TTL tried.
	tfoAckTTLTrials = 6
	tfoAckTTLMaxHop = 4
	// Flow stickiness: pinned source ports and trials per port.
	tfoStickyPorts  = 4
	tfoStickyTrials = 3
	// tfoTrafficCap bounds one investigation's traffic (about 220 trials).
	tfoTrafficCap int64 = 60 << 20
)

// trialVerdictCap is a trial's upload cap after the ready ack: the
// tuned 500 ms on short paths, at least 15 round trips on long ones (so a
// healthy upload is not cut off before it could finish and a stall has
// time to show), and never more than 3 s.
func trialVerdictCap(minRTT time.Duration) time.Duration {
	return min(max(tfoTrialVerdictCap, 15*minRTT), max(tfoTrialVerdictCap, 3*time.Second))
}

// trialSplitBytes is how much of the request the tfo_split arm puts in the
// SYN: too little for the server to parse, so it cannot answer before the
// handshake completes.
const trialSplitBytes = 40

// trialSpec describes one trial connection.
type trialSpec struct {
	Seq  int
	Arm  string
	Addr string // server IP literal
	Port int
	TLS  bool
	// TFO dials with TCP_FASTOPEN_CONNECT (the request rides in the SYN).
	TFO bool
	// SplitBytes > 0 puts only that many request bytes in the SYN.
	SplitBytes int
	// DelayedAck sets TCP_QUICKACK=0 before connect: the kernel then holds
	// the handshake ACK, so the server's answer always overtakes it.
	DelayedAck bool
	// CookieOnly opens with a zero-length MSG_FASTOPEN (cookie, no data).
	CookieOnly bool
	// NoCookie sets TCP_FASTOPEN_NO_COOKIE (data without a cookie).
	NoCookie bool
	// AckTTL > 0 sends the handshake ACK with this TTL (set after the SYN
	// left, restored when the ready ack arrives); MinRTT times the change.
	AckTTL int
	MinRTT time.Duration
	// LocalPort > 0 binds that source port (flow-stickiness trials).
	LocalPort int
	// WaitResultOnStall waits for a stalled trial's server result (sent
	// when the server's one-second duration ends) for its view of the
	// flow; otherwise a stalled trial is aborted at once.
	WaitResultOnStall bool
	// SkipResult does not wait for a healthy trial's result: the server
	// does not answer a half-close and the result carries nothing.
	SkipResult bool
}

// trialRun is one trial's record: the report's InvestigationTrial plus
// the evidence the verdict needs that the report does not carry per trial.
type trialRun struct {
	common.InvestigationTrial
	// Server is the optional server-reported connection view.
	Server *common.ServerConnInfo
	// Final is the client's TCP_INFO at the end of the trial.
	Final *common.TCPKernelStats
	// RcvWScale is the client's own window scale (what the server should
	// have received in the SYN); MSS its send MSS.
	RcvWScale uint8
	MSS       uint32
	// MinRTT is the connection's minimum RTT (0 unknown).
	MinRTT time.Duration
	// Delivered estimates the bytes the server had received at the
	// verdict: the cumulative ACK plus the SACKed segments above it.
	Delivered uint64
	// Traffic counts the bytes this trial put on the wire both ways
	// (payload only).
	Traffic int64
	// ResultOnEOF is set when the server answered the half-close with its
	// result (a server that does not makes later trials skip the wait);
	// ResultChecked marks that the trial waited to find out.
	ResultOnEOF   bool
	ResultChecked bool
}

// Failure criteria: which trial outcomes count as a failure depends on the
// problem the investigation looks into.
const (
	// failStall: the upload stalled (the default; stall-after-handshake).
	failStall = "stall"
	// failSYNData: the SYN data was not acknowledged or the SYN had to be
	// retransmitted (syn-data-dropped, kernel-blackhole).
	failSYNData = "syn-data"
	// failCookie: the connection went without SYN data because no cookie
	// was granted (cookie-never-granted).
	failCookie = "cookie"
)

// armUsesTFO reports whether an arm dials with TCP Fast Open.
func armUsesTFO(arm string) bool {
	return arm != common.TFOArmPlain && arm != common.TFOArmTLSPlain
}

// trialFailed reports whether a trial counts as a failure under criterion,
// and whether it counts at all (local errors are left out of the rates).
// Connection failures count against every arm alike.
func trialFailed(t common.InvestigationTrial, criterion string) (failed, counted bool) {
	switch t.Outcome {
	case common.TrialError, "":
		return false, false
	case common.TrialConnectFailed:
		return true, true
	}
	tfo := armUsesTFO(t.Arm)
	switch criterion {
	case failSYNData:
		if !tfo {
			return t.Outcome == common.TrialStalled, true
		}
		return t.Outcome == common.TrialSYNDataNotAcked, true
	case failCookie:
		if !tfo {
			return false, true
		}
		return t.Outcome == common.TrialCookieUnavailable, true
	}
	return t.Outcome == common.TrialStalled, true
}

// armCounts tallies an arm's failures under criterion; a negative ackTTL
// takes every TTL, otherwise only trials with that AckTTL. Pinned trials
// (flow stickiness) never count: re-using a 4-tuple is an experiment of
// its own with side effects of its own.
//
// Under failCookie a trial without a cookie is no failure if a later one
// had it: the first connection to a server always goes without, and is how
// the cookie is asked for.
func armCounts(trials []trialRun, arm, criterion string, ackTTL int) (failures, n int) {
	granted := -1
	if criterion == failCookie {
		granted = lastTrialWithCookie(trials)
	}
	for i, t := range trials {
		if t.Arm != arm || t.Pinned || (ackTTL >= 0 && t.AckTTL != ackTTL) {
			continue
		}
		f, counted := trialFailed(t.InvestigationTrial, criterion)
		if !counted {
			continue
		}
		n++
		if f && !(t.Outcome == common.TrialCookieUnavailable && i < granted) {
			failures++
		}
	}
	return failures, n
}

// lastTrialWithCookie is the index of the last trial that held a cookie, so
// its SYN carried data; -1 if none did.
func lastTrialWithCookie(trials []trialRun) int {
	for i := len(trials) - 1; i >= 0; i-- {
		t := trials[i]
		if t.Arm == common.TFOArmNoCookie || t.Arm == common.TFOArmCookieOnly {
			continue
		}
		if t.SYNData != nil && *t.SYNData || t.Outcome == common.TrialSYNDataNotAcked {
			return i
		}
	}
	return -1
}

// abShouldStop is the A/B stop rule for the tfo_early arm: never before
// minTrials, always at maxTrials, otherwise once the Wilson 95% interval's
// half-width is at most halfWidth.
func abShouldStop(failures, n, minTrials, maxTrials int, halfWidth float64) bool {
	if n < minTrials {
		return false
	}
	if n >= maxTrials {
		return true
	}
	r := common.NewRateEstimate("", "", failures, n)
	return (r.Upper-r.Lower)/2 <= halfWidth
}

// trialRequest builds a one-way TCP request with explicit size, duration
// and parallelism to select throughput rather than echo handling. The
// server may report on half-close or at the duration boundary. A leading
// "trial" marker identifies deliberate resets even if only the split arm's
// first trialSplitBytes bytes arrive (common.TrialRequestPrefix).
func trialRequest(tfo bool) []byte {
	b, _ := json.Marshal(struct {
		Trial       bool            `json:"trial"`
		Type        common.TestType `json:"type"`
		Size        common.TestSize `json:"size"`
		Parallel    int             `json:"parallel"`
		Duration    int             `json:"duration"`
		BufferSize  int             `json:"buffer-size"`
		UseFastOpen bool            `json:"use-fast-open"`
	}{true, common.TCPTest, common.SmallTest, 1, 1, 0, tfo})
	return append(b, '\n')
}

var (
	trialPayloadOnce sync.Once
	trialPayloadBuf  []byte
)

// trialPayload returns random upload data (random, not zeros, so links
// with payload compression cannot shrink it), at least n bytes long.
func trialPayload(n int) []byte {
	trialPayloadOnce.Do(func() {
		trialPayloadBuf = make([]byte, 1<<20)
		_, _ = rand.Read(trialPayloadBuf)
	})
	if n <= len(trialPayloadBuf) {
		return trialPayloadBuf[:n]
	}
	out := make([]byte, n)
	for off := 0; off < n; off += len(trialPayloadBuf) {
		copy(out[off:], trialPayloadBuf)
	}
	return out
}

// stallFingerprint reports whether a stalled trial's delivered bytes sit
// at the plateau the window-scale-loss mechanism produces: the SYN's
// sequence slot and data plus one server receive window (about one SYN-ACK
// window), within a few segments.
func stallFingerprint(t trialRun) bool {
	got := max(t.Delivered, t.BytesAcked)
	if t.Outcome != common.TrialStalled || t.InitialSndWnd == 0 || got == 0 {
		return false
	}
	mss := uint64(t.MSS)
	if mss == 0 {
		mss = 1448
	}
	plateau := uint64(t.SYNBytes) + 1 + uint64(t.InitialSndWnd)
	diff := int64(got) - int64(plateau)
	if diff < 0 {
		diff = -diff
	}
	return uint64(diff) <= 3*mss
}

// millis converts a duration to fractional milliseconds.
func millis(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

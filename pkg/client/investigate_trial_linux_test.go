//go:build linux

package client

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// TestTFOTrialArmsLoopback runs every trial arm against a local server:
// without a middlebox each upload completes, the TFO arms carry their
// request in the SYN once the cookie is cached, and the split arm carries
// no more than its first bytes.
func TestTFOTrialArmsLoopback(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	port := s.GetTCPPort()

	for i := 0; i < 2; i++ {
		runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: port, TFO: true})
	}

	cases := []struct {
		spec    trialSpec
		synData bool
	}{
		{trialSpec{Arm: common.TFOArmEarly, TFO: true}, true},
		{trialSpec{Arm: common.TFOArmPlain}, false},
		{trialSpec{Arm: common.TFOArmSplit, TFO: true, SplitBytes: trialSplitBytes}, true},
		{trialSpec{Arm: common.TFOArmDelayedAck, TFO: true, DelayedAck: true}, true},
		{trialSpec{Arm: common.TFOArmCookieOnly, CookieOnly: true}, false},
		{trialSpec{Arm: common.TFOArmTLS, TLS: true, TFO: true}, false},
		{trialSpec{Arm: common.TFOArmTLSPlain, TLS: true}, false},
	}
	for i, tc := range cases {
		sp := tc.spec
		sp.Seq, sp.Addr = i+1, "127.0.0.1"
		sp.Port = port
		if sp.TLS {
			sp.Port = s.GetTLSPort()
		}
		tr := runTFOTrial(ctx, sp)
		t.Logf("%-16s outcome=%s syn=%v fail=%s synBytes=%d ready=%.2fms dur=%.1fms acked=%d mbps=%.0f server=%v err=%q",
			sp.Arm, tr.Outcome, deref(tr.SYNData), tr.FastOpenClientFail, tr.SYNBytes, tr.ReadyMs, tr.DurationMs, tr.BytesAcked, tr.Mbps, tr.Server != nil, tr.Error)
		if tr.Outcome != common.TrialHealthy {
			t.Errorf("%s: outcome %q (%s), want healthy", sp.Arm, tr.Outcome, tr.Error)
			continue
		}
		if tr.LocalPort == 0 || tr.ReadyMs <= 0 || tr.BytesAcked < uint64(tfoTrialUploadBytes) {
			t.Errorf("%s: incomplete record %+v", sp.Arm, tr.InvestigationTrial)
		}
		if tc.synData && (tr.SYNData == nil || !*tr.SYNData) {
			t.Errorf("%s: SYN data not used with a cached cookie (fail %s)", sp.Arm, tr.FastOpenClientFail)
		}
		if sp.Arm == common.TFOArmPlain && tr.SYNData != nil && *tr.SYNData {
			t.Errorf("plain trial reports SYN data")
		}
		if sp.Arm == common.TFOArmSplit && (tr.SYNBytes == 0 || tr.SYNBytes > trialSplitBytes) {
			t.Errorf("split trial carried %d bytes in the SYN, want 1..%d", tr.SYNBytes, trialSplitBytes)
		}
		if sp.Arm == common.TFOArmEarly && tr.SYNBytes != len(trialRequest(true)) {
			t.Errorf("early trial carried %d bytes in the SYN, want the whole request (%d)", tr.SYNBytes, len(trialRequest(true)))
		}
		if tr.Traffic <= 0 {
			t.Errorf("%s: no traffic recorded", sp.Arm)
		}
	}
}

func TestTFOTrialPinnedPortReuse(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx := context.Background()
	first := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true})
	if first.LocalPort == 0 {
		t.Fatalf("first trial: %+v", first.InvestigationTrial)
	}
	for i := 0; i < 3; i++ {
		tr := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true, LocalPort: first.LocalPort})
		if tr.Outcome != common.TrialHealthy || tr.LocalPort != first.LocalPort || !tr.Pinned {
			t.Fatalf("pinned trial %d: outcome %s port %d pinned %v err %q", i, tr.Outcome, tr.LocalPort, tr.Pinned, tr.Error)
		}
	}
}

// TestTFOTrialAckTTLTooLate: when the SYN-ACK is processed before the TTL
// could be lowered (here loopback answers in microseconds while the trial
// waits a quarter of the 1 ms min RTT it was given), the handshake ACK left
// at full TTL. The trial must be left out of the TTL test, not counted as
// "ACK TTL 1" - that would show the base rate at K=1 and place the box at
// hop 1 with high confidence on any path with a min RTT near 1 ms.
func TestTFOTrialAckTTLTooLate(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	port := s.GetTCPPort()
	for i := 0; i < 2; i++ {
		runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: port, TFO: true})
	}
	tr := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmAckTTL, Addr: "127.0.0.1", Port: port, TFO: true, AckTTL: 1, MinRTT: time.Millisecond})
	if tr.Outcome != common.TrialError || !strings.Contains(tr.Error, "before the TTL could be lowered") {
		t.Fatalf("late TTL change: outcome %q error %q, want an excluded trial", tr.Outcome, tr.Error)
	}
	if _, counted := trialFailed(tr.InvestigationTrial, failStall); counted {
		t.Fatal("a trial whose ACK left at full TTL must not count in the TTL test")
	}
}

// TestWaitPrecise: the ACK-TTL delay is a fraction of a millisecond, which
// time.Sleep overshoots by about a millisecond on Linux.
func TestWaitPrecise(t *testing.T) {
	const d = 200 * time.Microsecond
	best := time.Hour
	for i := 0; i < 5; i++ {
		start := time.Now()
		waitPrecise(d)
		el := time.Since(start)
		if el < d {
			t.Fatalf("waitPrecise(%v) returned after %v", d, el)
		}
		best = min(best, el)
	}
	if best > 700*time.Microsecond {
		t.Fatalf("waitPrecise(%v) took at least %v", d, best)
	}
}

// TestTFOTrialConnectFailure classifies a refused connection.
func TestTFOTrialConnectFailure(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	port := s.GetTCPPort()
	_ = s.Stop()
	tr := runTFOTrial(context.Background(), trialSpec{Arm: common.TFOArmPlain, Addr: "127.0.0.1", Port: port})
	if tr.Outcome != common.TrialConnectFailed || tr.Phase != common.PhaseHandshake || tr.Error == "" {
		t.Fatalf("refused trial: %+v", tr.InvestigationTrial)
	}
	if f, counted := trialFailed(tr.InvestigationTrial, failStall); !f || !counted {
		t.Fatalf("a connect failure must count as a failure")
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

package client

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// requireLoopbackTFO skips a test whose assertions need TCP Fast Open to
// work on this host: Linux with net.ipv4.tcp_fastopen allowing both the
// client (0x1) and server (0x2) side.
func requireLoopbackTFO(t *testing.T) {
	t.Helper()
	if !isTCPFastOpenSupported() {
		t.Skip("TCP Fast Open client support is Linux-only")
	}
	raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_fastopen")
	if err != nil {
		t.Skipf("cannot read net.ipv4.tcp_fastopen: %v", err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || v&0x3 != 0x3 {
		t.Skipf("net.ipv4.tcp_fastopen=%q lacks 0x3", strings.TrimSpace(string(raw)))
	}
}

// fastOpenTestParams is a short one-way test, enough to exercise the dial
// and the diagnostics without a long transfer.
func fastOpenTestParams(parallel int) common.TCPTestParams {
	return common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: parallel, Duration: 1, OneWay: true}
}

// The plain TCP test dials with TCP Fast Open by default: every stream is
// recorded in TCPStreams with the kernel's view, the aggregate counts the
// TFO streams, and the result keeps its plain type. By the second run the
// cookie is cached, so every stream's SYN carries its request.
func TestPlainTCPTestDialsFastOpen(t *testing.T) {
	requireLoopbackTFO(t)
	_, c := startLocalServer(t, "127.0.0.1", false)

	const parallel = 2
	var first, second *common.TestResult
	var err1, err2 error
	runWithTimeout(t, 30*time.Second, func() {
		first, err1 = c.RunTCPTest(fastOpenTestParams(parallel))
		second, err2 = c.RunTCPTest(fastOpenTestParams(parallel))
	})
	if err1 != nil || err2 != nil {
		t.Fatalf("RunTCPTest: %v / %v", err1, err2)
	}
	for i, r := range []*common.TestResult{first, second} {
		if r.Type != common.TCPTest {
			t.Fatalf("run %d: Type = %q, want the plain tcp type", i, r.Type)
		}
		if !r.FastOpenAttempted || r.FastOpenStreams != parallel {
			t.Fatalf("run %d: FastOpenAttempted=%v FastOpenStreams=%d, want true/%d", i, r.FastOpenAttempted, r.FastOpenStreams, parallel)
		}
		if len(r.TCPStreams) != parallel {
			t.Fatalf("run %d: %d TCPStreams, want %d", i, len(r.TCPStreams), parallel)
		}
		for j, d := range r.TCPStreams {
			if d.Stream != j {
				t.Fatalf("run %d: TCPStreams[%d].Stream = %d, want stream order", i, j, d.Stream)
			}
			if !d.FastOpenAttempted || d.TLS || d.Kernel == nil || d.SYNData == nil {
				t.Fatalf("run %d stream %d: %+v, want a TFO dial with the kernel's view", i, j, d)
			}
			if d.SYNBytes <= 0 || d.ReadyMs <= 0 || d.LocalAddr == "" {
				t.Fatalf("run %d stream %d: SYNBytes=%d ReadyMs=%v LocalAddr=%q", i, j, d.SYNBytes, d.ReadyMs, d.LocalAddr)
			}
		}
		if r.ServerConn != nil {
			t.Fatalf("run %d: ServerConn left on the aggregate", i)
		}
	}
	for j, d := range second.TCPStreams {
		if !*d.SYNData {
			t.Fatalf("second run stream %d: SYN data not used (fail %s)", j, d.FastOpenClientFail)
		}
	}
	if second.FastOpenUsedStreams != parallel || !second.FastOpenSuccessful {
		t.Fatalf("second run: FastOpenUsedStreams=%d FastOpenSuccessful=%v", second.FastOpenUsedStreams, second.FastOpenSuccessful)
	}
	if got := common.FastOpenStatus(*second); got != "used 2/2" {
		t.Fatalf("FastOpenStatus = %q, want \"used 2/2\"", got)
	}
}

// NoFastOpen on the params, or --use-tcp-fast-open=false on the client,
// keeps every stream off TFO: no attempt, no Fast Open row.
func TestPlainTCPTestWithoutFastOpen(t *testing.T) {
	s, c := startLocalServer(t, "127.0.0.1", false)
	disabled := NewClient("127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), 53, "", false, false, false, false, true, cfgUseTFOFalse{})

	for name, run := range map[string]func() (*common.TestResult, error){
		"NoFastOpen param": func() (*common.TestResult, error) {
			p := fastOpenTestParams(1)
			p.NoFastOpen = true
			return c.RunTCPTest(p)
		},
		"disabled by config": func() (*common.TestResult, error) {
			return disabled.RunTCPTest(fastOpenTestParams(1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			var r *common.TestResult
			var err error
			runWithTimeout(t, 30*time.Second, func() { r, err = run() })
			if err != nil {
				t.Fatalf("RunTCPTest: %v", err)
			}
			if r.FastOpenAttempted || r.FastOpenStreams != 0 || common.HasFastOpenInfo(*r) {
				t.Fatalf("TFO attempted: %+v", r)
			}
			for _, d := range r.TCPStreams {
				if d.FastOpenAttempted || (d.SYNData != nil && *d.SYNData) {
					t.Fatalf("stream dialled with TFO: %+v", d)
				}
			}
		})
	}
}

// The TLS test dials TFO too: the ClientHello rides in the SYN.
func TestTLSTestDialsFastOpen(t *testing.T) {
	requireLoopbackTFO(t)
	_, c := startLocalServer(t, "127.0.0.1", true)

	var first, second *common.TestResult
	var err1, err2 error
	runWithTimeout(t, 30*time.Second, func() {
		first, err1 = c.RunTCPTest(fastOpenTestParams(1))
		second, err2 = c.RunTCPTest(fastOpenTestParams(1))
	})
	if err1 != nil || err2 != nil {
		t.Fatalf("RunTCPTest over TLS: %v / %v", err1, err2)
	}
	for i, r := range []*common.TestResult{first, second} {
		if len(r.TCPStreams) != 1 || !r.TCPStreams[0].TLS || !r.TCPStreams[0].FastOpenAttempted || !r.FastOpenAttempted {
			t.Fatalf("run %d: %+v, want one TLS stream dialled with TFO", i, r.TCPStreams)
		}
	}
	if d := second.TCPStreams[0]; d.SYNData == nil || !*d.SYNData {
		t.Fatalf("second TLS run: SYN data not used: %+v", d)
	}
}

// When the dedicated Fast Open test's detection fails it falls back to the
// plain path with NoFastOpen: no stream tries TFO, so the result carries no
// FastOpenAttempted and the CLI's labelFastOpenResult reports it as plain.
func TestFastOpenTestFallbackDisablesTFO(t *testing.T) {
	s, c := startLocalServer(t, "127.0.0.1", false)

	key := joinHostPort("127.0.0.1", s.GetTCPPort())
	c.foProbes.mu.Lock()
	c.foProbes.byAddr = map[string]*common.FastOpenProbe{key: {Address: key, Time: time.Now(), Reachable: true}}
	c.foProbes.mu.Unlock()

	p := fastOpenTestParams(1)
	p.UseFastOpen = true
	var r *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() { r, err = c.RunTCPTest(p) })
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if r.Type != common.TCPTest || r.FastOpenAttempted || r.FastOpenStreams != 0 {
		t.Fatalf("fallback result %+v: want a plain tcp result without TFO", r)
	}
	for _, d := range r.TCPStreams {
		if d.FastOpenAttempted {
			t.Fatalf("fallback stream dialled TFO: %+v", d)
		}
	}
}

// RunTestsWithRequest runs the investigations it is asked for after the
// tests and returns them in their own list. With the client's context
// already cancelled nothing reaches the network: every mode reports that
// the budget ran out, which is enough to check the wiring.
func TestRunTestsWithRequestInvestigations(t *testing.T) {
	c := NewClient("127.0.0.1", 59995, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.SetContext(ctx)

	req := common.ConfigToTestRequest("127.0.0.1", 59995, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	req.TestTypes = []common.TestType{common.TCPTest}
	req.Size, req.Parallel, req.Duration = common.SmallTest, 1, 1

	var out *common.MultiTestResults
	var err error
	_ = captureStdout(func() {
		req.Investigate = common.InvestigateAll
		out, err = c.RunTestsWithRequest(req)
	})
	if err != nil {
		t.Fatalf("RunTestsWithRequest: %v", err)
	}
	if out.Problems == nil {
		t.Fatalf("Problems is nil, want a (possibly empty) slice")
	}
	if len(out.Investigations) != len(InvestigationModeNames()) || len(out.Investigations) != 3 {
		t.Fatalf("%d investigations, want one per mode (%v)", len(out.Investigations), InvestigationModeNames())
	}
	for _, inv := range out.Investigations {
		if inv.Investigation == nil {
			t.Fatalf("investigation result without a report: %+v", inv)
		}
		if _, clash := out.Results[inv.Type]; clash && inv.Type == common.TCPTest {
			t.Fatalf("investigation landed in Results")
		}
	}

	c2 := NewClient("127.0.0.1", 59995, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	c2.SetContext(ctx)
	req.Investigate = common.InvestigateOff
	_ = captureStdout(func() { out, err = c2.RunTestsWithRequest(req) })
	if err != nil || len(out.Investigations) != 0 || out.Problems != nil {
		t.Fatalf("Investigate off: err=%v investigations=%d problems=%v", err, len(out.Investigations), out.Problems)
	}
}

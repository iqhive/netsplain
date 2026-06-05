package client

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// SetContext must make a running test observe the caller's cancellation:
// a TCP test asked to run for far longer than the context survives must
// stop promptly instead of running to completion against a caller that has
// gone away.
func TestSetContextCancelsRunningTCPTest(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)

	ctx, cancel := context.WithCancel(context.Background())
	c.SetContext(ctx)
	time.AfterFunc(300*time.Millisecond, cancel)

	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)

		_, _ = c.RunTCPTestWithProgress(common.TCPTestParams{Size: common.SmallTest, Duration: 30}, nil, nil)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunTCPTestWithProgress did not observe context cancellation within 10s of a 300ms cancel on a 30s test")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("test took %v to stop after its context was cancelled at 300ms", elapsed)
	}
}

// A cancellation that lands during the download leg must interrupt the
// blocked read rather than wait for the leg's idle timeout or its full
// length.
func TestSetContextCancelsDuringDownload(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)

	ctx, cancel := context.WithCancel(context.Background())
	c.SetContext(ctx)
	var armed sync.Once
	progress := func(p common.TestProgress) {
		if p.Status == "finishing" && p.Direction != common.DirectionDownload {
			armed.Do(func() { time.AfterFunc(300*time.Millisecond, cancel) })
		}
	}

	start := time.Now()
	var result *common.TestResult
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, err = c.RunTCPTestWithProgress(common.TCPTestParams{Size: common.SmallTest, Duration: 5}, progress, nil)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunTCPTestWithProgress did not observe a cancellation during the download within 10s")
	}
	if elapsed := time.Since(start); elapsed > 8*time.Second {
		t.Fatalf("run took %v after a cancel 300ms into the download", elapsed)
	}
	if err == nil && (result == nil || result.DownloadError == "") {
		t.Fatalf("cancelled download reported neither an error nor a DownloadError: %+v", result)
	}
	if err == nil && result.Download != nil {
		t.Fatal("a cancelled download must not produce a Download leg")
	}
}

// Without SetContext, tests run for their configured duration.
func TestUnsetContextDoesNotAffectTest(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	result, err := c.RunTCPTestWithProgress(common.TCPTestParams{Size: common.SmallTest, Duration: 1}, nil, nil)
	if err != nil {
		t.Fatalf("RunTCPTestWithProgress: %v", err)
	}
	if result.BytesSent == 0 {
		t.Fatal("no data sent")
	}
}

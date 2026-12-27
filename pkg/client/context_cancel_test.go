package client

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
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

// startSilentServer is a server that accepts a test and is then of no more
// use: it never sends a result, and reads what arrives only if reads is
// set.
func startSilentServer(t *testing.T, reads bool) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func() {
				r := bufio.NewReader(conn)
				if _, err := r.ReadBytes('\n'); err != nil {
					return
				}
				_, _ = io.WriteString(conn, `{"status":"ready"}`+"\n")
				if reads {
					_, _ = io.Copy(io.Discard, r)
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// A cancelled TCP test must not wait for a server that has gone silent. It
// used to wait for the result for as long as the test was meant to take,
// which can be an hour.
func TestCancelledTCPTestDoesNotWaitForASilentServer(t *testing.T) {
	stream := func(run func(c *Client, req *common.TestRequest, data []byte) error) func(*Client, *common.TestRequest) error {
		return func(c *Client, req *common.TestRequest) error { return run(c, req, make([]byte, 64<<10)) }
	}
	for _, tt := range []struct {
		name  string
		reads bool
		run   func(c *Client, req *common.TestRequest) error
	}{
		{"server that keeps reading", true, func(c *Client, req *common.TestRequest) error {
			_, err := c.runTCPTestWithRequest(req, nil, nil)
			return err
		}},
		{"server that stops reading", false, func(c *Client, req *common.TestRequest) error {
			_, err := c.runTCPTestWithRequest(req, nil, nil)
			return err
		}},
		{"Fast Open stream", true, stream(func(c *Client, req *common.TestRequest, data []byte) error {
			_, err := c.runSingleTCPFastOpenTest(0, req, data, &tcpRunStats{}, nil)
			return err
		})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			port := startSilentServer(t, tt.reads)
			c := NewClient("127.0.0.1", port, 0, 0, 0, 53, "", false, false, false, false, true, nil)
			req := common.ConfigToTestRequest("127.0.0.1", port, 0, 0, 0, 53, "", false, false, false, false, true, nil).
				WithTCPParams(common.TCPTestParams{Size: common.MediumTest, Parallel: 1, Duration: 20, OneWay: true, NoFastOpen: true})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.SetContext(ctx)

			var cancelled time.Time
			time.AfterFunc(300*time.Millisecond, func() { cancelled = time.Now(); cancel() })
			done := make(chan error, 1)
			go func() { done <- tt.run(c, req) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("a test without a result succeeded")
				}
				if waited := time.Since(cancelled); waited > time.Second {
					t.Fatalf("returned %v after the cancel", waited)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still waiting for the server 5s after a cancel at 300ms")
			}
		})
	}
}

// The caller is told why its test ended, not that a connection was closed.
func TestCancelledTCPTestReturnsTheCause(t *testing.T) {
	port := startSilentServer(t, true)
	c := NewClient("127.0.0.1", port, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	stopped := errors.New("stopped by the user")
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	c.SetContext(ctx)
	time.AfterFunc(200*time.Millisecond, func() { cancel(stopped) })
	var err error
	runWithTimeout(t, 5*time.Second, func() {
		_, err = c.RunTCPTest(common.TCPTestParams{Size: common.MediumTest, Parallel: 1, Duration: 20, OneWay: true, NoFastOpen: true})
	})
	if !errors.Is(err, stopped) {
		t.Fatalf("error %v, want %v", err, stopped)
	}
}

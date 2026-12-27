package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestHTTPTestCancellationInterruptsRequest(t *testing.T) {
	for _, phase := range []string{"headers", "body"} {
		t.Run(phase, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			var startOnce, releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if phase == "body" {
					w.Header().Set("Content-Length", "100")
					_, _ = w.Write([]byte("x"))
					w.(http.Flusher).Flush()
				}
				startOnce.Do(func() { close(started) })
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer srv.Close()

			defer unblock()
			c := NewClient("", 0, 0, 0, 0, 0, "", false, false, false, false, false, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.SetContext(ctx)
			done := make(chan error, 1)
			go func() {
				_, err := c.RunHTTPTest(common.HTTPTestParams{URL: srv.URL, Method: "GET", Queries: 3, Serial: 3, Parallel: 1})
				done <- err
			}()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("HTTP request never reached the server")
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("cancellation cause lost: %v", err)
				}
			case <-time.After(time.Second):
				unblock()
				t.Errorf("HTTP test ignored cancellation; it ended with %v once the server let go", <-done)
			}
			if n := requests.Load(); n != 1 {
				t.Errorf("sent %d requests; cancelled runs must stop after the in-flight request", n)
			}
		})
	}
}

func TestDNSTestReturnsCancellation(t *testing.T) {
	c := NewClient("", 0, 0, 0, 0, 1, "127.0.0.1", false, false, false, false, false, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.SetContext(ctx)
	_, err := c.RunDNSTest(common.DNSTestParams{Queries: 1, Serial: 1, RecordType: "A", RecordName: "example.test."})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled DNS run reported a completed measurement: %v", err)
	}
}

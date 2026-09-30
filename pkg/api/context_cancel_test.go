package api

import (
	"context"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// The API passes the caller's context to each client so disconnects,
// timeouts and cancellation stop the running test.
func TestAPIContextCancelsRunningTest(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAPI(authManager)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)

	start := time.Now()
	done := make(chan struct{})
	var result *common.TestResult
	var runErr error
	go func() {
		defer close(done)

		result, runErr = a.RunTCPTest(ctx, "127.0.0.1", s.GetTCPPort(), 0, common.SmallTest, 1024, 1, 30, 64, false, false, false, 0, 0, 0, false, false)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a.RunTCPTest did not return within 10s of its context being cancelled at 300ms into a 30s test")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("a.RunTCPTest took %v to stop after cancellation, want well under the 30s requested duration", elapsed)
	}
	_ = result
	_ = runErr
}

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func TestQUICCancellationInterruptsReadyWait(t *testing.T) {
	ln, err := quic.ListenAddr("127.0.0.1:0", fakeQUICTLSConfig(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		session, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer func() { _ = session.CloseWithError(0, "done") }()
		stream, err := session.AcceptStream(ctx)
		if err != nil {
			return
		}
		if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
			return
		}
		close(started)

		select {
		case <-session.Context().Done():
		case <-release:
		}
	}()
	c := NewClient("127.0.0.1", 0, 0, 0, ln.Addr().(*net.UDPAddr).Port, 0, "", false, false, false, false, false, nil)
	c.SetContext(ctx)
	done := make(chan error, 1)
	go func() {
		_, err := c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 30})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("QUIC init never reached the server")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation cause lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("QUIC ready wait ignored cancellation")
	}
}

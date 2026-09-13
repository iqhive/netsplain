package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestUDPControlExchangeObservesCancellation(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _, _ = server.ReadFromUDP(make([]byte, 2048))
		cancel()
	}()
	start := time.Now()
	var result common.TestResult
	err = exchangeUDPControlContext(ctx, conn, common.NewUDPControlPacket(1, 0), &result)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("control exchange lost cancellation: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("control exchange waited for result retries after cancellation")
	}
}

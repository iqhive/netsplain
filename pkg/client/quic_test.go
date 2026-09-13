package client

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestRunQUICTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.RunQUICTest(common.QUICTestParams{
		Size:     "invalid",
		Duration: 1,
	})
	if err == nil {
		t.Error("Expected error for invalid test size")
	}
}

func TestRunQUICTestPreservesDialError(t *testing.T) {
	c := NewClient("127.0.0.1", 0, 0, 0, 5202, 0, "", false, false, false, false, false, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.SetContext(ctx)
	_, err := c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dial error lost: %v", err)
	}
	if !strings.Contains(err.Error(), "127.0.0.1:5202") || !strings.Contains(err.Error(), "UDP port 5202") {
		t.Fatalf("error omits the QUIC endpoint or firewall hint: %v", err)
	}
}

func TestRunQUICTest_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 59997, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.RunQUICTest(common.QUICTestParams{
		Size:     common.SmallTest,
		Duration: 1,
	})
	if err == nil {
		t.Error("Expected error for unreachable server in QUIC test")
	}
}

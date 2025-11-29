package client

import (
	"context"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

type cfgUseTFOFalse struct{}

func (c cfgUseTFOFalse) UseTCPFastOpen() bool { return false }

func TestDetectAndCacheTFOSkipsWhenDisabled(t *testing.T) {
	cl := NewClient("127.0.0.1", 5201, 0, 0, 0, 53, "8.8.8.8", false, false, false, false, true, cfgUseTFOFalse{})
	req := &common.TestRequest{
		ServerAddr:    "127.0.0.1",
		ServerTCPPort: 5201,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	if got := cl.detectAndCacheTFO(ctx, req); got {
		t.Fatalf("expected detectAndCacheTFO to return false when disabled, got true")
	}
}

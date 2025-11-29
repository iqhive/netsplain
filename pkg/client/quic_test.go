package client

import (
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

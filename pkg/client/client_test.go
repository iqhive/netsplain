package client

import (
	"testing"
)

func TestRunTCPTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, false, false, false)
	_, err := c.RunTCPTest("invalid", 1, 1, 1)
	if err == nil {
		t.Error("Expected error for invalid test size")
	}
}

func TestRunUDPTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, false, false, false)
	_, err := c.RunUDPTest("invalid", 1, 1)
	if err == nil {
		t.Error("Expected error for invalid test size")
	}
}

func TestDiscoverMTU_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 59999, false, false, false)
	_, err := c.DiscoverMTU()
	if err == nil {
		t.Error("Expected error for unreachable server in MTU discovery")
	}
}

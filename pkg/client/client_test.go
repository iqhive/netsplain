package client

import (
	"net"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestRunTCPTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5203, 53, "8.8.8.8", false, false, false)
	_, err := c.RunTCPTest(common.TCPTestParams{
		Size:       "invalid",
		Parallel:   1,
		Duration:   1,
		BufferSize: 1,
	})
	if err == nil {
		t.Error("Expected error for invalid test size")
	}
}

func TestRunUDPTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5203, 53, "8.8.8.8", false, false, false)
	_, err := c.RunUDPTest(common.UDPTestParams{
		Size:      "invalid",
		Duration:  1,
		Bandwidth: 1,
	})
	if err == nil {
		t.Error("Expected error for invalid test size")
	}
}

func TestDiscoverMTU_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 59999, 5203, 53, "8.8.8.8", false, false, false)
	_, err := c.DiscoverMTU()
	if err == nil {
		t.Error("Expected error for unreachable server in MTU discovery")
	}
}

func TestRunTCPTestSingleAddress(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5203, 53, "8.8.8.8", false, false, false)
	_, err := c.runTCPTestSingleAddress(common.SmallTest, 1, 1, 1)
	if err == nil {
		t.Error("Expected error for no server running")
	}
}

func TestRunUDPTestSingleAddress(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5203, 53, "8.8.8.8", false, false, false)
	_, err := c.runUDPTestSingleAddress(common.SmallTest, 1, 1)
	if err == nil {
		t.Error("Expected error for no server running")
	}
}

func TestIsIPv4Address(t *testing.T) {
	tests := []struct {
		addr     string
		expected bool
	}{
		{"127.0.0.1", true},
		{"::1", false},
		{"192.168.1.1", true},
		{"2001:db8::1", false},
	}

	for _, test := range tests {
		result := isIPv4Address(test.addr)
		if result != test.expected {
			t.Errorf("isIPv4Address(%s) = %v, expected %v", test.addr, result, test.expected)
		}
	}
}

func TestIsIPv6ConnectionError(t *testing.T) {
	ipv6Error := net.OpError{Err: &net.AddrError{Err: "no suitable IPv6 address found"}}

	if !isIPv6ConnectionError(&ipv6Error) {
		t.Error("Expected true for IPv6 connection error")
	}

	otherError := net.OpError{Err: &net.AddrError{Err: "connection refused"}}

	if isIPv6ConnectionError(&otherError) {
		t.Error("Expected false for non-IPv6 connection error")
	}
}

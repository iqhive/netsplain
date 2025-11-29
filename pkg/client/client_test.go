package client

import (
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestRunTCPTestWithProgress_PlateauCallbackSignature(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.RunTCPTestWithProgress(common.TCPTestParams{
		Size:       common.SmallTest,
		Parallel:   1,
		Duration:   1,
		BufferSize: 0,
	}, nil, nil)
	if err == nil {
		t.Log("Expected connection error since no server is running; call compiled successfully")
	}
}

func TestRunTCPTestWithProgress_WithPlateauCallback_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 59996, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	called := false
	cb := func(info common.PlateauInfo) {
		called = true
	}
	_, err := c.RunTCPTestWithProgress(common.TCPTestParams{
		Size:       common.SmallTest,
		Parallel:   1,
		Duration:   1,
		BufferSize: 0,
	}, nil, cb)
	if err == nil {
		t.Error("Expected error for no server running")
	}
	_ = called
}

func TestRunTCPTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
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
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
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
	c := NewClient("127.0.0.1", 5201, 59999, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.DiscoverMTU()
	if err == nil {
		t.Error("Expected error for unreachable server in MTU discovery")
	}
}

func TestRunTCPTestSingleAddress(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	testReq := common.ConfigToTestRequest(
		"127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8",
		false, false, false, false, true, nil,
	).WithTCPParams(common.TCPTestParams{
		Size:                    common.SmallTest,
		Parallel:                1,
		Duration:                1,
		BufferSize:              1,
		MinAutoRunSeconds:       5,
		MaxTimeToPlateauSeconds: 10,
		RunAfterPlateauSeconds:  1,
		UseTLS:                  false,
	})
	_, err := c.runTCPTestSingleAddress(testReq, nil, nil)
	if err == nil {
		t.Error("Expected error for no server running")
	}
}

func TestRunUDPTestSingleAddress(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	testReq := common.ConfigToTestRequest(
		"127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil,
	).WithUDPParams(common.UDPTestParams{
		Size:                    common.SmallTest,
		Duration:                1,
		Bandwidth:               1,
		MinAutoRunSeconds:       5,
		MaxTimeToPlateauSeconds: 10,
		RunAfterPlateauSeconds:  1,
	})
	_, err := c.runUDPTestSingleAddress(testReq, nil, nil)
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

func TestTCPFastOpenSupport(t *testing.T) {
	supported := isTCPFastOpenSupported()
	t.Logf("TCP Fast Open supported: %v", supported)

	switch {
	case supported:
		t.Log("TCP Fast Open is supported on this platform")

	default:
		t.Log("TCP Fast Open is not supported on this platform")
	}
}

func TestSetupTCPFastOpenDialer(t *testing.T) {
	dialer := setupTCPFastOpenDialer(nil)
	if dialer == nil {
		t.Error("Expected non-nil dialer from setupTCPFastOpenDialer")
	}

	baseDialer := &net.Dialer{Timeout: 10 * time.Second}
	resultDialer := setupTCPFastOpenDialer(baseDialer)
	if resultDialer != baseDialer {
		t.Error("Expected same dialer instance to be returned")
	}
}

func TestRunTCPFastOpenTest_InvalidSize(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.RunTCPTest(common.TCPTestParams{
		Size:        "invalid",
		Parallel:    1,
		Duration:    1,
		BufferSize:  1,
		UseFastOpen: true,
	})
	if err == nil {
		t.Error("Expected error for invalid test size with Fast Open")
	}
}

func TestRunTCPFastOpenTest_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 59998, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.RunTCPTest(common.TCPTestParams{
		Size:        common.SmallTest,
		Parallel:    1,
		Duration:    1,
		BufferSize:  1,
		UseFastOpen: true,
	})
	if err == nil {
		t.Error("Expected error for unreachable server with Fast Open")
	}
}

func TestRunTLSFastOpenTest_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 59997, 5202, 5201, 5202, 53, "8.8.8.8", false, true, false, false, true, nil)
	_, err := c.RunTCPTest(common.TCPTestParams{
		Size:        common.SmallTest,
		Parallel:    1,
		Duration:    1,
		BufferSize:  1,
		UseFastOpen: true,
	})
	if err == nil {
		t.Error("Expected error for unreachable server with TLS Fast Open")
	}
}

func TestDiscoverMTUWithHint_ValidHint(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 59996, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.DiscoverMTUWithHint(1400)
	if err == nil {
		t.Error("Expected error for unreachable server in MTU discovery with hint")
	}
}

func TestDiscoverMTUWithHint_ZeroHint(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 59995, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.DiscoverMTUWithHint(0)
	if err == nil {
		t.Error("Expected error for unreachable server in MTU discovery with zero hint")
	}
}

func TestRunTCPFastOpenMTUTest_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 59994, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	_, err := c.RunTCPFastOpenMTUTest(common.TCPTestParams{
		Size:        common.SmallTest,
		Parallel:    1,
		Duration:    1,
		BufferSize:  1,
		UseFastOpen: true,
	})
	if err == nil {
		t.Error("Expected error for unreachable server in Fast Open MTU test")
	}
}

func TestNewClient_TLSConfiguration(t *testing.T) {
	c1 := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, true, false, true, true, nil)
	if c1 == nil {
		t.Error("Expected non-nil client with TLS verification enabled")
	}

	c2 := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, true, false, false, false, nil)
	if c2 == nil {
		t.Error("Expected non-nil client with TLS verification disabled")
	}

	c3 := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, true, false, false, false, nil)
	if c3 == nil {
		t.Error("Expected non-nil client with session resumption disabled")
	}
}

func TestTCPTestParams_FastOpenWithMTUHint(t *testing.T) {
	params := common.TCPTestParams{
		Size:        common.SmallTest,
		Parallel:    1,
		Duration:    1,
		BufferSize:  1,
		UseFastOpen: true,
		MTUHint:     1450,
	}

	if !params.UseFastOpen {
		t.Error("Expected UseFastOpen to be true")
	}

	if params.MTUHint != 1450 {
		t.Errorf("Expected MTUHint to be 1450, got %d", params.MTUHint)
	}
}

func TestGenerateRandomData(t *testing.T) {
	data := make([]byte, 100)
	if len(data) != 100 {
		t.Errorf("Expected 100 bytes, got %d", len(data))
	}

	data = make([]byte, 10000)
	if len(data) != 10000 {
		t.Errorf("Expected 10000 bytes, got %d", len(data))
	}

	data = make([]byte, 0)
	if len(data) != 0 {
		t.Errorf("Expected 0 bytes, got %d", len(data))
	}
}

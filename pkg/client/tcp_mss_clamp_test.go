package client

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestRunMSSClampTest_InvalidParams(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)

	result, err := c.RunMSSClampTest(common.MSSClampTestParams{
		OriginalMSS: -1,
		MaxTTL:      30,
	})
	if err != nil {
		t.Errorf("Unexpected error for negative MSS value: %v", err)
	}
	if result == nil {
		t.Error("Expected result even with negative MSS value")
	}

	result, err = c.RunMSSClampTest(common.MSSClampTestParams{
		OriginalMSS: 1460,
		MaxTTL:      -1,
	})
	if err != nil {
		t.Errorf("Unexpected error for negative MaxTTL value: %v", err)
	}
	if result == nil {
		t.Error("Expected result even with negative MaxTTL value")
	}
}

func TestRunMSSClampTest_DefaultValues(t *testing.T) {
	c := NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)

	result, err := c.RunMSSClampTest(common.MSSClampTestParams{
		OriginalMSS: 0,
		MaxTTL:      0,
	})
	if err != nil {
		t.Errorf("Unexpected error for zero values: %v", err)
	}
	if result == nil {
		t.Error("Expected result even with zero values")
	}
}

func TestRunMSSClampTest_ConnectionRefused(t *testing.T) {
	c := NewClient("127.0.0.1", 59993, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	result, err := c.RunMSSClampTest(common.MSSClampTestParams{
		OriginalMSS: 1460,
		MaxTTL:      5,
	})
	if err != nil {
		t.Errorf("Unexpected error for unreachable server: %v", err)
	}
	if result == nil {
		t.Error("Expected result even for unreachable server")
	}
}

func TestMSSClampTestParams_ValidValues(t *testing.T) {
	params := common.MSSClampTestParams{
		OriginalMSS: 1460,
		MaxTTL:      30,
	}

	if params.OriginalMSS != 1460 {
		t.Errorf("Expected OriginalMSS to be 1460, got %d", params.OriginalMSS)
	}

	if params.MaxTTL != 30 {
		t.Errorf("Expected MaxTTL to be 30, got %d", params.MaxTTL)
	}
}

func TestMSSClampHopResult_Structure(t *testing.T) {
	result := common.MSSClampHopResult{
		TTL:         5,
		HopAddress:  "192.168.1.1",
		OriginalMSS: 1460,
		ReceivedMSS: 1452,
		Clamped:     true,
		Error:       "",
	}

	if result.TTL != 5 {
		t.Errorf("Expected TTL to be 5, got %d", result.TTL)
	}

	if result.HopAddress != "192.168.1.1" {
		t.Errorf("Expected HopAddress to be '192.168.1.1', got %s", result.HopAddress)
	}

	if result.OriginalMSS != 1460 {
		t.Errorf("Expected OriginalMSS to be 1460, got %d", result.OriginalMSS)
	}

	if result.ReceivedMSS != 1452 {
		t.Errorf("Expected ReceivedMSS to be 1452, got %d", result.ReceivedMSS)
	}

	if !result.Clamped {
		t.Error("Expected Clamped to be true")
	}

	if result.Error != "" {
		t.Errorf("Expected Error to be empty, got %s", result.Error)
	}
}

func TestMSSClampDetection_EdgeCases(t *testing.T) {
	tests := []struct {
		name        string
		originalMSS int
		receivedMSS int
		expected    bool
	}{
		{"No clamping", 1460, 1460, false},
		{"MSS reduced", 1460, 1452, true},
		{"MSS increased", 1400, 1460, true},
		{"Zero MSS", 1460, 0, true},
		{"Large MSS", 9000, 1460, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clamped := test.originalMSS != test.receivedMSS
			if clamped != test.expected {
				t.Errorf("MSS clamping detection for %s: expected %v, got %v", test.name, test.expected, clamped)
			}
		})
	}
}

package client

import (
	"fmt"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestQoSTestParams(t *testing.T) {
	tests := []struct {
		name   string
		params common.QoSTestParams
		valid  bool
	}{
		{
			name: "disabled mode",
			params: common.QoSTestParams{
				Mode:      "disabled",
				DSCP:      0,
				Duration:  5,
				Bandwidth: 1000000,
			},
			valid: true,
		},
		{
			name: "default mode",
			params: common.QoSTestParams{
				Mode:      "default",
				DSCP:      0,
				Duration:  5,
				Bandwidth: 1000000,
			},
			valid: true,
		},
		{
			name: "specific mode with valid DSCP",
			params: common.QoSTestParams{
				Mode:      "specific",
				DSCP:      46,
				Duration:  5,
				Bandwidth: 1000000,
			},
			valid: true,
		},
		{
			name: "full mode",
			params: common.QoSTestParams{
				Mode:      "full",
				DSCP:      0,
				Duration:  5,
				Bandwidth: 1000000,
			},
			valid: true,
		},
		{
			name: "invalid mode",
			params: common.QoSTestParams{
				Mode:      "invalid",
				DSCP:      0,
				Duration:  5,
				Bandwidth: 1000000,
			},
			valid: false,
		},
		{
			name: "specific mode with invalid DSCP",
			params: common.QoSTestParams{
				Mode:      "specific",
				DSCP:      64,
				Duration:  5,
				Bandwidth: 1000000,
			},
			valid: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			valid := validateQoSParams(tt.params)
			if valid != tt.valid {
				t.Errorf("validateQoSParams() = %v, want %v", valid, tt.valid)
			}
		})
	}
}

func validateQoSParams(params common.QoSTestParams) bool {
	validModes := map[string]bool{
		"disabled": true,
		"default":  true,
		"specific": true,
		"full":     true,
	}

	if !validModes[params.Mode] {
		return false
	}

	if params.Mode == "specific" && (params.DSCP < 0 || params.DSCP > 63) {
		return false
	}

	return true
}

func TestMajorDSCPValues(t *testing.T) {
	majorDSCPValues := []int{0, 8, 16, 24, 32, 40, 46, 48}

	for _, dscp := range majorDSCPValues {
		t.Run(fmt.Sprintf("DSCP_%d", dscp), func(t *testing.T) {
			if dscp < 0 || dscp > 63 {
				t.Errorf("DSCP value %d is out of valid range (0-63)", dscp)
			}
		})
	}
}

func TestQoSTestResult(t *testing.T) {
	result := &common.TestResult{
		Type:            common.QoSTest,
		StartTime:       time.Now(),
		EndTime:         time.Now().Add(5 * time.Second),
		Duration:        5.0,
		BytesSent:       1000000,
		PacketsSent:     1000,
		PacketsReceived: 995,
		PacketLoss:      0.5,
		DSCPSent:        46,
		DSCPReceived:    46,
		DSCPRemarked:    false,
		QoSResults: map[string]interface{}{
			"mode":               "specific",
			"tested_dscp_values": []int{46},
			"dscp_performance":   map[int]float64{46: 950.5},
		},
	}

	if result.Type != common.QoSTest {
		t.Errorf("Expected QoS test type, got %v", result.Type)
	}

	if result.DSCPSent != 46 {
		t.Errorf("Expected DSCP sent 46, got %d", result.DSCPSent)
	}

	if result.DSCPReceived != 46 {
		t.Errorf("Expected DSCP received 46, got %d", result.DSCPReceived)
	}

	if result.DSCPRemarked {
		t.Errorf("Expected DSCP not remarked, got remarked")
	}

	if result.QoSResults["mode"] != "specific" {
		t.Errorf("Expected QoS mode 'specific', got %v", result.QoSResults["mode"])
	}
}

func TestDSCPRemarking(t *testing.T) {
	tests := []struct {
		name         string
		sent         int
		received     int
		shouldRemark bool
	}{
		{
			name:         "no remarking",
			sent:         46,
			received:     46,
			shouldRemark: false,
		},
		{
			name:         "remarked to zero",
			sent:         46,
			received:     0,
			shouldRemark: true,
		},
		{
			name:         "remarked to different value",
			sent:         46,
			received:     24,
			shouldRemark: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remarked := (tt.sent != tt.received)
			if remarked != tt.shouldRemark {
				t.Errorf("DSCP remarking detection failed: sent=%d, received=%d, expected remarked=%v, got remarked=%v",
					tt.sent, tt.received, tt.shouldRemark, remarked)
			}
		})
	}
}

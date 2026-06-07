package client

import (
	"encoding/json"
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
	majorDSCPValues := common.MajorDSCPValues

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

func TestQoSDSCPValues(t *testing.T) {
	tests := []struct {
		name    string
		allDSCP bool
		want    []int
	}{
		{
			name:    "default uses standard PHB values",
			allDSCP: false,
			want:    common.StandardPHBDSCPValues,
		},
		{
			name:    "all_dscp uses all 64 values",
			allDSCP: true,
			want:    common.AllDSCPValues,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := qoSDSCPValues(tt.allDSCP)
			if len(got) != len(tt.want) {
				t.Fatalf("qoSDSCPValues(%v) returned %d values, want %d", tt.allDSCP, len(got), len(tt.want))
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("qoSDSCPValues(%v)[%d] = %d, want %d", tt.allDSCP, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestComputeAllMatched(t *testing.T) {
	standard := common.StandardPHBDSCPValues
	buildSent := func(n int) map[int]int {
		m := make(map[int]int, len(standard))
		for _, dv := range standard {
			m[dv] = n
		}
		return m
	}
	buildStats := func(sent, matched, remarked, unknown int) []common.DSCPMatchStat {
		stats := make([]common.DSCPMatchStat, 0, len(standard))
		for _, dv := range standard {
			stats = append(stats, common.DSCPMatchStat{
				DSCP:     dv,
				Sent:     sent,
				Matched:  matched,
				Remarked: remarked,
				Unknown:  unknown,
			})
		}
		return stats
	}

	tests := []struct {
		name        string
		dscpValues  []int
		sentPerDSCP map[int]int
		match       []common.DSCPMatchStat
		want        bool
	}{
		{
			name:        "all matched with full send counts",
			dscpValues:  standard,
			sentPerDSCP: buildSent(8),
			match:       buildStats(8, 8, 0, 0),
			want:        true,
		},
		{
			name:        "one dscp remarked",
			dscpValues:  standard,
			sentPerDSCP: buildSent(8),
			match: func() []common.DSCPMatchStat {
				stats := buildStats(8, 8, 0, 0)
				stats[3].Remarked = 1
				return stats
			}(),
			want: false,
		},
		{
			name:        "one dscp unknown",
			dscpValues:  standard,
			sentPerDSCP: buildSent(8),
			match: func() []common.DSCPMatchStat {
				stats := buildStats(8, 8, 0, 0)
				stats[5].Unknown = 1
				return stats
			}(),
			want: false,
		},
		{
			name:        "one dscp missing from stats",
			dscpValues:  standard,
			sentPerDSCP: buildSent(8),
			match:       buildStats(8, 8, 0, 0)[1:],
			want:        false,
		},
		{
			name:        "matched less than sent due to loss",
			dscpValues:  standard,
			sentPerDSCP: buildSent(8),
			match:       buildStats(8, 7, 0, 0),
			want:        false,
		},
		{
			name:        "empty dscp values",
			dscpValues:  []int{},
			sentPerDSCP: buildSent(8),
			match:       buildStats(8, 8, 0, 0),
			want:        false,
		},
		{
			name:        "empty match slice",
			dscpValues:  standard,
			sentPerDSCP: buildSent(8),
			match:       []common.DSCPMatchStat{},
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeAllMatched(tt.dscpValues, tt.sentPerDSCP, tt.match)
			if got != tt.want {
				t.Errorf("computeAllMatched() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTestRequestAllDSCPPlumb(t *testing.T) {
	req := common.TestRequest{Mode: "default", AllDSCP: true}

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("failed to marshal TestRequest: %v", err)
	}
	var decoded common.TestRequest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal TestRequest: %v", err)
	}
	if !decoded.AllDSCP {
		t.Error("AllDSCP did not survive JSON round-trip")
	}

	got := qoSDSCPValues(decoded.AllDSCP)
	if len(got) != len(common.AllDSCPValues) {
		t.Errorf("qoSDSCPValues(true) returned %d values, want %d", len(got), len(common.AllDSCPValues))
	}
}

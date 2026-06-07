package client

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// TestApplyBurstAggregates verifies that the burst aggregates helper surfaces
// the burst counters onto the top-level TestResult, marks the result as a
// multi-value DSCP test (negative DSCPSent/DSCPReceived), and stays defensive
// against decoded float64 values, missing keys, and a nil burst map.
func TestApplyBurstAggregates(t *testing.T) {
	cases := []struct {
		name             string
		burstRes         map[string]interface{}
		prePacketsSent   int64
		wantPacketsSent  int64
		wantPacketsRecv  int64
		wantBytesSent    int64
		wantBytesRecv    int64
		wantDSCPSent     int
		wantDSCPReceived int
		wantDSCPRemarked bool
	}{
		{
			name: "populates counters from in-process int map",
			burstRes: map[string]interface{}{
				"packets_sent":     21,
				"packets_received": 20,
				"bytes_sent":       504,
				"bytes_received":   480,
			},
			wantPacketsSent:  21,
			wantPacketsRecv:  20,
			wantBytesSent:    504,
			wantBytesRecv:    480,
			wantDSCPSent:     -1,
			wantDSCPReceived: -1,
			wantDSCPRemarked: false,
		},
		{
			name: "handles float64 values after JSON decode",
			burstRes: map[string]interface{}{
				"packets_sent":     float64(21),
				"packets_received": float64(20),
				"bytes_sent":       float64(504),
				"bytes_received":   float64(480),
			},
			wantPacketsSent:  21,
			wantPacketsRecv:  20,
			wantBytesSent:    504,
			wantBytesRecv:    480,
			wantDSCPSent:     -1,
			wantDSCPReceived: -1,
			wantDSCPRemarked: false,
		},
		{
			name:             "missing keys default counters to zero",
			burstRes:         map[string]interface{}{},
			wantPacketsSent:  0,
			wantPacketsRecv:  0,
			wantBytesSent:    0,
			wantBytesRecv:    0,
			wantDSCPSent:     -1,
			wantDSCPReceived: -1,
			wantDSCPRemarked: false,
		},
		{
			name:             "nil burst map is a no-op without panic",
			burstRes:         nil,
			wantPacketsSent:  0,
			wantPacketsRecv:  0,
			wantBytesSent:    0,
			wantBytesRecv:    0,
			wantDSCPSent:     0,
			wantDSCPReceived: 0,
			wantDSCPRemarked: false,
		},
		{
			name: "overwrites pre-existing counters",
			burstRes: map[string]interface{}{
				"packets_sent":     168,
				"packets_received": 166,
				"bytes_sent":       4032,
				"bytes_received":   3984,
			},
			prePacketsSent:   999,
			wantPacketsSent:  168,
			wantPacketsRecv:  166,
			wantBytesSent:    4032,
			wantBytesRecv:    3984,
			wantDSCPSent:     -1,
			wantDSCPReceived: -1,
			wantDSCPRemarked: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := &common.TestResult{
				PacketsSent: tc.prePacketsSent,
			}
			applyBurstAggregates(result, tc.burstRes)

			if result.PacketsSent != tc.wantPacketsSent {
				t.Errorf("PacketsSent = %d, want %d", result.PacketsSent, tc.wantPacketsSent)
			}
			if result.PacketsReceived != tc.wantPacketsRecv {
				t.Errorf("PacketsReceived = %d, want %d", result.PacketsReceived, tc.wantPacketsRecv)
			}
			if result.BytesSent != tc.wantBytesSent {
				t.Errorf("BytesSent = %d, want %d", result.BytesSent, tc.wantBytesSent)
			}
			if result.BytesReceived != tc.wantBytesRecv {
				t.Errorf("BytesReceived = %d, want %d", result.BytesReceived, tc.wantBytesRecv)
			}
			if result.DSCPSent != tc.wantDSCPSent {
				t.Errorf("DSCPSent = %d, want %d", result.DSCPSent, tc.wantDSCPSent)
			}
			if result.DSCPReceived != tc.wantDSCPReceived {
				t.Errorf("DSCPReceived = %d, want %d", result.DSCPReceived, tc.wantDSCPReceived)
			}
			if result.DSCPRemarked != tc.wantDSCPRemarked {
				t.Errorf("DSCPRemarked = %v, want %v", result.DSCPRemarked, tc.wantDSCPRemarked)
			}
		})
	}
}

package client

import (
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// Out-of-range values would be silently truncated when converted to the
// uint8 TTL / uint16 MSS fields, so they must be rejected before any probe
// is sent.
func TestRunMSSClampTest_InvalidParams(t *testing.T) {
	fake := useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		return p.timeoutReply(), nil
	})
	c := newMSSClampTestClient(5201)

	tests := []struct {
		name    string
		params  common.MSSClampTestParams
		wantErr string
	}{
		{"negative MSS", common.MSSClampTestParams{OriginalMSS: -1, MaxTTL: 30}, "invalid original MSS"},
		{"MSS too large for the option", common.MSSClampTestParams{OriginalMSS: 65536, MaxTTL: 30}, "invalid original MSS"},
		{"negative MaxTTL", common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: -1}, "invalid max TTL"},
		{"MaxTTL too large for the IP header", common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 256}, "invalid max TTL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := c.RunMSSClampTest(tt.params)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v (result %+v)", tt.wantErr, err, result)
			}
			if result != nil {
				t.Errorf("expected nil result on validation error, got %+v", result)
			}
		})
	}
	if len(fake.probes) != 0 {
		t.Errorf("invalid parameters must not send probes, sent %d", len(fake.probes))
	}
}

// Zero values are "use the default" (1460 / 30), not invalid.
func TestRunMSSClampTest_DefaultValues(t *testing.T) {
	fake := useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		return p.timeoutReply(), nil
	})

	result, err := newMSSClampTestClient(5201).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 0, MaxTTL: 0})
	if err != nil {
		t.Fatalf("unexpected error for zero values: %v", err)
	}
	if result == nil || result.Type != common.MSSClampTest {
		t.Fatalf("expected an MSS clamp result, got %+v", result)
	}
	if len(result.MSSClampResults) != 30 {
		t.Errorf("expected default MaxTTL of 30 hops, got %d", len(result.MSSClampResults))
	}
	for _, p := range fake.probes {
		if p.originalMSS != 1460 {
			t.Errorf("expected default MSS 1460 in probe for TTL %d, got %d", p.ttl, p.originalMSS)
		}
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

// analyzeMSSClampResults reports the first hop whose quoted MSS differs from
// the one sent; hops that quoted nothing (ReceivedMSS 0) are not clamps.
func TestMSSClampDetection_EdgeCases(t *testing.T) {
	tests := []struct {
		name         string
		results      []common.MSSClampHopResult
		wantDetected bool
		wantHop      int
	}{
		{"no hops", nil, false, 0},
		{"no clamping", []common.MSSClampHopResult{{TTL: 1, OriginalMSS: 1460, ReceivedMSS: 1460}, {TTL: 2, OriginalMSS: 1460, ReceivedMSS: 1460}}, false, 0},
		{"MSS reduced at hop 2", []common.MSSClampHopResult{{TTL: 1, OriginalMSS: 1460, ReceivedMSS: 1460}, {TTL: 2, OriginalMSS: 1460, ReceivedMSS: 1452, Clamped: true}}, true, 2},
		{"MSS increased", []common.MSSClampHopResult{{TTL: 1, OriginalMSS: 1400, ReceivedMSS: 1460, Clamped: true}}, true, 1},
		{"first clamp wins", []common.MSSClampHopResult{{TTL: 1, OriginalMSS: 9000, ReceivedMSS: 1460, Clamped: true}, {TTL: 2, OriginalMSS: 9000, ReceivedMSS: 1400, Clamped: true}}, true, 1},
		{"timeouts and unquoted MSS are not clamps", []common.MSSClampHopResult{{TTL: 1, OriginalMSS: 1460, Error: mssProbeTimeoutError}, {TTL: 2, OriginalMSS: 1460, ReceivedMSS: 0}}, false, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected, hop := analyzeMSSClampResults(tt.results)
			if detected != tt.wantDetected || hop != tt.wantHop {
				t.Errorf("got detected=%v hop=%d, want detected=%v hop=%d", detected, hop, tt.wantDetected, tt.wantHop)
			}
		})
	}
}

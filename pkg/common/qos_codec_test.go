package common

import (
	"encoding/json"
	"testing"
)

// TestEncodeDSCPMatchRowShape pins the compact wire row shape: four integers
// per DSCP value in the order [dscp, matched, remarked, unknown]. Sent and
// Received are deliberately absent from the wire.
func TestEncodeDSCPMatchRowShape(t *testing.T) {
	cases := []struct {
		name  string
		stats []DSCPMatchStat
		want  []DSCPMatchCompactRow
	}{
		{
			name:  "empty input yields empty slice",
			stats: nil,
			want:  []DSCPMatchCompactRow{},
		},
		{
			name: "single fully matched value",
			stats: []DSCPMatchStat{
				{DSCP: 46, Sent: 8, Received: 8, Matched: 8},
			},
			want: []DSCPMatchCompactRow{{46, 8, 0, 0}},
		},
		{
			name: "remarked value keeps remarked count",
			stats: []DSCPMatchStat{
				{DSCP: 8, Sent: 8, Received: 8, Matched: 0, Remarked: 8},
			},
			want: []DSCPMatchCompactRow{{8, 0, 8, 0}},
		},
		{
			name: "unknown value keeps unknown count",
			stats: []DSCPMatchStat{
				{DSCP: 0, Sent: 8, Received: 0, Unknown: 8},
			},
			want: []DSCPMatchCompactRow{{0, 0, 0, 8}},
		},
		{
			name: "mixed outcome on one value",
			stats: []DSCPMatchStat{
				{DSCP: 34, Sent: 9, Received: 7, Matched: 5, Remarked: 2, Unknown: 2},
			},
			want: []DSCPMatchCompactRow{{34, 5, 2, 2}},
		},
		{
			name: "negative counts clamp to zero",
			stats: []DSCPMatchStat{
				{DSCP: 12, Sent: 3, Received: -5, Matched: -2, Remarked: -3, Unknown: -1},
			},
			want: []DSCPMatchCompactRow{{12, 0, 0, 0}},
		},
		{
			name: "all 64 values are carried",
			stats: func() []DSCPMatchStat {
				out := make([]DSCPMatchStat, 0, 64)
				for i := 0; i < 64; i++ {
					out = append(out, DSCPMatchStat{DSCP: i, Sent: 1, Received: 1, Matched: 1})
				}
				return out
			}(),
			want: func() []DSCPMatchCompactRow {
				out := make([]DSCPMatchCompactRow, 0, 64)
				for i := 0; i < 64; i++ {
					out = append(out, DSCPMatchCompactRow{i, 1, 0, 0})
				}
				return out
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EncodeDSCPMatch(tc.stats)
			if len(got) != len(tc.want) {
				t.Fatalf("EncodeDSCPMatch len = %d, want %d", len(got), len(tc.want))
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("row %d = %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestEncodeDSCPMatchNilYieldsNonNilSlice guards the JSON shape: an empty
// report must marshal as [] rather than null so a decoder can distinguish an
// empty report from an absent one.
func TestEncodeDSCPMatchNilYieldsNonNilSlice(t *testing.T) {
	got := EncodeDSCPMatch(nil)
	if got == nil {
		t.Fatal("EncodeDSCPMatch(nil) = nil, want non-nil empty slice")
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(encoded) != "[]" {
		t.Errorf("marshaled empty report = %s, want []", encoded)
	}
}

// TestDecodeDSCPMatchReconstructsFullStat pins the decode contract: Received
// is derived as matched+remarked, Sent is left for the client to fill with its
// own true send counts, and DSCP is preserved.
func TestDecodeDSCPMatchReconstructsFullStat(t *testing.T) {
	cases := []struct {
		name string
		rows []DSCPMatchCompactRow
		want []DSCPMatchStat
	}{
		{
			name: "empty input yields empty slice",
			rows: nil,
			want: []DSCPMatchStat{},
		},
		{
			name: "fully matched row",
			rows: []DSCPMatchCompactRow{{46, 8, 0, 0}},
			want: []DSCPMatchStat{{DSCP: 46, Sent: 0, Received: 8, Matched: 8}},
		},
		{
			name: "remarked row derives received from matched+remarked",
			rows: []DSCPMatchCompactRow{{8, 0, 8, 0}},
			want: []DSCPMatchStat{{DSCP: 8, Sent: 0, Received: 8, Remarked: 8}},
		},
		{
			name: "unknown row has zero received",
			rows: []DSCPMatchCompactRow{{0, 0, 0, 8}},
			want: []DSCPMatchStat{{DSCP: 0, Sent: 0, Received: 0, Unknown: 8}},
		},
		{
			name: "mixed row",
			rows: []DSCPMatchCompactRow{{34, 5, 2, 2}},
			want: []DSCPMatchStat{{DSCP: 34, Sent: 0, Received: 7, Matched: 5, Remarked: 2, Unknown: 2}},
		},
		{
			name: "boundary values 0 and 63 are accepted",
			rows: []DSCPMatchCompactRow{{0, 1, 0, 0}, {63, 1, 0, 0}},
			want: []DSCPMatchStat{
				{DSCP: 0, Received: 1, Matched: 1},
				{DSCP: 63, Received: 1, Matched: 1},
			},
		},
		{
			name: "out of range dscp is skipped",
			rows: []DSCPMatchCompactRow{{64, 1, 0, 0}, {-1, 1, 0, 0}, {7, 1, 0, 0}},
			want: []DSCPMatchStat{{DSCP: 7, Received: 1, Matched: 1}},
		},
		{
			name: "negative counts clamp to zero on decode",
			rows: []DSCPMatchCompactRow{{12, -2, -3, -1}},
			want: []DSCPMatchStat{{DSCP: 12, Sent: 0, Received: 0}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DecodeDSCPMatch(tc.rows)
			if len(got) != len(tc.want) {
				t.Fatalf("DecodeDSCPMatch len = %d, want %d (%v)", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("stat %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestDSCPMatchCompactRoundTrip proves the encode/decode pair is lossless for
// every field the wire carries, and that Received is always the derived sum.
func TestDSCPMatchCompactRoundTrip(t *testing.T) {
	original := []DSCPMatchStat{
		{DSCP: 0, Sent: 8, Received: 8, Matched: 8},
		{DSCP: 8, Sent: 8, Received: 6, Matched: 4, Remarked: 2, Unknown: 2},
		{DSCP: 46, Sent: 8, Received: 0, Unknown: 8},
		{DSCP: 63, Sent: 8, Received: 8, Remarked: 8},
	}

	decoded := DecodeDSCPMatch(EncodeDSCPMatch(original))
	if len(decoded) != len(original) {
		t.Fatalf("round trip len = %d, want %d", len(decoded), len(original))
	}
	for i, want := range original {
		got := decoded[i]
		if got.DSCP != want.DSCP {
			t.Errorf("row %d DSCP = %d, want %d", i, got.DSCP, want.DSCP)
		}
		if got.Matched != want.Matched {
			t.Errorf("row %d Matched = %d, want %d", i, got.Matched, want.Matched)
		}
		if got.Remarked != want.Remarked {
			t.Errorf("row %d Remarked = %d, want %d", i, got.Remarked, want.Remarked)
		}
		if got.Unknown != want.Unknown {
			t.Errorf("row %d Unknown = %d, want %d", i, got.Unknown, want.Unknown)
		}
		if want.Received != got.Received {
			t.Errorf("row %d Received = %d, want %d (derived matched+remarked)", i, got.Received, want.Received)
		}
	}
}

func TestCompactDSCPMatchSizeUnderMTUBudget(t *testing.T) {
	const budget = maxCompactDSCPMatchBudget

	// Exercise all DSCP values with five-digit match counts.
	stats := make([]DSCPMatchStat, 0, 64)
	for i := 0; i < 64; i++ {
		stats = append(stats, DSCPMatchStat{
			DSCP: i, Sent: 99999, Received: 99999, Matched: 99999, Remarked: 0, Unknown: 0,
		})
	}

	encoded, err := json.Marshal(EncodeDSCPMatch(stats))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(encoded) > budget {
		t.Errorf("all-64 compact report = %d bytes, want <= %d (would fragment over a real MTU)", len(encoded), budget)
	}

	// The helper must agree with the measured value.
	if got := CompactDSCPMatchSize(64); got != len(encoded) {
		t.Errorf("CompactDSCPMatchSize(64) = %d, measured %d", got, len(encoded))
	}

	// The standard 21-value set must be strictly smaller.
	standard, err := json.Marshal(EncodeDSCPMatch(stats[:21]))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(standard) >= len(encoded) {
		t.Errorf("21-value report (%d) should be smaller than all-64 (%d)", len(standard), len(encoded))
	}
}

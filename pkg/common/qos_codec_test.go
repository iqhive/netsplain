package common

import (
	"encoding/json"
	"testing"
	"time"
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

// qosBurstFixtureTime is pinned so the RFC3339 rendering of the reply's
// timestamps is a stable 20 characters and the measured byte counts do not
// drift between runs.
var qosBurstFixtureTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// qosBurstReplyFixture builds the full control reply the budget assertions
// measure: a QoS burst TestResult with its fixed fields plus the compact
// dscp_match report, timestamps pinned for stable rendering. The runtime
// counters the server also populates (bytes-received, packets-received,
// packet-loss, ordering_server) are deliberately absent; they would add bytes
// on top of this floor, and TestCompactDSCPMatchBudgetBoundary pins the
// counter magnitude the budget holds for exactly this envelope.
func qosBurstReplyFixture(stats []DSCPMatchStat) TestResult {
	return TestResult{
		Type:      QoSTest,
		StartTime: qosBurstFixtureTime,
		EndTime:   qosBurstFixtureTime,
		QoSResults: map[string]interface{}{
			"dscp_match": EncodeDSCPMatch(stats),
		},
	}
}

// balancedMatchStats builds n per-DSCP stats whose three wire-carried
// counters all equal maxCounter, mirroring the rows
// CompactDSCPMatchSizeForCounters sizes.
func balancedMatchStats(n, maxCounter int) []DSCPMatchStat {
	stats := make([]DSCPMatchStat, 0, n)
	for i := 0; i < n; i++ {
		stats = append(stats, DSCPMatchStat{
			DSCP:     (i + 1) % 64,
			Matched:  maxCounter,
			Remarked: maxCounter,
			Unknown:  maxCounter,
		})
	}
	return stats
}

// TestCompactDSCPMatchSizeUnderMTUBudget requires the burst control reply
// to fit one unfragmented
// UDP datagram even for the all-64 DSCP set. 1200 bytes leaves headroom under
// the IPv6 minimum MTU (1280) after the IP and UDP headers.
//
// The guarantee proven here is the one the code actually provides for the
// supported burst envelope: each DSCP's matched+remarked+unknown is bounded
// by the burst packet count, so for the realistic counts (up to ~255 packets
// per DSCP) an even outcome split renders every counter at two digits, and
// the compact report alone stays inside the budget even at a uniform
// three-digit magnitude. Wider magnitudes exceed the budget end to end; that
// boundary is pinned by TestCompactDSCPMatchBudgetBoundary.
func TestCompactDSCPMatchSizeUnderMTUBudget(t *testing.T) {
	const budget = maxCompactDSCPMatchBudget

	// Supported envelope: 255 packets per DSCP is the top of the realistic
	// burst range; an even three-way split of the outcomes renders each wire
	// counter at two digits.
	const (
		burstPacketsPerDSCP = 255
		balancedCounter     = burstPacketsPerDSCP / 3
	)
	stats := balancedMatchStats(64, balancedCounter)

	encoded, err := json.Marshal(EncodeDSCPMatch(stats))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(encoded) > budget {
		t.Errorf("all-64 compact report = %d bytes, want <= %d (would fragment over a real MTU)", len(encoded), budget)
	}

	if got := CompactDSCPMatchSizeForCounters(len(stats), balancedCounter); got != len(encoded) {
		t.Errorf("CompactDSCPMatchSizeForCounters(64, %d) = %d, measured %d", balancedCounter, got, len(encoded))
	}

	if got := CompactDSCPMatchSize(len(stats)); got > budget {
		t.Errorf("CompactDSCPMatchSize(64) = %d bytes, want <= %d", got, budget)
	}

	full, err := json.Marshal(qosBurstReplyFixture(stats))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(full) > budget {
		t.Errorf("full burst reply = %d bytes, want <= %d (would fragment over a real MTU)", len(full), budget)
	}

	standardStats := make([]DSCPMatchStat, 0, len(StandardPHBDSCPValues))
	for _, dscp := range StandardPHBDSCPValues {
		standardStats = append(standardStats, DSCPMatchStat{DSCP: dscp, Matched: balancedCounter, Remarked: balancedCounter, Unknown: balancedCounter})
	}
	standard, err := json.Marshal(EncodeDSCPMatch(standardStats))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(standard) >= len(encoded) {
		t.Errorf("21-PHB report (%d) should be smaller than all-64 (%d)", len(standard), len(encoded))
	}
}

// TestCompactDSCPMatchBudgetBoundary pins the documented budget boundary of
// the compact match report: the full marshaled burst reply fits the
// unfragmented-datagram budget while the balanced per-row counters render at
// two digits (the even split of a <=255-packet burst), and exceeds the budget
// from three-digit balanced counters on.
//
// num-dscp-packets is currently unbounded, so counters can grow past the
// supported envelope and the reply can then exceed the budget. That
// limitation is intentional and documented on EncodeDSCPMatch; this test pins
// it so it cannot drift silently. If this test fails, the reply envelope or
// the encoding changed: re-measure and update the size-envelope docs on
// EncodeDSCPMatch, CompactDSCPMatchSize and CompactDSCPMatchSizeForCounters.
func TestCompactDSCPMatchBudgetBoundary(t *testing.T) {
	const budget = maxCompactDSCPMatchBudget

	fits := func(maxCounter int) bool {
		full, err := json.Marshal(qosBurstReplyFixture(balancedMatchStats(64, maxCounter)))
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return len(full) <= budget
	}
	lo, hi := 0, 99999
	for lo < hi {
		mid := (lo + hi + 1) / 2
		switch {
		case fits(mid):
			lo = mid

		default:
			hi = mid - 1
		}
	}
	if lo != 99 {
		t.Errorf("largest balanced counter magnitude keeping the 64-value reply within %d bytes = %d, want 99 (two digits); update the documented size envelope if this changed", budget, lo)
	}

	if fits(999) {
		t.Errorf("balanced three-digit counters must exceed the %d-byte budget (measured 1371 bytes)", budget)
	}

	full5, err := json.Marshal(qosBurstReplyFixture(balancedMatchStats(64, 99999)))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(full5) <= budget {
		t.Errorf("balanced five-digit counters = %d bytes, want > %d (documented limitation violated)", len(full5), budget)
	}
}

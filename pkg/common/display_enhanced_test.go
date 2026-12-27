package common

import (
	"strings"
	"testing"
)

// dscpRow builds one per-DSCP entry as it appears in TestResult.QoSResults.
func dscpRow(received int, throughput, loss, latency, jitter float64, remarked bool) map[string]interface{} {
	return map[string]interface{}{
		"dscp_received": received,
		"throughput":    throughput,
		"packet_loss":   loss,
		"latency":       latency,
		"jitter":        jitter,
		"dscp_remarked": remarked,
	}
}

func burstPayload(dscpMatch interface{}, allMatched interface{}) map[string]interface{} {
	return map[string]interface{}{
		"dscp_match":  dscpMatch,
		"all_matched": allMatched,
	}
}

// burstPayloadWithState builds a burst payload that also carries the client's
// server_report state, which distinguishes a transport failure from a server
// that answered without per-DSCP data.
func burstPayloadWithState(dscpMatch interface{}, allMatched interface{}, state string) map[string]interface{} {
	p := burstPayload(dscpMatch, allMatched)
	p["server_report"] = state
	return p
}

// captureEnhancedQoS runs printEnhancedQoSResults and returns everything it
// wrote to stdout, following the pipe-swap pattern from
// display_bufferbloat_test.go.
func captureEnhancedQoS(t *testing.T, r TestResult) string {
	t.Helper()
	return captureStdoutOf(t, func() { printEnhancedQoSResults([]TestResult{r}) })
}

func TestFormatDSCPMatchCell(t *testing.T) {
	cases := []struct {
		name string
		stat DSCPMatchStat
		sent int
		want string
	}{
		{
			name: "clean match shows matched/sent",
			stat: DSCPMatchStat{DSCP: 46, Sent: 21, Received: 21, Matched: 21},
			sent: 21,
			want: "21/21",
		},
		{
			name: "remarking shows remarked",
			stat: DSCPMatchStat{DSCP: 8, Sent: 21, Received: 20, Matched: 10, Remarked: 10},
			sent: 21,
			want: "remarked",
		},
		{
			name: "packets this host never marked are not remarked",
			stat: DSCPMatchStat{DSCP: 46, Sent: 21, Received: 21, NotMarked: 21},
			sent: 21,
			want: "not marked",
		},
		{
			name: "unknown wire DSCP shows unknown",
			stat: DSCPMatchStat{DSCP: 24, Sent: 21, Received: 15, Matched: 15, Unknown: 6},
			sent: 21,
			want: "unknown",
		},
		{
			name: "no traffic shows dash",
			stat: DSCPMatchStat{DSCP: 0},
			sent: 0,
			want: "-",
		},
		{
			name: "zero-value stat shows dash",
			stat: DSCPMatchStat{},
			sent: 0,
			want: "-",
		},
		{
			name: "zero sent override hides counted traffic",
			stat: DSCPMatchStat{DSCP: 46, Sent: 21, Matched: 21},
			sent: 0,
			want: "-",
		},
		{
			name: "silent partial loss falls back to matched/sent",
			stat: DSCPMatchStat{DSCP: 48, Sent: 10, Received: 5, Matched: 5},
			sent: 10,
			want: "5/10",
		},
		{
			name: "remarking wins over clean-match ratio",
			stat: DSCPMatchStat{DSCP: 8, Sent: 21, Received: 21, Matched: 21, Remarked: 21},
			sent: 21,
			want: "remarked",
		},
		{
			name: "unknown wins over clean-match ratio",
			stat: DSCPMatchStat{DSCP: 24, Sent: 21, Received: 21, Matched: 21, Unknown: 6},
			sent: 21,
			want: "unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatDSCPMatchCell(tc.stat, tc.sent)
			if got != tc.want {
				t.Fatalf("formatDSCPMatchCell(%+v, %d) = %q, want %q", tc.stat, tc.sent, got, tc.want)
			}
		})
	}
}

func TestExtractDSCPMatchStats(t *testing.T) {
	valid := []DSCPMatchStat{
		{DSCP: 8, Sent: 21, Received: 20, Matched: 10, Remarked: 10},
		{DSCP: 46, Sent: 21, Received: 21, Matched: 21},
	}
	cases := []struct {
		name       string
		qosResults map[string]interface{}
		wantLen    int
	}{
		{name: "nil map yields no stats", qosResults: nil, wantLen: 0},
		{name: "missing burst container yields no stats", qosResults: map[string]interface{}{"dscp_46": dscpRow(21, 1, 0, 0, 0, false)}, wantLen: 0},
		{name: "wrong-typed burst container yields no stats", qosResults: map[string]interface{}{"burst": "oops"}, wantLen: 0},
		{name: "wrong-typed dscp_match yields no stats", qosResults: map[string]interface{}{"burst": map[string]interface{}{"dscp_match": []int{46}}}, wantLen: 0},
		{name: "empty dscp_match yields no stats", qosResults: map[string]interface{}{"burst": map[string]interface{}{"dscp_match": []DSCPMatchStat{}}}, wantLen: 0},
		{name: "valid slice is indexed by DSCP", qosResults: map[string]interface{}{"burst": map[string]interface{}{"dscp_match": valid}}, wantLen: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractDSCPMatchStats(tc.qosResults)
			if len(got) != tc.wantLen {
				t.Fatalf("extractDSCPMatchStats len = %d, want %d", len(got), tc.wantLen)
			}
			if tc.wantLen != 2 {
				return
			}
			if st, ok := got[8]; !ok || st.Remarked != 10 {
				t.Errorf("stats[8] = %+v (found %v), want Remarked=10", st, ok)
			}
			if st, ok := got[46]; !ok || st.Matched != 21 {
				t.Errorf("stats[46] = %+v (found %v), want Matched=21", st, ok)
			}
		})
	}
}

func TestExtractAllMatched(t *testing.T) {
	cases := []struct {
		name       string
		qosResults map[string]interface{}
		wantVal    bool
		wantOK     bool
	}{
		{name: "nil map reports absent", qosResults: nil, wantOK: false},
		{name: "missing burst container reports absent", qosResults: map[string]interface{}{}, wantOK: false},
		{name: "wrong-typed burst container reports absent", qosResults: map[string]interface{}{"burst": 7}, wantOK: false},
		{name: "missing all_matched reports absent", qosResults: map[string]interface{}{"burst": map[string]interface{}{}}, wantOK: false},
		{name: "wrong-typed all_matched reports absent", qosResults: map[string]interface{}{"burst": map[string]interface{}{"all_matched": "yes"}}, wantOK: false},
		{name: "all_matched true reports present", qosResults: map[string]interface{}{"burst": map[string]interface{}{"all_matched": true}}, wantVal: true, wantOK: true},
		{name: "all_matched false reports present", qosResults: map[string]interface{}{"burst": map[string]interface{}{"all_matched": false}}, wantVal: false, wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotVal, gotOK := extractAllMatched(tc.qosResults)
			if gotOK != tc.wantOK || gotVal != tc.wantVal {
				t.Fatalf("extractAllMatched = (%v, %v), want (%v, %v)", gotVal, gotOK, tc.wantVal, tc.wantOK)
			}
		})
	}
}

func TestEnhancedQoSDSCPMatchColumn(t *testing.T) {
	matchStats := []DSCPMatchStat{
		{DSCP: 8, Sent: 21, Received: 20, Matched: 10, Remarked: 10},
		{DSCP: 46, Sent: 21, Received: 21, Matched: 21},
	}
	cases := []struct {
		name       string
		qosResults map[string]interface{}
		wantSubs   []string
		wantAbsent []string
	}{
		{
			name: "dscp_match renders MATCH column, cells, and yes summary",
			qosResults: map[string]interface{}{
				"burst":   burstPayload(matchStats, true),
				"dscp_46": dscpRow(21, 94.5, 0, 1.25, 0.1, false),
				"dscp_8":  dscpRow(20, 88.2, 1.0, 2.5, 0.2, false),
			},
			wantSubs: []string{
				"    Match    │",
				"21/21",
				"remarked",
				"All DSCP values matched: yes",
			},
			wantAbsent: []string{"│ burst"},
		},
		{
			name: "all_matched false renders no summary pointing at MATCH",
			qosResults: map[string]interface{}{
				"burst":   burstPayload(matchStats, false),
				"dscp_46": dscpRow(21, 94.5, 0, 1.25, 0.1, false),
				"dscp_8":  dscpRow(20, 88.2, 1.0, 2.5, 0.2, false),
			},
			wantSubs: []string{
				"    Match    │",
				"21/21",
				"remarked",
				"All DSCP values matched: no (see MATCH column)",
			},
			wantAbsent: []string{"│ burst", "All DSCP values matched: yes"},
		},
		{
			name: "burst-only stats render per-DSCP rows with dash traffic",
			qosResults: map[string]interface{}{
				"burst": burstPayload([]DSCPMatchStat{
					{DSCP: 8, Sent: 21, Received: 20, Matched: 20},
					{DSCP: 46, Sent: 21, Received: 21, Matched: 21},
				}, true),
			},
			wantSubs: []string{
				"│ 8       │ -       │ -           │ -           │ -           │ -           │ OK          │ 20/21       │",
				"│ 46      │ -       │ -           │ -           │ -           │ -           │ OK          │ 21/21       │",
				"All DSCP values matched: yes",
			},
			wantAbsent: []string{"N/A", "│ burst"},
		},
		{
			name: "traffic and stats merge into one row; traffic without stat shows dash match",
			qosResults: map[string]interface{}{
				"burst":   burstPayload([]DSCPMatchStat{{DSCP: 46, Sent: 21, Received: 21, Matched: 21}}, true),
				"dscp_46": dscpRow(21, 94.5, 0.0, 1.25, 0.1, false),
				"dscp_8":  dscpRow(20, 88.2, 1.0, 2.5, 0.2, false),
			},
			wantSubs: []string{
				"│ 46      │ 21      │ 94.50       │ 0.00        │ 1.25        │ 0.10        │ OK          │ 21/21       │",

				"│ 8       │ 20      │ 88.20       │ 1.00        │ 2.50        │ 0.20        │ OK          │ -           │",
			},
			wantAbsent: []string{"│ burst"},
		},
		{
			name: "wrong-typed dscp_match skips MATCH column entirely",
			qosResults: map[string]interface{}{
				"burst":   burstPayload("garbage", true),
				"dscp_46": dscpRow(21, 94.5, 0, 1.25, 0.1, false),
			},
			wantSubs:   []string{"   Status    │"},
			wantAbsent: []string{"Match", "All DSCP values matched"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureEnhancedQoS(t, TestResult{QoSResults: tc.qosResults})
			for _, sub := range tc.wantSubs {
				if !contains(out, sub) {
					t.Fatalf("expected output to contain %q, got:\n%s", sub, out)
				}
			}
			for _, sub := range tc.wantAbsent {
				if contains(out, sub) {
					t.Fatalf("expected output NOT to contain %q, got:\n%s", sub, out)
				}
			}
		})
	}
}

// TestEnhancedQoSWithoutDSCPMatchGolden checks the traffic-only layout
// against its golden fixture.
func TestEnhancedQoSWithoutDSCPMatchGolden(t *testing.T) {
	r := TestResult{
		QoSResults: map[string]interface{}{
			"dscp_46": dscpRow(21, 94.5, 0.0, 1.25, 0.1, false),
		},
	}
	got := captureEnhancedQoS(t, r)
	want := "┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐\n│                                      ENHANCED QoS TEST RESULTS                                                  │\n└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘\n┌──────────────────────────┬──────────────────────────────────────────────────────────────────────────────────────┐\n│ Metric                   │                                    Value                                             │\n├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────┤\n│ DSCP Sent                │ 0                                                                            │\n│ DSCP Received            │ 0                                                                            │\n│ DSCP Status              │ Unchanged                                                                    │\n│ Overall Throughput (Mbps) │ 0.00                                                                         │\n└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────────────┘\n\n┌─────────────────────────────────────────────────────────────────────────────────────────┐\n│                                 PER-DSCP CLASS RESULTS                                     │\n├─────────┬─────────┬─────────────┬─────────────┬─────────────┬─────────────┬─────────────┤\n│  DSCP   │ Recvd   │ Throughput  │ Packet Loss │   Latency   │   Jitter    │   Status    │\n│         │         │    (Mbps)   │     (%)     │    (ms)     │    (ms)     │             │\n├─────────┼─────────┼─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤\n│ 46      │ 21      │ 94.50       │ 0.00        │ 1.25        │ 0.10        │ OK          │\n└─────────┴─────────┴─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘\n"
	if got != want {
		t.Fatalf("output without dscp_match changed:\n got: %q\nwant: %q", got, want)
	}
}

// TestEnhancedQoSDSCPStatusRow verifies that when burst data with all_matched
// is present, the DSCP Status row in the enhanced QoS summary renders as
// "All matched (N/N)" or "Not all matched" rather than "Unknown", and that
// absent burst data leaves the incomplete status rendering intact.
func TestEnhancedQoSDSCPStatusRow(t *testing.T) {
	cases := []struct {
		name       string
		result     TestResult
		wantStatus string
	}{
		{
			name: "burst all matched true renders All matched (N/N)",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
				QoSResults: map[string]interface{}{
					"burst": burstPayload([]DSCPMatchStat{
						{DSCP: 8, Sent: 21, Received: 21, Matched: 21},
						{DSCP: 46, Sent: 21, Received: 21, Matched: 21},
					}, true),
				},
			},
			wantStatus: "All matched (42/42)",
		},
		{
			name: "burst all matched false renders Not all matched",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
				QoSResults: map[string]interface{}{
					"burst": burstPayload([]DSCPMatchStat{
						{DSCP: 8, Sent: 21, Received: 20, Matched: 20},
						{DSCP: 46, Sent: 21, Received: 21, Matched: 21},
					}, false),
				},
			},
			wantStatus: "Not all matched",
		},
		{
			name: "burst without dscp_match renders server match report missing",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
				QoSResults: map[string]interface{}{
					"burst": burstPayload(nil, false),
				},
			},
			wantStatus: "server match report missing",
		},
		{
			name: "burst without dscp_match and without all_matched renders server match report missing",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
				QoSResults: map[string]interface{}{
					"burst": burstPayload(nil, nil),
				},
			},
			wantStatus: "server match report missing",
		},
		{
			name: "explicit unavailable state renders server report not received",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
				QoSResults: map[string]interface{}{
					"burst": burstPayloadWithState(nil, nil, ServerReportUnavailable),
				},
			},
			wantStatus: "server report not received",
		},
		{
			name: "explicit missing_match state keeps the missing wording",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
				QoSResults: map[string]interface{}{
					"burst": burstPayloadWithState(nil, nil, ServerReportMissingMatch),
				},
			},
			wantStatus: "server match report missing",
		},
		{
			name: "absent burst data with positive DSCP renders Unchanged",
			result: TestResult{
				DSCPSent:     46,
				DSCPReceived: 46,
				DSCPRemarked: false,
			},
			wantStatus: "Unchanged",
		},
		{
			name: "absent burst data with negative DSCP renders Unknown",
			result: TestResult{
				DSCPSent:     -1,
				DSCPReceived: -1,
			},
			wantStatus: "Unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureEnhancedQoS(t, tc.result)
			cell := qoSRowCell(out, "DSCP Status")
			if cell != tc.wantStatus {
				t.Errorf("DSCP Status cell = %q, want %q\ngot output:\n%s", cell, tc.wantStatus, out)
			}
		})
	}
}

// A value the sending host could not mark packets with is named as that in
// every QoS view, never as the path's remarking.
func TestQoSViewsNameUnmarkedPackets(t *testing.T) {
	noMatch := false
	burst := burstResult(16, 16, []DSCPMatchStat{
		{DSCP: 0, Sent: 8, Received: 8, Matched: 8},
		{DSCP: 46, Sent: 8, Received: 8, NotMarked: 8},
	}, &noMatch)
	single := TestResult{Type: QoSTest, DSCPSent: 46, DSCPReceived: 0, DSCPNotMarked: true}
	perValue := TestResult{Type: QoSTest, DSCPSent: -1, DSCPReceived: -1, QoSResults: map[string]interface{}{
		"dscp_46": map[string]interface{}{"dscp_sent": 46, "dscp_received": 0, "dscp_remarked": false, "dscp_not_marked": true},
	}}
	for _, tt := range []struct {
		name   string
		out    string
		want   string
		absent string
	}{
		{"burst, simple", captureQoSDisplay(t, burst), "no, 1 not marked by this host", "emarked"},
		{"burst, enhanced", captureEnhancedQoS(t, burst), "Not all matched, 1 not marked by this host", "emarked"},
		{"burst, match cell", captureEnhancedQoS(t, burst), "not marked ", "emarked"},
		{"one value, simple", captureQoSDisplay(t, single), "Not marked by this host", "Unchanged"},
		{"one value, enhanced", captureEnhancedQoS(t, single), "Not marked by this host", "Unchanged"},
		{"each value, enhanced", captureEnhancedQoS(t, perValue), "Not marked", "OK"},
	} {
		if !strings.Contains(tt.out, tt.want) {
			t.Errorf("%s: no %q in\n%s", tt.name, tt.want, tt.out)
		}
		if strings.Contains(tt.out, tt.absent) {
			t.Errorf("%s: %q in\n%s", tt.name, tt.absent, tt.out)
		}
	}
}

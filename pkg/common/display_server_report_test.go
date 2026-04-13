package common

import (
	"strings"
	"testing"
)

// burstResultWithReportState builds a burst result with an explicit
// server_report state. An empty state omits the key.
func burstResultWithReportState(state string, stats []DSCPMatchStat, packetsSent, packetsReceived int) TestResult {
	burst := map[string]interface{}{
		"packets_sent":     packetsSent,
		"packets_received": packetsReceived,
		"bytes_sent":       packetsSent * 24,
		"bytes_received":   packetsReceived * 24,
	}
	if state != "" {
		burst["server_report"] = state
	}
	if stats != nil {
		burst["dscp_match"] = stats

		burst["all_matched"] = true
	}
	return TestResult{
		Type:           QoSTest,
		DSCPSent:       -1,
		DSCPReceived:   -1,
		MeanThroughput: 42.5,
		QoSResults: map[string]interface{}{
			"burst": burst,
		},
	}
}

// TestDisplayQoSServerReportStates checks the server_report-to-row mapping.
// A missing control reply is a transport failure; a reply without per-DSCP
// data indicates an unavailable reporting capability.
func TestDisplayQoSServerReportStates(t *testing.T) {
	matched := []DSCPMatchStat{{DSCP: 46, Sent: 8, Received: 8, Matched: 8}}

	cases := []struct {
		name           string
		state          string
		stats          []DSCPMatchStat
		wantReport     string
		wantAllMatched string
	}{
		{
			name:           "ok with match data renders the verdict, no report row",
			state:          "ok",
			stats:          matched,
			wantReport:     "",
			wantAllMatched: "yes",
		},
		{
			name:           "missing_match identifies absent per-DSCP data",
			state:          "missing_match",
			stats:          nil,
			wantReport:     "missing (no per-DSCP data)",
			wantAllMatched: "unknown",
		},
		{
			name:           "unavailable must not blame the server version",
			state:          "unavailable",
			stats:          nil,
			wantReport:     "not received (transport failure)",
			wantAllMatched: "unknown",
		},
		{
			name:           "absent state is handled as incomplete input",
			state:          "",
			stats:          nil,
			wantReport:     "missing (no per-DSCP data)",
			wantAllMatched: "unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureQoSDisplay(t, burstResultWithReportState(tc.state, tc.stats, 8, 8))

			if got := qoSRowCell(out, "Server Match Report"); got != tc.wantReport {
				t.Errorf("Server Match Report = %q, want %q\ngot:\n%s", got, tc.wantReport, out)
			}
			if got := qoSRowCell(out, "All DSCPs Matched"); got != tc.wantAllMatched {
				t.Errorf("All DSCPs Matched = %q, want %q", got, tc.wantAllMatched)
			}

			if tc.state == "unavailable" && strings.Contains(out, "server upgrade required") {
				t.Error("unavailable state must not claim a server upgrade is required")
			}
		})
	}
}

// TestDisplayQoSUnavailableOverridesStaleMatchData proves the state governs
// the rendering even if match data is present: a report that could not be
// retrieved must not be presented as a measured match.
func TestDisplayQoSUnavailableOverridesStaleMatchData(t *testing.T) {
	out := captureQoSDisplay(t, burstResultWithReportState("unavailable", nil, 8, 0))

	if got := qoSRowCell(out, "Server Match Report"); got != "not received (transport failure)" {
		t.Errorf("Server Match Report = %q, want the transport-failure row\ngot:\n%s", got, out)
	}
	if got := qoSRowCell(out, "All DSCPs Matched"); got != "unknown" {
		t.Errorf("All DSCPs Matched = %q, want unknown", got)
	}
}

// TestExtractServerReport reads the state defensively: an absent key reports
// present=false (incomplete input), and a non-string value is ignored rather
// than trusted.
func TestExtractServerReport(t *testing.T) {
	cases := []struct {
		name   string
		burst  map[string]interface{}
		want   string
		wantOK bool
	}{
		{name: "absent key is not present", burst: map[string]interface{}{}, want: "", wantOK: false},
		{name: "ok", burst: map[string]interface{}{"server_report": "ok"}, want: "ok", wantOK: true},
		{name: "missing_match", burst: map[string]interface{}{"server_report": "missing_match"}, want: "missing_match", wantOK: true},
		{name: "unavailable", burst: map[string]interface{}{"server_report": "unavailable"}, want: "unavailable", wantOK: true},
		{name: "wrong type is ignored", burst: map[string]interface{}{"server_report": 42}, want: "", wantOK: false},
		{name: "empty string is ignored", burst: map[string]interface{}{"server_report": ""}, want: "", wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qos := map[string]interface{}{"burst": tc.burst}
			got, ok := extractServerReport(qos)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("extractServerReport = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

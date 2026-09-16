package common

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func captureQoSDisplay(t *testing.T, r TestResult) string {
	t.Helper()
	var buf bytes.Buffer
	stdout := os.Stdout
	rw, ww, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = ww
	DisplayQoSResults([]TestResult{r})
	if err := ww.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	os.Stdout = stdout
	if _, err := buf.ReadFrom(rw); err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	return buf.String()
}

// qoSRowCell scans the rendered table for the row whose metric column equals
// metric and returns its (trimmed) value cell, or "" when the row is absent.
// Rows are shaped like "│ <metric> │ <value> │" regardless of column padding.
func qoSRowCell(out, metric string) string {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "│") {
			continue
		}
		parts := strings.Split(line, "│")
		if len(parts) < 3 {
			continue
		}
		if strings.TrimSpace(parts[1]) == metric {
			return strings.TrimSpace(parts[2])
		}
	}
	return ""
}

// burstResult builds a QoS result carrying a burst payload with the given
// packet counters, per-DSCP stats, and all-matched flag (nil stat or nil flag
// omits the key).
func burstResult(packetsSent, packetsReceived int, stats []DSCPMatchStat, allMatched *bool) TestResult {
	burst := map[string]interface{}{
		"packets_sent":     packetsSent,
		"packets_received": packetsReceived,
		"bytes_sent":       packetsSent * 24,
		"bytes_received":   packetsReceived * 24,
		"server_report":    ServerReportMissingMatch,
	}
	if stats != nil {
		burst["dscp_match"] = stats
		burst["server_report"] = ServerReportOK
	}
	if allMatched != nil {
		burst["all_matched"] = *allMatched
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

// TestDisplayQoSBurstRows verifies the simple QoS renderer swaps the
// single-value DSCP rows for burst-summary rows when a burst payload is
// present.
func TestDisplayQoSBurstRows(t *testing.T) {
	yes := true
	no := false
	stats := []DSCPMatchStat{
		{DSCP: 8, Sent: 56, Received: 56, Matched: 56},
		{DSCP: 46, Sent: 56, Received: 56, Matched: 56},
		{DSCP: 56, Sent: 56, Received: 56, Matched: 56},
	}

	cases := []struct {
		name       string
		result     TestResult
		wantCells  map[string]string
		wantAbsent []string
	}{
		{
			name:   "burst data renders burst summary rows",
			result: burstResult(168, 168, stats, &yes),
			wantCells: map[string]string{
				"DSCP Values Tested": "3",
				"Packets Echoed":     "168 / 168",
				"All DSCPs Matched":  "yes",
				"Throughput (Mbps)":  "42.50",
			},
			wantAbsent: []string{"DSCP Sent", "DSCP Received", "DSCP Status", "Server Match Report"},
		},
		{
			name: "partial match renders no",
			result: burstResult(168, 160, []DSCPMatchStat{
				{DSCP: 46, Sent: 56, Received: 54, Matched: 54, Unknown: 2},
			}, &no),
			wantCells: map[string]string{
				"DSCP Values Tested": "1",
				"Packets Echoed":     "160 / 168",
				"All DSCPs Matched":  "no",
			},
			wantAbsent: []string{"Server Match Report"},
		},
		{
			name:       "absent all_matched renders unknown",
			result:     burstResult(21, 21, stats, nil),
			wantCells:  map[string]string{"DSCP Values Tested": "3", "Packets Echoed": "21 / 21", "All DSCPs Matched": "unknown"},
			wantAbsent: []string{"Server Match Report"},
		},
		{
			name:   "burst without dscp_match renders server match report missing",
			result: burstResult(21, 21, nil, &yes),
			wantCells: map[string]string{
				"DSCP Values Tested":  "unknown",
				"Packets Echoed":      "21 / 21",
				"Server Match Report": "missing (no per-DSCP data)",
				"All DSCPs Matched":   "unknown",
			},
			wantAbsent: []string{"DSCP Sent"},
		},
		{
			name:   "incomplete payload with all_matched false renders unknown, not no",
			result: burstResult(168, 168, nil, &no),
			wantCells: map[string]string{
				"DSCP Values Tested":  "unknown",
				"Packets Echoed":      "168 / 168",
				"Server Match Report": "missing (no per-DSCP data)",
				"All DSCPs Matched":   "unknown",
			},
		},
		{
			name:   "zero-echo burst without dscp_match renders same missing-report treatment",
			result: burstResult(56, 0, nil, &no),
			wantCells: map[string]string{
				"Packets Echoed":      "0 / 56",
				"Server Match Report": "missing (no per-DSCP data)",
				"All DSCPs Matched":   "unknown",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureQoSDisplay(t, tc.result)
			for metric, want := range tc.wantCells {
				if got := qoSRowCell(out, metric); got != want {
					t.Errorf("row %q value = %q, want %q\ngot:\n%s", metric, got, want, out)
				}
			}
			for _, absent := range tc.wantAbsent {
				if got := qoSRowCell(out, absent); got != "" {
					t.Errorf("row %q must not be rendered (got %q)\ngot:\n%s", absent, got, out)
				}
			}
		})
	}
}

// TestDisplayQoSBurstError verifies a failed burst renders the failure row
// instead of the misleading zero-count rows.
func TestDisplayQoSBurstError(t *testing.T) {
	r := TestResult{
		Type: QoSTest,
		QoSResults: map[string]interface{}{
			"burst_error": "failed to send burst packet: connection refused",
		},
	}
	out := captureQoSDisplay(t, r)

	if got := qoSRowCell(out, "Burst Test Failed"); got != "failed to send burst packet: connection refused" {
		t.Errorf("Burst Test Failed row = %q, want the error string\ngot:\n%s", got, out)
	}
	for _, absent := range []string{"DSCP Sent", "DSCP Received", "DSCP Status", "Throughput (Mbps)"} {
		if got := qoSRowCell(out, absent); got != "" {
			t.Errorf("row %q must not be rendered on burst failure (got %q)\ngot:\n%s", absent, got, out)
		}
	}
	if strings.Contains(out, "0.00") {
		t.Errorf("burst failure output must not contain zero-count values\ngot:\n%s", out)
	}
}

// TestDisplayQoSWithoutBurstGolden checks the non-burst layout against
// its golden fixture.
func TestDisplayQoSWithoutBurstGolden(t *testing.T) {
	cases := []struct {
		name   string
		result TestResult
		want   string
	}{
		{
			name: "single DSCP result unchanged",
			result: TestResult{
				Type:           QoSTest,
				DSCPSent:       46,
				DSCPReceived:   46,
				DSCPRemarked:   false,
				MeanThroughput: 12.34,
			},
			want: "┌─────────────────────────────────┐\n" +
				"│        QoS TEST RESULTS         │\n" +
				"├────────────────────┬────────────┤\n" +
				"│ Metric             │      Value │\n" +
				"├────────────────────┼────────────┤\n" +
				"│ DSCP Sent          │         46 │\n" +
				"│ DSCP Received      │         46 │\n" +
				"│ DSCP Status        │  Unchanged │\n" +
				"│ Throughput (Mbps)  │      12.34 │\n" +
				"└────────────────────┴────────────┘\n",
		},
		{
			name: "negative DSCP result unchanged",
			result: TestResult{
				Type:         QoSTest,
				DSCPSent:     -1,
				DSCPReceived: -1,
			},
			want: "┌───────────────────────────────┐\n" +
				"│       QoS TEST RESULTS        │\n" +
				"├────────────────────┬──────────┤\n" +
				"│ Metric             │    Value │\n" +
				"├────────────────────┼──────────┤\n" +
				"│ DSCP Status        │  Unknown │\n" +
				"│ Throughput (Mbps)  │     0.00 │\n" +
				"└────────────────────┴──────────┘\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := captureQoSDisplay(t, tc.result)
			if got != tc.want {
				t.Errorf("legacy output changed\ngot:\n%q\nwant:\n%q", got, tc.want)
			}
		})
	}
}

// TestBurstNumber exercises every branch of the defensive counter read used
// when rendering the burst summary rows: each numeric shape the payload may
// carry converts (int in-process, int64, float64 after a JSON decode,
// json.Number), a json.Number that is not an integer falls through to zero,
// and absent, nil, or non-numeric entries yield zero without panicking.
func TestBurstNumber(t *testing.T) {
	burst := map[string]interface{}{
		"int":             168,
		"int64":           int64(167),
		"float64":         float64(166),
		"number":          json.Number("42"),
		"negative_int":    -3,
		"negative_int64":  int64(-5),
		"negative_float":  float64(-3),
		"negative_number": json.Number("-7"),
		"fractional_num":  json.Number("1.5"),
		"string":          "many",
		"bool":            true,
		"nil":             nil,
		"zero":            0,
	}

	cases := []struct {
		name  string
		burst map[string]interface{}
		key   string
		want  int
	}{
		{name: "typed int is returned as is", burst: burst, key: "int", want: 168},
		{name: "int64 converts to int", burst: burst, key: "int64", want: 167},
		{name: "float64 from JSON decode converts to int", burst: burst, key: "float64", want: 166},
		{name: "integer json.Number converts to int", burst: burst, key: "number", want: 42},
		{name: "zero int is returned as is", burst: burst, key: "zero", want: 0},
		{name: "negative int is returned as is", burst: burst, key: "negative_int", want: -3},
		{name: "negative int64 converts to int", burst: burst, key: "negative_int64", want: -5},
		{name: "negative float64 converts to int", burst: burst, key: "negative_float", want: -3},
		{name: "negative json.Number converts to int", burst: burst, key: "negative_number", want: -7},
		{name: "fractional json.Number yields zero", burst: burst, key: "fractional_num", want: 0},
		{name: "string yields zero", burst: burst, key: "string", want: 0},
		{name: "bool yields zero", burst: burst, key: "bool", want: 0},
		{name: "nil entry yields zero", burst: burst, key: "nil", want: 0},
		{name: "missing key yields zero", burst: burst, key: "absent", want: 0},
		{name: "empty map yields zero", burst: map[string]interface{}{}, key: "packets_sent", want: 0},
		{name: "nil map yields zero without panic", burst: nil, key: "packets_sent", want: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := burstNumber(tc.burst, tc.key); got != tc.want {
				t.Errorf("burstNumber(%q) = %d, want %d", tc.key, got, tc.want)
			}
		})
	}
}

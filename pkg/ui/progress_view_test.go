package ui

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/iqhive/netsplain/pkg/common"
)

// barPattern matches one bar line of the running screen: the bracketed bar
// and whatever follows it (a percentage or a status note).
var barPattern = regexp.MustCompile(`\[([█▏▎▍▌▋▊▉░]*)\] (.*)`)

// viewBars returns the bar lines of a rendered running screen as
// (bar, note) pairs, in screen order.
func viewBars(view string) [][2]string {
	var bars [][2]string
	for _, line := range strings.Split(view, "\n") {
		if m := barPattern.FindStringSubmatch(line); m != nil {
			bars = append(bars, [2]string{m[1], m[2]})
		}
	}
	return bars
}

// runningModel is a model on the running screen with one report applied.
func runningModel(completed, total int, progress float64, status string) model {
	m := bareModel()
	m.currentScreen = testRunningScreen
	m.completedTests, m.totalTests = completed, total
	m.currentTest = "TCP large (IPv4) upload"
	m.testProgress, m.testStatus = progress, status
	return m
}

// Both progress bars must clamp values to 0..100 and render exactly
// progressBarWidth cells, including out-of-range values caused by timer
// jitter. Output must never contain NaN% or 104.0%.
func TestRunningViewClampsOutOfRangeProgress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		completed int
		total     int
		progress  float64
	}{
		{"zero", 0, 6, 0},
		{"half", 3, 6, 50},
		{"full", 6, 6, 100},
		{"over100", 1, 6, 104},
		{"way over", 1, 6, 1000},
		{"negative", 1, 6, -5},
		{"NaN", 1, 6, math.NaN()},
		{"+Inf", 1, 6, math.Inf(1)},
		{"-Inf", 1, 6, math.Inf(-1)},
		{"more groups done than selected", 7, 6, 50},
		{"negative count", -1, 6, 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := runningModel(tc.completed, tc.total, tc.progress, "running").viewTestRunning()
			bars := viewBars(view)
			if len(bars) != 2 {
				t.Fatalf("want an overall and a current-test bar, got %d:\n%s", len(bars), view)
			}
			for _, b := range bars {
				if n := utf8.RuneCountInString(b[0]); n != progressBarWidth {
					t.Errorf("bar is %d cells, want %d: %q", n, progressBarWidth, b[0])
				}
				pct, err := strconv.ParseFloat(strings.TrimSuffix(b[1], "%"), 64)

				if err != nil || math.IsNaN(pct) || pct < 0 || pct > 100 {
					t.Errorf("bar figure %q is not a percentage in 0..100", b[1])
				}
			}
		})
	}
}

// The current test's bar follows the report's lifecycle: an empty bar that
// says it is connecting rather than "0.0%", a fractional fill while
// running, a full bar once the leg is finishing even if its last running
// sample read 99.x%, and "failed" over an empty bar instead of the full
// bar a failed test's closing 100% report would draw.
func TestCurrentTestBarFollowsStatus(t *testing.T) {
	empty := strings.Repeat("░", progressBarWidth)
	full := strings.Repeat("█", progressBarWidth)
	for _, tc := range []struct {
		status   string
		progress float64
		bar      string
		note     string
	}{
		{"connecting", 0, empty, "connecting..."},
		{"starting", 0, empty, "starting..."},

		{"running", 42.5, strings.Repeat("█", 17) + strings.Repeat("░", 23), "42.5%"},

		{"running", 50.5, strings.Repeat("█", 20) + "▏" + strings.Repeat("░", 19), "50.5%"},
		{"finishing", 99.4, full, "100.0%"},
		{"completed", 100, full, "100.0%"},
		{"failed", 100, empty, "failed"},

		{"uplink", 25, strings.Repeat("█", 10) + strings.Repeat("░", 30), "25.0%"},
	} {
		got := viewBars(currentTestBar(tc.progress, tc.status))
		if len(got) != 1 || got[0][0] != tc.bar || got[0][1] != tc.note {
			t.Errorf("currentTestBar(%v, %q) = %q, want [%s] %s", tc.progress, tc.status, currentTestBar(tc.progress, tc.status), tc.bar, tc.note)
		}
	}
}

// The percentage is rounded down like the bar's fill, so "100.0%" never
// sits beside a bar whose last cell is still partial, and float noise
// from elapsed/duration does not floor a whole step low.
func TestFormatBarPercent(t *testing.T) {
	for _, tc := range []struct {
		pct  float64
		want string
	}{
		{0, "0.0%"},
		{2.9 / 10 * 100, "29.0%"},
		{42.57, "42.5%"},
		{99.96, "99.9%"},
		{99.99999999995, "99.9%"},
		{100, "100.0%"},
	} {
		if got := formatBarPercent(tc.pct); got != tc.want {
			t.Errorf("formatBarPercent(%v) = %q, want %q", tc.pct, got, tc.want)
		}
	}
}

// Show a test bar from its first report, including connecting at zero
// percent and a restarted download leg. A remote group announcement without
// status or progress shows only its heading.
func TestRunningViewShowsBarFromFirstReport(t *testing.T) {
	connecting := runningModel(0, 6, 0, "connecting").viewTestRunning()
	if bars := viewBars(connecting); len(bars) != 2 || bars[1][1] != "connecting..." {
		t.Errorf("connecting report: want a current-test bar marked connecting, got %q:\n%s", bars, connecting)
	}
	if strings.Contains(connecting, "Test Progress:") {
		t.Errorf("the percentage is on the bar line; no separate Test Progress line:\n%s", connecting)
	}

	remote := runningModel(0, 6, 0, "").viewTestRunning()
	if bars := viewBars(remote); len(bars) != 1 {
		t.Errorf("remote announcement: want only the overall bar, got %d:\n%s", len(bars), remote)
	}
	if !strings.Contains(remote, "Current Test: TCP large (IPv4) upload") {
		t.Errorf("remote announcement lost its heading:\n%s", remote)
	}
}

// A bufferbloat phase restarts the bar at 0%, so the heading names it as
// it names a throughput leg; lifecycle words never reach the heading.
func TestRunningViewHeadingNamesPhase(t *testing.T) {
	m := runningModel(0, 1, 30, "uplink")
	m.currentTest = "Bufferbloat (IPv4)"
	if view := m.viewTestRunning(); !strings.Contains(view, "Current Test: Bufferbloat (IPv4) uplink\n") {
		t.Errorf("heading does not name the phase:\n%s", view)
	}
	for _, status := range []string{"", "running", "connecting", "starting", "finishing", "completed", "failed", "Running"} {
		if phase := progressPhase(status); phase != "" {
			t.Errorf("progressPhase(%q) = %q, want none", status, phase)
		}
	}
}

// The report's Status reaches the model with its progress, and a finished
// run clears it so the next run does not open on the last one's state.
func TestProgressMsgCarriesStatus(t *testing.T) {
	m := bareModel()
	m.currentScreen = testRunningScreen
	m.progressCh = make(chan tea.Msg, 1)
	m, _ = press(t, m, testProgressMsg{testName: "TCP large (IPv4)", progress: 0, status: "connecting", totalTests: 1})
	if m.testStatus != "connecting" {
		t.Fatalf("testStatus = %q after a connecting report, want connecting", m.testStatus)
	}
	m, _ = press(t, m, testCompleteMsg{results: []common.TestResult{{Type: common.TCPTest}}})
	if m.testStatus != "" {
		t.Errorf("testStatus = %q after the run completed, want empty", m.testStatus)
	}
}

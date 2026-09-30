package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/iqhive/netsplain/pkg/common"
)

// The results screen shows the detected problems and the investigations
// of the last run in their own sections after the test tables, and the
// completion message carries them there; the test sections keep their
// order and count.
func TestResultsViewShowsProblemsAndInvestigations(t *testing.T) {
	m := bareModel()
	m.currentScreen = testRunningScreen
	tcp := common.TestResult{Type: common.TCPTest, Size: common.LargeTest, MeanThroughput: 0.5,
		FastOpenAttempted: true, FastOpenStreams: 1, FastOpenUsedStreams: 1, FastOpenStalledStreams: 1}
	problem := common.DetectedProblem{Address: "192.0.2.7", Mode: common.InvestigationModeTFOPath, Kind: common.FastOpenProblemStall,
		Severity: common.SeverityCritical, Summary: "TCP Fast Open uploads stall after the handshake", Investigate: true}
	inv := common.TestResult{Type: common.TFOInvestigation, Address: "192.0.2.7", Investigation: &common.InvestigationReport{
		Mode: common.InvestigationModeTFOPath, Address: "192.0.2.7", Status: common.InvestigationCompleted, Verdict: "a middlebox near the client"}}

	m, _ = press(t, m, testCompleteMsg{
		results:        []common.TestResult{tcp},
		problems:       []common.DetectedProblem{problem},
		investigations: []common.TestResult{inv},
	})
	if m.currentScreen != resultsScreen {
		t.Fatalf("screen %v, want results", m.currentScreen)
	}
	view := m.viewResults()
	for _, want := range []string{"TCP Results:", "Fast Open: Large STALLED 1/1", "Problems:", problem.Summary, "-> investigating (tfo-path)", "Investigations:", "a middlebox near the client"} {
		if !strings.Contains(view, want) {
			t.Fatalf("results view lacks %q:\n%s", want, view)
		}
	}
	if strings.Index(view, "TCP Results:") > strings.Index(view, "Problems:") || strings.Index(view, "Problems:") > strings.Index(view, "Investigations:") {
		t.Fatalf("sections out of order:\n%s", view)
	}

	m, _ = press(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.testProblems != nil || m.testInvestigations != nil {
		t.Fatalf("problems/investigations survived leaving the results screen")
	}
}

// A run without problems or investigations renders no extra section.
func TestResultsViewWithoutInvestigations(t *testing.T) {
	m := bareModel()
	m.testResults = []common.TestResult{{Type: common.TCPTest, Size: common.LargeTest, MeanThroughput: 100}}
	view := m.viewResults()
	if strings.Contains(view, "Problems:") || strings.Contains(view, "Investigations:") || strings.Contains(view, "Fast Open") {
		t.Fatalf("unexpected sections:\n%s", view)
	}
}

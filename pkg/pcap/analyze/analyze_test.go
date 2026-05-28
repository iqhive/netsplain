package analyze_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// fixed is an analyzer that returns a fixed result and counts the packets
// its instance saw.
type fixed struct {
	name    string
	res     analyze.Result
	panicAt int64
	seen    int64
}

func (f *fixed) Name() string { return f.name }
func (f *fixed) Observe(p *analyze.Packet) {
	if f.panicAt > 0 && p.Index == f.panicAt {
		panic("boom")
	}
	f.seen++
}
func (f *fixed) Finish(env *analyze.Env) analyze.Result {
	r := f.res
	if r.Summary == "" {
		r.Summary = fmt.Sprintf("%d packets", f.seen)
	}
	return r
}

func factory(name string, res analyze.Result, panicAt int64) analyze.Factory {
	return analyze.Factory{Name: name, New: func() analyze.Analyzer { return &fixed{name: name, res: res, panicAt: panicAt} }}
}

func smallCapture(t *testing.T) *analyzetest.Capture {
	t.Helper()
	c := analyzetest.New(t)
	conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.ServerTTL(52))
	conn.Handshake()
	for i := 0; i < 10; i++ {
		conn.Data(true, 1448)
		conn.ACK(false)
	}
	return c
}

// Findings come out most severe first, then in registry order, then by
// summary; each names its analyzer, carries at most 10 flows, and an
// analyzer's excess beyond 32 is folded into its summary. Details are
// encoded, and every single-capture report says what one capture point
// cannot show.
func TestReportFindings(t *testing.T) {
	var many []common.PCAPFinding
	for i := 0; i < 40; i++ {
		many = append(many, common.PCAPFinding{Kind: "b-warning", Severity: common.SeverityWarning, Summary: fmt.Sprintf("b %02d", i)})
	}
	var flows []string
	for i := 0; i < 15; i++ {
		flows = append(flows, fmt.Sprintf("flow-%d", i))
	}
	a := analyze.Result{Summary: "a summary", Detail: map[string]int{"flows": 1}, Findings: []common.PCAPFinding{
		{Kind: "a-info", Severity: common.SeverityInfo, Summary: "z info"},
		{Kind: "a-warning", Severity: common.SeverityWarning, Summary: "y warning", Flows: flows},
		{Kind: "a-critical", Severity: common.SeverityCritical, Summary: "x critical", Analyzer: "custom"},
	}}
	b := analyze.Result{Summary: "b summary", Findings: many, Detail: make(chan int)}
	rep := analyzetest.Run(t, smallCapture(t), analyze.Options{}, factory("a", a, 0), factory("b", b, 0))

	kinds := analyzetest.Kinds(rep)
	if len(kinds) != 3+32 || kinds[0] != "a-critical" || kinds[1] != "a-warning" || kinds[2] != "b-warning" || kinds[len(kinds)-1] != "a-info" {
		t.Fatalf("finding order %v", kinds)
	}
	if rep.Findings[0].Analyzer != "custom" || rep.Findings[1].Analyzer != "a" || rep.Findings[2].Analyzer != "b" {
		t.Fatalf("analyzer names %q %q %q", rep.Findings[0].Analyzer, rep.Findings[1].Analyzer, rep.Findings[2].Analyzer)
	}
	if rep.Findings[2].Summary != "b 00" || len(rep.Findings[1].Flows) != 10 {
		t.Fatalf("second finding %+v", rep.Findings[1])
	}
	if len(rep.Analyzers) != 2 || rep.Analyzers[0].Name != "a" || rep.Analyzers[1].Summary != "b summary; and 8 more findings not listed" {
		t.Fatalf("analyzers %+v", rep.Analyzers)
	}
	var detail map[string]int
	analyzetest.Detail(t, rep, "a", &detail)
	if detail["flows"] != 1 {
		t.Fatalf("detail %v", detail)
	}
	notes := strings.Join(rep.Notes, "\n")
	for _, want := range []string{"One capture point", "b analyzer's detail could not be encoded", "inferred from TTLs"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if len(rep.Notable()) != 34 {
		t.Errorf("%d notable findings", len(rep.Notable()))
	}
}

func TestReportJSON(t *testing.T) {
	rep := analyzetest.Run(t, smallCapture(t), analyze.Options{From: analyzetest.DefaultStart},
		factory("a", analyze.Result{Detail: []int{1, 2}, Findings: []common.PCAPFinding{{Kind: "k", Severity: common.SeverityWarning, Summary: "s"}}}, 0))
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"label", "source", "files", "from", "first_packet", "last_packet", "packets", "decoded", "bytes",
		"snap_len", "headers_only", "flows", "local_addrs", "local_by", "notes", "findings", "analyzers", "analysis_ms"} {
		if _, ok := m[key]; !ok {
			t.Errorf("JSON lacks %q: %s", key, data)
		}
	}
	if _, ok := m["to"]; ok {
		t.Error("an open window end is in the JSON")
	}
	var back common.PCAPAnalysis
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Packets != rep.Packets || string(back.Analyzers[0].Detail) != "[1,2]" || back.Findings[0].Analyzer != "a" || !back.FirstPacket.Equal(rep.FirstPacket) {
		t.Fatalf("round trip: %+v", back)
	}
	if rep.Packets != 23 || rep.Decoded != 23 || rep.Flows != 1 || rep.Bytes == 0 || rep.AnalysisMs <= 0 {
		t.Fatalf("counts: %+v", rep)
	}
}

// An analyzer that panics is disabled and reported; the others still run,
// and the analysis does not fail.
func TestAnalyzerPanicIsContained(t *testing.T) {
	rep := analyzetest.Run(t, smallCapture(t), analyze.Options{}, factory("bad", analyze.Result{}, 5), factory("good", analyze.Result{}, 0))
	if rep.Analyzers[0].Summary != "analysis failed at packet 5: boom" || rep.Analyzers[1].Summary != "23 packets" {
		t.Fatalf("analyzers %+v", rep.Analyzers)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "The bad analyzer failed at packet 5: boom; its findings are missing.") {
		t.Fatalf("notes %q", rep.Notes)
	}
}

// The window skips packets outside it before they are decoded.
func TestAnalyzeWindow(t *testing.T) {
	c := analyzetest.New(t)
	conn := analyzetest.NewTCP(c, c, client4, server4, analyzetest.Step(time.Second))
	conn.Handshake()
	for i := 0; i < 7; i++ {
		conn.Data(true, 100)
	}
	from := analyzetest.DefaultStart.Add(3 * time.Second)
	to := analyzetest.DefaultStart.Add(6 * time.Second)
	f, rec := analyzetest.Recorder()
	rep := analyzetest.Run(t, c, analyze.Options{From: from, To: to}, f)
	if rep.Packets != 4 || len(rec.Packets) != 4 || !rep.FirstPacket.Equal(from) || !rep.LastPacket.Equal(to) || rec.Packets[0].Index != 0 {
		t.Fatalf("window: %d packets (%d observed) %s-%s", rep.Packets, len(rec.Packets), rep.FirstPacket, rep.LastPacket)
	}
}

// An empty input is an error; report the missing files.
func TestAnalyzeErrors(t *testing.T) {
	if _, err := analyze.Analyze(context.Background(), analyze.Input{Source: "nothing"}, analyze.Options{}); err == nil {
		t.Fatal("an input without files analyzed")
	}
}

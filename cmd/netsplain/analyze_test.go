package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

func TestCaptureFlowLabels(t *testing.T) {
	t0 := time.Date(2025, 1, 1, 7, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	results := []common.TestResult{
		{Type: common.TCPTest, Size: common.TestSize("large"), StartTime: at(0), EndTime: at(10),
			TCPStreams: []common.TCPStreamDiag{{LocalAddr: "192.0.2.5:40000"}, {LocalAddr: "[::ffff:192.0.2.5]:40001"}, {LocalAddr: ""}},
			Download:   &common.TestResult{Type: common.TCPTest, Size: common.TestSize("large"), StartTime: at(10), EndTime: at(20)}},
		{Type: common.UDPTest, Size: common.TestSize("small"), StartTime: at(20), EndTime: at(30)},
		{Type: common.QUICTest, Size: common.TestSize("large"), StartTime: at(30), EndTime: at(40)},
		{Type: common.BufferbloatTest, StartTime: at(40), EndTime: at(50)},
		{Type: common.HTTPTest, StartTime: at(50), EndTime: at(51)},
		{Type: common.TLSFastOpenTest, Size: common.TestSize("small")},
	}
	investigations := []common.TestResult{
		{Type: common.TFOInvestigation, StartTime: at(60), EndTime: at(90), Investigation: &common.InvestigationReport{Mode: "tfo-path"}},
		{Type: common.TFOInvestigation},
	}
	got := captureFlowLabels(results, investigations, serverPorts{TCP: 5201, TLS: 5202, UDP: 5201, QUIC: 5202, MPQUIC: 5203, DNS: 53, UseTLS: true})
	want := []analyze.FlowLabel{
		{Label: "tcp large", Proto: 6, Local: netip.MustParseAddrPort("192.0.2.5:40000")},
		{Label: "tcp large", Proto: 6, Local: netip.MustParseAddrPort("192.0.2.5:40001")},
		{Label: "tfo-path investigation", Investigation: true, From: at(60), To: at(90)},
		{Label: "tcp large", Proto: 6, ServerPort: 5202, From: at(0), To: at(10)},
		{Label: "tcp large", Proto: 6, ServerPort: 5202, From: at(10), To: at(20)},
		{Label: "udp small", Proto: 17, ServerPort: 5201, From: at(20), To: at(30)},
		{Label: "quic large", Proto: 17, ServerPort: 5202, From: at(30), To: at(40)},
		{Label: "bufferbloat", From: at(40), To: at(50)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("labels:\n%+v\nwant\n%+v", got, want)
	}
}

func TestAnalysisPinReason(t *testing.T) {
	a := &common.PCAPAnalysis{Findings: []common.PCAPFinding{
		{Kind: "tcp-upstream-loss", Severity: common.SeverityCritical},
		{Kind: "syn-retransmitted", Severity: common.SeverityWarning},
		{Kind: "tcp-upstream-loss", Severity: common.SeverityWarning},
		{Kind: "ecn-not-negotiated", Severity: common.SeverityInfo},
	}}
	if got := analysisPinReason(a); got != "pcap analysis: tcp-upstream-loss, syn-retransmitted" {
		t.Fatalf("pin reason %q", got)
	}
	if got := analysisPinReason(&common.PCAPAnalysis{Findings: a.Findings[3:]}); got != "" {
		t.Fatalf("info findings pin: %q", got)
	}
}

// fixtureCapture writes a small capture file into dir: a handshake, one
// data segment and its ACK, starting a minute ago.
func fixtureCapture(t *testing.T, dir, name string) string {
	t.Helper()
	c := analyzetest.New(t, analyzetest.WithStart(time.Now().Add(-time.Minute)))
	conn := analyzetest.NewTCP(c, c, netip.MustParseAddrPort("192.0.2.5:40000"), netip.MustParseAddrPort("203.0.113.50:5201"), analyzetest.ServerTTL(52))
	conn.Handshake()
	conn.Data(true, 1448)
	conn.ACK(false)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, c.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeAnalyzer reports one warning naming the packets it saw.
type fakeAnalyzer struct{ n int }

func (f *fakeAnalyzer) Name() string              { return "fake" }
func (f *fakeAnalyzer) Observe(p *analyze.Packet) { f.n++ }
func (f *fakeAnalyzer) Finish(env *analyze.Env) analyze.Result {
	return analyze.Result{Summary: "fake summary", Findings: []common.PCAPFinding{
		{Kind: "fake-warning", Severity: common.SeverityWarning, Summary: "saw packets", Counts: map[string]int64{"packets": int64(f.n)}}}}
}

func useFakeAnalyzer(t *testing.T) *bytes.Buffer {
	t.Helper()
	saved, savedOut := analysisFactories, analysisOut
	analysisFactories = func() []analyze.Factory {
		return []analyze.Factory{{Name: "fake", New: func() analyze.Analyzer { return &fakeAnalyzer{} }}}
	}
	var out bytes.Buffer
	analysisOut = &out
	t.Cleanup(func() { analysisFactories, analysisOut = saved, savedOut })
	return &out
}

// --analyze-pcap with --json prints only the JSON document, exports the
// same document, and exits 0 whatever the findings; a path that does not
// exist exits 1.
func TestRunAnalyzePCAP(t *testing.T) {
	out := useFakeAnalyzer(t)
	dir := t.TempDir()
	path := fixtureCapture(t, dir, "run.pcap")
	export := filepath.Join(dir, "out", "analysis.json")
	cfg := newTestConfig(t, map[string]interface{}{"analyze-pcap": path, "json": true, "export-results": export,
		"analyze-pcap-local": "192.0.2.5"})
	if code := runAnalyzePCAP(cfg); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var doc map[string][]common.PCAPAnalysis
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("stdout is not the JSON document: %v\n%s", err, out.String())
	}
	if len(doc) != 1 || len(doc["pcap_analysis"]) != 1 {
		t.Fatalf("document %s", out.String())
	}
	a := doc["pcap_analysis"][0]
	if a.Source != path || a.Packets != 5 || a.LocalBy != "configured" || len(a.Findings) != 1 || a.Findings[0].Counts["packets"] != 5 {
		t.Fatalf("analysis %+v", a)
	}
	exported, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(exported)) != strings.TrimSpace(out.String()) {
		t.Fatal("the export differs from the JSON output")
	}

	out.Reset()
	if code := runAnalyzePCAP(newTestConfig(t, map[string]interface{}{"analyze-pcap": path})); code != 0 {
		t.Fatalf("console mode exit %d", code)
	}
	for _, want := range []string{"PCAP ANALYSIS", "[WARNING]  saw packets", "fake: fake summary", "One capture point"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("console report lacks %q:\n%s", want, out.String())
		}
	}

	if code := runAnalyzePCAP(newTestConfig(t, map[string]interface{}{"analyze-pcap": filepath.Join(dir, "missing.pcap")})); code != 1 {
		t.Fatalf("a missing capture exits %d, want 1", code)
	}

	// Below a file, and in place of a directory.
	for _, lost := range []string{filepath.Join(path, "analysis.json"), filepath.Join(path, "dir", "analysis.json"), dir} {
		if code := runAnalyzePCAP(newTestConfig(t, map[string]interface{}{"analyze-pcap": path, "export-results": lost})); code != 1 {
			t.Errorf("an export to %s that cannot be written exits %d, want 1", lost, code)
		}
	}

	// Output that goes nowhere, as to a full disk; the export still works.
	readOnly, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	analysisOut = readOnly
	for _, asJSON := range []bool{true, false} {
		if err := os.Remove(export); err != nil {
			t.Fatal(err)
		}
		if code := runAnalyzePCAP(newTestConfig(t, map[string]interface{}{"analyze-pcap": path, "json": asJSON, "export-results": export})); code != 1 {
			t.Errorf("a report that cannot be written (--json=%v) exits %d, want 1", asJSON, code)
		}
		if _, err := os.Stat(export); err != nil {
			t.Errorf("the export is missing as well: %v", err)
		}
	}
}

// A pair analysis needs exactly one capture on each side.
func TestAnalyzeCapturesPeerCount(t *testing.T) {
	useFakeAnalyzer(t)
	dir := t.TempDir()
	fixtureCapture(t, dir, "a.pcap")
	fixtureCapture(t, dir, "b.pcap")
	peer := fixtureCapture(t, t.TempDir(), "server.pcap")
	_, err := analyzeCaptures(context.Background(), newTestConfig(t, map[string]interface{}{"analyze-pcap": dir, "analyze-pcap-peer": peer}))
	if err == nil || err.Error() != "--analyze-pcap-peer needs one capture on each side; "+dir+" holds 2" {
		t.Fatalf("error %v", err)
	}
	reps, err := analyzeCaptures(context.Background(), newTestConfig(t, map[string]interface{}{"analyze-pcap": filepath.Join(dir, "a.pcap"), "analyze-pcap-peer": peer}))
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 2 || reps[0].Label != "capture" || reps[1].Label != "peer capture" || reps[0].PeerSource != peer {
		t.Fatalf("pair reports %+v", reps)
	}
}

type fakeSyncer struct {
	files []string
	err   error
}

func (f fakeSyncer) SyncPCAPCapture() ([]string, error) { return f.files, f.err }

// The post-run analysis reads the pass's synced files, labels flows with
// the pass's tests and names the address; no capture means no analysis.
func TestAnalyzeAddressCapture(t *testing.T) {
	useFakeAnalyzer(t)
	path := fixtureCapture(t, t.TempDir(), "netsplain_client_ipv4_20250101T070000Z-1_000001.pcap")
	a := analyzeAddressCapture(context.Background(), fakeSyncer{files: []string{path}}, "IPv4", "203.0.113.50",
		time.Now().Add(-2*time.Minute), nil, nil, serverPorts{TCP: 5201})
	if a == nil {
		t.Fatal("no analysis")
	}
	if a.Label != "IPv4 client capture" || a.Address != "203.0.113.50" || a.Source != path || a.Packets != 5 || a.Incomplete {
		t.Fatalf("analysis %+v", a)
	}
	segs := []string{filepath.FromSlash("/tmp/x/set-1_000001.pcap"), filepath.FromSlash("/tmp/x/set-1_000002.pcap")}
	if got, want := captureSource(segs), filepath.FromSlash("/tmp/x/set-1_*.pcap"); got != want {
		t.Fatalf("captureSource = %q, want %q", got, want)
	}
	if a := analyzeAddressCapture(context.Background(), fakeSyncer{}, "IPv4", "203.0.113.50", time.Now(), nil, nil, serverPorts{}); a != nil {
		t.Fatalf("analysis without a capture: %+v", a)
	}
}

// The offline mode runs every registered analyzer: the four single-capture
// ones on each capture, and path-diff on the local report of a pair.
func TestAnalyzeCapturesRunsEveryAnalyzer(t *testing.T) {
	names := func(a common.PCAPAnalysis) []string {
		var out []string
		for _, r := range a.Analyzers {
			out = append(out, r.Name)
		}
		return out
	}
	single := []string{"tcp-loss", "handshake", "marking", "udp-seq"}
	path := fixtureCapture(t, t.TempDir(), "client.pcap")
	reps, err := analyzeCaptures(context.Background(), newTestConfig(t, map[string]interface{}{"analyze-pcap": path}))
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 1 || !reflect.DeepEqual(names(reps[0]), single) {
		t.Fatalf("single capture ran %v, want %v", names(reps[0]), single)
	}

	peer := fixtureCapture(t, t.TempDir(), "server.pcap")
	reps, err = analyzeCaptures(context.Background(), newTestConfig(t, map[string]interface{}{"analyze-pcap": path, "analyze-pcap-peer": peer}))
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 2 || !reflect.DeepEqual(names(reps[0]), append(single, "path-diff")) || !reflect.DeepEqual(names(reps[1]), single) {
		t.Fatalf("pair ran %v and %v", names(reps[0]), names(reps[1]))
	}
}

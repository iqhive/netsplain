package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// directionsFooter is the line pkg/common prints under every table that has
// a Down column; the CLI test pins the text because the JSON/console
// contract for operators is the text, not the unexported constant.
const directionsFooter = "Directions: Up = client to server, Down = server to client, measured sequentially"

// captureStdout runs fn with os.Stdout redirected and returns what it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	stdout := os.Stdout
	rw, ww, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	// Drained while fn writes: a Windows pipe buffers only a few KB, so
	// reading afterwards would leave fn blocked on a full pipe forever.
	var buf bytes.Buffer
	read := make(chan error, 1)
	go func() {
		_, err := buf.ReadFrom(rw)
		read <- err
	}()
	os.Stdout = ww
	fn()
	os.Stdout = stdout
	if err := ww.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	if err := <-read; err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	return buf.String()
}

// bidirResults is what a default `--tcp --udp --quic` run appends to the
// summary for one address: one large result per type, each with its
// download leg, figures chosen so the two legs' means and their arithmetic
// mean are three distinguishable numbers.
func bidirResults() []common.TestResult {
	start := time.Unix(0, 0).UTC()
	tcpDown := &common.TestResult{
		Type: common.TCPTest, Direction: common.DirectionDownload, Size: common.LargeTest, Parallel: 1, RequestSize: 262128,
		StartTime: start.Add(10 * time.Second), EndTime: start.Add(20 * time.Second), Duration: 10.0,
		BytesSent: 1174405120, BytesReceived: 1174405120,
		MinThroughput: 936.8, MeanThroughput: 940.1, MedianThroughput: 940.0, MaxThroughput: 942.3,
		TimeToFirstByte: 0.38, TCPSendBufferKB: 4096, TCPSendBufferIsOSDefault: true,
		TCPTotalRetransmissions: 3, TCPRetransmissions: 3, TCPRetransmitMethod: "tcp_info (server)",
		IntervalMetrics: []common.IntervalMetric{{Timestamp: start.Add(11 * time.Second), Throughput: 939.5, BytesReceived: 117440000, PacketsReceived: 448}},
	}
	udpDown := &common.TestResult{
		Type: common.UDPTest, Direction: common.DirectionDownload, Size: common.LargeTest, Parallel: 1, RequestSize: 1400, Duration: 10.0,
		BytesSent: 125000000, BytesReceived: 119187500, PacketsSent: 89285, PacketsReceived: 85134,
		MinThroughput: 94.2, MeanThroughput: 95.3, MaxThroughput: 96.0, PacketLoss: 0.25,
		MinJitter: 0.04, MeanJitter: 0.31, MaxJitter: 2.2,
	}
	quicDown := &common.TestResult{
		Type: common.QUICTest, Direction: common.DirectionDownload, Size: common.LargeTest, RequestSize: 65536, Duration: 10.0,
		BytesSent: 1090000000, BytesReceived: 1090000000, PacketsSent: 16632, PacketsReceived: 16632,
		MinThroughput: 860.2, MeanThroughput: 872.0, MaxThroughput: 881.5,
		MinLatency: 0.6, MeanLatency: 1.7, MedianLatency: 1.5, MaxLatency: 9.4,
		MinJitter: 0.05, MeanJitter: 0.45, MaxJitter: 5.1,
	}
	return []common.TestResult{
		{
			Type: common.TCPTest, Direction: common.DirectionUpload, Size: common.LargeTest, Parallel: 1, RequestSize: 10485760,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 9.8,
			BytesSent: 1157627904, BytesReceived: 1157627904,
			MinThroughput: 941.2, MeanThroughput: 943.0, MedianThroughput: 943.1, MaxThroughput: 945.7,
			TimeToFirstByte: 0.41, TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true,
			TCPTotalRetransmissions: 2, TCPRetransmissions: 2, TCPRetransmitMethod: "tcp_info_linux",
			IntervalMetrics: []common.IntervalMetric{{Timestamp: start.Add(time.Second), Throughput: 942.0, BytesSent: 117760000, PacketsSent: 11}},
			Download:        tcpDown,
		},
		{
			Type: common.UDPTest, Direction: common.DirectionUpload, Size: common.LargeTest, Parallel: 1, RequestSize: 1400, Duration: 10.0,
			BytesSent: 125000000, BytesReceived: 124875000, PacketsSent: 89285, PacketsReceived: 89196,
			MinThroughput: 98.1, MeanThroughput: 99.9, MaxThroughput: 100.0, PacketLoss: 0.1,
			MinJitter: 0.03, MeanJitter: 0.2, MaxJitter: 1.4, PayloadCorrupted: 1,
			Download: udpDown,
		},
		{
			Type: common.QUICTest, Direction: common.DirectionUpload, Size: common.LargeTest, RequestSize: 10485760, Duration: 9.99,
			BytesSent: 1100000000, BytesReceived: 1100000000, PacketsSent: 16785, PacketsReceived: 16785,
			MinThroughput: 870.4, MeanThroughput: 880.9, MaxThroughput: 890.1,
			MinLatency: 0.4, MeanLatency: 1.1, MedianLatency: 0.9, MaxLatency: 6.5,
			MinJitter: 0.02, MeanJitter: 0.25, MaxJitter: 3.3,
			Download: quicDown,
		},
	}
}

// A default bidirectional run, as runClient assembles and reports it: the
// summary holds exactly one entry per (type, size) with the download nested,
// both legs are stamped with the server address, every table shows an Up and
// a Down column with the footer once, nothing prints a combined figure, and
// the --json output round-trips with the download legs intact.
func TestBidirectionalRunSummary(t *testing.T) {
	const addr = "192.0.2.1"
	summary := common.TestSummary{ServerAddress: addr, StartTime: time.Now(), Results: bidirResults()}
	stampResultAddresses(summary.Results[0:], addr)

	seen := map[string]int{}
	for _, r := range summary.Results {
		seen[string(r.Type)+"/"+string(r.Size)]++
		if r.Direction != common.DirectionUpload || r.Address != addr {
			t.Errorf("%s: top level = direction %q address %q, want upload/%s", r.Type, r.Direction, r.Address, addr)
		}
		if r.Download == nil || r.DownloadError != "" {
			t.Fatalf("%s: download = %v, download_error = %q; want a nested leg and no error", r.Type, r.Download, r.DownloadError)
		}
		if r.Download.Direction != common.DirectionDownload || r.Download.Address != addr || r.Download.Download != nil {
			t.Errorf("%s: download leg = direction %q address %q nested %v", r.Type, r.Download.Direction, r.Download.Address, r.Download.Download)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("(type,size) keys = %v, want tcp, udp and quic large", seen)
	}
	for key, n := range seen {
		if n != 1 {
			t.Errorf("%s has %d entries, want exactly one (the download is nested, not a second entry)", key, n)
		}
	}

	out := captureStdout(t, func() { common.PrintGroupedResults(common.GroupResultsByType(summary.Results)) })

	segments := strings.Split(out, directionsFooter)
	if len(segments) != 4 {
		t.Fatalf("footer printed %d times, want once per table (3):\n%s", len(segments)-1, out)
	}
	for i, title := range []string{"TCP TEST RESULTS", "UDP TEST RESULTS", "QUIC TEST RESULTS"} {
		seg := segments[i]
		if strings.Count(out, title) != 1 {
			t.Errorf("%q printed %d times, want 1", title, strings.Count(out, title))
		}
		if !strings.Contains(seg, title) || !strings.Contains(seg, "Large Up (") || !strings.Contains(seg, "Large Down (") {
			t.Errorf("table %d must be %q with Up and Down columns before its footer:\n%s", i, title, seg)
		}
	}

	for _, r := range summary.Results {
		up, down := r.MeanThroughput, r.Download.MeanThroughput
		for _, want := range []string{fmt.Sprintf("%.1f", up), fmt.Sprintf("%.1f", down)} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: output lacks the leg's own mean %s", r.Type, want)
			}
		}
		for _, format := range []string{"%.1f", "%.2f", "%.3f"} {
			if combined := fmt.Sprintf(format, (up+down)/2); strings.Contains(out, combined) {
				t.Errorf("%s: output contains the mean of Up and Down (%s):\n%s", r.Type, combined, out)
			}
		}
	}

	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	for _, want := range []string{`"direction": "upload"`, `"direction": "download"`, `"download": {`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("JSON lacks %s", want)
		}
	}
	if strings.Contains(string(data), "download_error") {
		t.Errorf("JSON carries download_error on a run whose downloads all succeeded")
	}
	var envelope struct {
		Results []common.TestResult `json:"results"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("unmarshal results: %v", err)
	}
	if len(envelope.Results) != len(summary.Results) {
		t.Fatalf("round trip yielded %d results, want %d", len(envelope.Results), len(summary.Results))
	}
	for i, r := range envelope.Results {
		want := summary.Results[i]
		if r.Download == nil {
			t.Fatalf("%s: download lost in the JSON round trip", r.Type)
		}
		if r.Direction != common.DirectionUpload || r.Address != addr || r.MeanThroughput != want.MeanThroughput {
			t.Errorf("%s: upload leg = %q/%q/%.2f after round trip", r.Type, r.Direction, r.Address, r.MeanThroughput)
		}
		if r.Download.Direction != common.DirectionDownload || r.Download.Address != addr || r.Download.Type != want.Type || r.Download.MeanThroughput != want.Download.MeanThroughput {
			t.Errorf("%s: download leg = %q/%q/%s/%.2f after round trip", r.Type, r.Download.Direction, r.Download.Address, r.Download.Type, r.Download.MeanThroughput)
		}
	}
}

// A dual-stack run prints each address's tables separately, and every one
// of them gets its own Up/Down pair and footer.
func TestBidirectionalTablesPerAddress(t *testing.T) {
	v4 := bidirResults()[:1]
	v6 := bidirResults()[:1]
	stampResultAddresses(v4, "192.0.2.1")
	stampResultAddresses(v6, "2001:db8::1")
	results := append(v4, v6...)

	out := captureStdout(t, func() { common.PrintGroupedResults(common.GroupResultsByType(results)) })
	if n := strings.Count(out, "TCP TEST RESULTS"); n != 2 {
		t.Errorf("TCP tables = %d, want one per address:\n%s", n, out)
	}
	if n := strings.Count(out, directionsFooter); n != 2 {
		t.Errorf("footer printed %d times, want once per table:\n%s", n, out)
	}
	if n := strings.Count(out, "Large Down ("); n != 2 {
		t.Errorf("Down columns = %d, want one per table:\n%s", n, out)
	}
	for _, label := range []string{"Server address: 192.0.2.1", "Server address: 2001:db8::1"} {
		if !strings.Contains(out, label) {
			t.Errorf("output lacks %q:\n%s", label, out)
		}
	}
}

// The address stamp reaches the nested download leg and leaves DNS and HTTP
// results, which were measured against the DNS server / URL, unaddressed.
func TestStampResultAddressesCoversBothLegs(t *testing.T) {
	results := []common.TestResult{
		{Type: common.DNSTest},
		{Type: common.HTTPTest},
		{Type: common.TCPTest, Download: &common.TestResult{Type: common.TCPTest, Direction: common.DirectionDownload}},
		{Type: common.UDPTest, DownloadError: "download did not start"},
	}
	stampResultAddresses(results, "198.51.100.7")

	if results[0].Address != "" || results[1].Address != "" {
		t.Errorf("DNS/HTTP results were stamped: %q %q", results[0].Address, results[1].Address)
	}
	if results[2].Address != "198.51.100.7" || results[2].Download.Address != "198.51.100.7" {
		t.Errorf("TCP legs = %q / %q, want both stamped", results[2].Address, results[2].Download.Address)
	}
	if results[3].Address != "198.51.100.7" || results[3].Download != nil {
		t.Errorf("failed-download result = %q / %v", results[3].Address, results[3].Download)
	}
}

// Relabelling a Fast Open run renames both legs, and a fallback run leaves
// both legs plain, so a result never mixes tcp and tcp_fastopen.
func TestLabelFastOpenResultRelabelsDownload(t *testing.T) {
	attempted := &common.TestResult{Type: common.TCPTest, FastOpenAttempted: true, Download: &common.TestResult{Type: common.TCPTest}}
	labelFastOpenResult(attempted, common.TCPFastOpenTest)
	if attempted.Type != common.TCPFastOpenTest || attempted.Download.Type != common.TCPFastOpenTest {
		t.Errorf("attempted run = %s / %s, want tcp_fastopen on both legs", attempted.Type, attempted.Download.Type)
	}

	fallback := &common.TestResult{Type: common.TCPTest, Download: &common.TestResult{Type: common.TCPTest}}
	labelFastOpenResult(fallback, common.TLSFastOpenTest)
	if fallback.Type != common.TCPTest || fallback.Download.Type != common.TCPTest {
		t.Errorf("fallback run = %s / %s, want tcp on both legs", fallback.Type, fallback.Download.Type)
	}

	oneWay := &common.TestResult{Type: common.TCPTest, FastOpenAttempted: true}
	labelFastOpenResult(oneWay, common.TCPFastOpenTest)
	if oneWay.Type != common.TCPFastOpenTest || oneWay.Download != nil {
		t.Errorf("one-way run = %s / %v", oneWay.Type, oneWay.Download)
	}
}

// Bidirectional progress labels the upload leg. One-way progress omits
// direction labels; banners name only the enabled legs.
func TestThroughputLegsAndProgressLabel(t *testing.T) {
	if got := throughputLegs(false); got != "upload + download" {
		t.Errorf("throughputLegs(false) = %q", got)
	}
	if got := throughputLegs(true); got != "upload only" {
		t.Errorf("throughputLegs(true) = %q", got)
	}

	var seen []common.TestProgress
	sink := func(p common.TestProgress) { seen = append(seen, p) }

	bidir := legProgress(false, sink)
	bidir(common.TestProgress{TestType: common.TCPTest, TestSize: common.LargeTest, Status: "running", BytesSent: 10})
	bidir(common.TestProgress{TestType: common.TCPTest, TestSize: common.LargeTest, Direction: common.DirectionDownload, Status: "running", BytesReceived: 20})
	oneWay := legProgress(true, sink)
	oneWay(common.TestProgress{TestType: common.TCPTest, TestSize: common.LargeTest, Status: "running", BytesSent: 30})

	if len(seen) != 3 {
		t.Fatalf("sink saw %d reports, want 3", len(seen))
	}
	if seen[0].Direction != common.DirectionUpload || seen[0].BytesSent != 10 {
		t.Errorf("bidirectional upload report = %+v, want Direction upload", seen[0])
	}
	if seen[1].Direction != common.DirectionDownload || seen[1].BytesReceived != 20 {
		t.Errorf("download report was altered: %+v", seen[1])
	}
	if seen[2].Direction != "" || seen[2].BytesSent != 30 {
		t.Errorf("one-way report = %+v, want no Direction", seen[2])
	}
}

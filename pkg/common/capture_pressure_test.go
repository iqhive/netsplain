package common

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// load is a 5 s leg on a 2-CPU process with every figure known; the cases
// below change one thing at a time.
func load(mut func(*CaptureLoad)) CaptureLoad {
	l := CaptureLoad{
		Window:     5 * time.Second,
		ProcessCPU: 5 * time.Second,
		CPUs:       2,
		HaveCPU:    true,

		CaptureCPU:     100 * time.Millisecond,
		HaveCaptureCPU: true,
		Received:       500000,
		HaveStats:      true,
	}
	if mut != nil {
		mut(&l)
	}
	return l
}

func TestAssessCapturePressure(t *testing.T) {
	cases := []struct {
		name     string
		side     string
		l        CaptureLoad
		flagged  bool
		cpuBound bool
		want     []string // substrings of the note
	}{
		{name: "quiet capture", side: CaptureSideClient, l: load(nil)},
		{
			name: "any drop flags", side: CaptureSideClient, flagged: true,
			l:    load(func(l *CaptureLoad) { l.Dropped = 1 }),
			want: []string{"the client's capture dropped 1 packets", "--pcap-auto=false to confirm"},
		},
		{
			name: "server drops name the server", side: CaptureSideServer, flagged: true,
			l:    load(func(l *CaptureLoad) { l.Dropped = 74553 }),
			want: []string{"the server's capture dropped 74553 packets", "--pcap-auto=false on the server"},
		},
		{
			name: "CPU-bound with a costly capture", side: CaptureSideClient, flagged: true, cpuBound: true,
			l: load(func(l *CaptureLoad) {
				l.ProcessCPU = 9800 * time.Millisecond
				l.CaptureCPU = 3 * time.Second
			}),
			want: []string{"the client was CPU-bound (98% of its CPUs)", "the capture itself using 60% of a CPU"},
		},
		{
			name: "CPU-bound with a cheap capture is not the capture's doing", side: CaptureSideClient,
			l: load(func(l *CaptureLoad) {
				l.ProcessCPU = 9800 * time.Millisecond
				l.CaptureCPU = 200 * time.Millisecond
			}),
		},
		{
			name: "costly capture on an idle process", side: CaptureSideClient,
			l: load(func(l *CaptureLoad) {
				l.ProcessCPU = 4 * time.Second
				l.CaptureCPU = 2 * time.Second
			}),
		},
		{
			name: "CPU-bound without the capture thread's time", side: CaptureSideClient,
			l: load(func(l *CaptureLoad) {
				l.ProcessCPU = 10 * time.Second
				l.CaptureCPU, l.HaveCaptureCPU = 0, false
			}),
		},
		{
			name: "short window", side: CaptureSideClient,
			l: load(func(l *CaptureLoad) { l.Window = 500 * time.Millisecond; l.Dropped = 100 }),
		},
		{
			name: "nothing known", side: CaptureSideClient,
			l: load(func(l *CaptureLoad) { l.HaveCPU, l.HaveStats, l.Dropped = false, false, 100 }),
		},
		{
			name: "drops unknown, CPU flags alone", side: CaptureSideClient, flagged: true, cpuBound: true,
			l: load(func(l *CaptureLoad) {
				l.HaveStats, l.Received = false, 0
				l.ProcessCPU = 10 * time.Second
				l.CaptureCPU = 2 * time.Second
			}),
			want: []string{"CPU-bound (100% of its CPUs)"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := AssessCapturePressure(tc.side, tc.l)
			if (p != nil) != tc.flagged {
				t.Fatalf("flagged = %v, want %v (%+v)", p != nil, tc.flagged, p)
			}
			if p == nil {
				return
			}
			if p.Side != tc.side || p.CPUBound != tc.cpuBound || p.Dropped != tc.l.Dropped {
				t.Fatalf("pressure = %+v", p)
			}
			if !strings.HasPrefix(p.Note, "Packet capture may be limiting throughput: ") {
				t.Fatalf("note = %q", p.Note)
			}
			for _, w := range tc.want {
				if !strings.Contains(p.Note, w) {
					t.Errorf("note %q lacks %q", p.Note, w)
				}
			}
		})
	}
}

// A CPU-bound process is flagged only when its capture thread also exceeds
// CaptureCPUMinShare. Exercise shares below and above that threshold.
func TestCapturePressureThresholdsSeparateMeasurements(t *testing.T) {
	bound := func(share float64) bool {
		p := AssessCapturePressure(CaptureSideClient, load(func(l *CaptureLoad) {
			l.ProcessCPU = 9700 * time.Millisecond
			l.CaptureCPU = time.Duration(share * float64(l.ProcessCPU))
		}))
		return p != nil && p.CPUBound
	}
	if bound(0.05) {
		t.Error("a headers-only capture's share flagged a CPU-bound process")
	}
	if !bound(0.13) {
		t.Error("a whole-packet capture's share did not flag a CPU-bound process")
	}
	notBound := AssessCapturePressure(CaptureSideClient, load(func(l *CaptureLoad) {
		l.ProcessCPU = 8100 * time.Millisecond
		l.CaptureCPU = 4 * time.Second
	}))
	if notBound != nil {
		t.Errorf("an 81%% busy process was flagged: %+v", notBound)
	}
}

func TestAddAndMergeCapturePressure(t *testing.T) {
	var r TestResult
	r.AddCapturePressure(nil)
	if r.CapturePressure != nil {
		t.Fatal("nil pressure was recorded")
	}
	r.AddCapturePressure(&CapturePressure{Side: CaptureSideServer, Dropped: 5, Note: "s"})
	r.AddCapturePressure(&CapturePressure{Side: CaptureSideClient, Dropped: 1, Note: "c"})
	r.AddCapturePressure(&CapturePressure{Side: CaptureSideClient, Dropped: 2, Note: "c2"})
	if len(r.CapturePressure) != 2 || r.CapturePressure[1].Dropped != 2 {
		t.Fatalf("a side's second assessment must replace its first: %+v", r.CapturePressure)
	}

	merged := MergeCapturePressure([]CapturePressure{
		{Side: CaptureSideServer, Dropped: 10, CapturePPS: 100},
		{Side: CaptureSideServer, Dropped: 30, CPUPct: 97, CPUBound: true},
		{Side: CaptureSideClient, Dropped: 1},
	})
	if len(merged) != 2 {
		t.Fatalf("merged = %+v", merged)
	}
	s := merged[0]
	if s.Side != CaptureSideServer || s.Dropped != 30 || s.CPUPct != 97 || s.CapturePPS != 100 || !s.CPUBound {
		t.Fatalf("streams share the leg: the worst figures stand, not their sum: %+v", s)
	}
	if !strings.Contains(s.Note, "dropped 30 packets") || !strings.Contains(s.Note, "CPU-bound (97%") {
		t.Fatalf("merged note = %q", s.Note)
	}
	if MergeCapturePressure(nil) != nil {
		t.Fatal("no streams, no pressure")
	}
}

// Absent capture-pressure assessments add no JSON field.
func TestCapturePressureJSON(t *testing.T) {
	b, err := json.Marshal(TestResult{Type: TCPTest})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "capture_pressure") {
		t.Fatalf("empty pressure serialised: %s", b)
	}
	r := TestResult{Type: TCPTest}
	r.AddCapturePressure(AssessCapturePressure(CaptureSideClient, load(func(l *CaptureLoad) { l.Dropped = 7 })))
	b, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		CapturePressure []map[string]any `json:"capture_pressure"`
	}
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.CapturePressure) != 1 {
		t.Fatalf("capture_pressure = %s", b)
	}
	p := back.CapturePressure[0]
	if p["side"] != "client" || p["dropped"] != float64(7) || p["note"] == "" || p["cpu_pct"] != float64(50) {
		t.Fatalf("capture_pressure fields = %v", p)
	}
}

func TestCapturePressureLinesAndNotes(t *testing.T) {
	up := TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionUpload}
	up.AddCapturePressure(&CapturePressure{Side: CaptureSideClient, Note: "Packet capture may be limiting throughput: x"})
	down := TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionDownload}
	down.AddCapturePressure(&CapturePressure{Side: CaptureSideServer, Note: "Packet capture may be limiting throughput: y"})
	up.Download = &down

	_, cols, anyDown := directionColumns(map[TestSize]TestResult{LargeTest: up})
	lines := capturePressureLines(cols, anyDown)
	want := []string{
		"! Large Up: Packet capture may be limiting throughput: x",
		"! Large Down: Packet capture may be limiting throughput: y",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines = %q", lines)
	}
	if notes := CapturePressureNotes(up); len(notes) != 2 || notes[0] != "Up: Packet capture may be limiting throughput: x" || notes[1] != "Down: Packet capture may be limiting throughput: y" {
		t.Fatalf("notes = %q", notes)
	}

	oneWay := TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionUpload}
	oneWay.AddCapturePressure(&CapturePressure{Side: CaptureSideClient, Note: "n"})
	_, cols, anyDown = directionColumns(map[TestSize]TestResult{LargeTest: oneWay})
	if lines := capturePressureLines(cols, anyDown); len(lines) != 1 || lines[0] != "! Large: n" {
		t.Fatalf("one-way lines = %q", lines)
	}
	if notes := CapturePressureNotes(oneWay); len(notes) != 1 || notes[0] != "n" {
		t.Fatalf("one-way notes = %q", notes)
	}
}

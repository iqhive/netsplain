package common

import (
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	CaptureSideClient = "client"
	CaptureSideServer = "server"
)

// CaptureCPUBoundShare is the share of the usable CPUs (process CPU time
// over wall time times GOMAXPROCS) from which a process counts as
// CPU-bound.
const CaptureCPUBoundShare = 0.90

// CaptureCPUMinShare is the share of the process's CPU time its capture
// thread must have used for a CPU-bound process to be flagged.
const CaptureCPUMinShare = 0.10

// CaptureMinWindow is the shortest leg window that is assessed: the
// samples behind CaptureLoad are a quarter of a second apart, so a shorter
// window says too little about the process's CPU.
const CaptureMinWindow = time.Second

// CaptureLoad is what a capturing process measured over one leg.
type CaptureLoad struct {
	// Window is the wall time the figures cover.
	Window time.Duration
	// ProcessCPU is the process's user and system CPU time over Window,
	// CPUs the number it may use (GOMAXPROCS). HaveCPU says they are known.
	ProcessCPU time.Duration
	CPUs       int
	HaveCPU    bool
	// CaptureCPU is the CPU time of the capture's thread (reading packets
	// from the kernel and writing them out). HaveCaptureCPU says it is known.
	CaptureCPU     time.Duration
	HaveCaptureCPU bool
	// Received and Dropped are the capture's kernel statistics over Window:
	// packets that passed its filter, and those the kernel dropped because
	// the capture's buffer was full. HaveStats says they are known.
	Received  uint64
	Dropped   uint64
	HaveStats bool
}

// String summarises l for debug logs.
func (l CaptureLoad) String() string {
	secs := l.Window.Seconds()
	if secs <= 0 {
		return "no window"
	}
	cpus := max(l.CPUs, 1)
	return fmt.Sprintf("window %.2fs, process CPU %.2fs (%.1f%% of %d CPUs, known %v), capture thread %.2fs (%.1f%% of a CPU, %.1f%% of the process, known %v), capture %d packets (%.0f/s), %d dropped (known %v)",
		secs, l.ProcessCPU.Seconds(), 100*l.ProcessCPU.Seconds()/(secs*float64(cpus)), l.CPUs, l.HaveCPU,
		l.CaptureCPU.Seconds(), 100*l.CaptureCPU.Seconds()/secs, 100*l.CaptureCPU.Seconds()/max(l.ProcessCPU.Seconds(), 1e-9), l.HaveCaptureCPU,
		l.Received, float64(l.Received)/secs, l.Dropped, l.HaveStats)
}

// CapturePressure says that a packet capture may have limited a leg's
// throughput, and why. Side is "client" or "server": whose capture.
type CapturePressure struct {
	Side string `json:"side"`
	// Dropped is the number of packets the kernel dropped from the
	// capture during the leg.
	Dropped uint64 `json:"dropped,omitempty"`
	// CPUPct is the process's CPU use over the leg as a percentage of the
	// CPUs it may use; CaptureCPUPct the capture thread's, as a percentage
	// of one CPU. CapturePPS is the packets a second the capture handled.
	CPUPct        float64 `json:"cpu_pct,omitempty"`
	CaptureCPUPct float64 `json:"capture_cpu_pct,omitempty"`
	CapturePPS    float64 `json:"capture_pps,omitempty"`
	// CPUBound is set when the CPU signal fired, not only the drops.
	CPUBound bool `json:"cpu_bound,omitempty"`
	// Note is the sentence shown under the result.
	Note string `json:"note"`
}

// AssessCapturePressure decides from l whether side's capture may have
// limited the leg (see the notes above) and returns nil when it did not or
// when l says too little.
func AssessCapturePressure(side string, l CaptureLoad) *CapturePressure {
	if l.Window < CaptureMinWindow || (!l.HaveStats && !l.HaveCPU) {
		return nil
	}
	secs := l.Window.Seconds()
	p := &CapturePressure{Side: side}
	if l.HaveStats {
		p.Dropped = l.Dropped
		p.CapturePPS = float64(l.Received) / secs
	}
	if l.HaveCaptureCPU {
		p.CaptureCPUPct = 100 * l.CaptureCPU.Seconds() / secs
	}
	if l.HaveCPU && l.CPUs > 0 {
		share := l.ProcessCPU.Seconds() / (secs * float64(l.CPUs))
		p.CPUPct = 100 * min(share, 1)
		busy := l.HaveCaptureCPU && l.ProcessCPU > 0 && l.CaptureCPU.Seconds() >= CaptureCPUMinShare*l.ProcessCPU.Seconds()
		p.CPUBound = share >= CaptureCPUBoundShare && busy
	}
	if p.Dropped == 0 && !p.CPUBound {
		return nil
	}
	p.CPUPct, p.CaptureCPUPct, p.CapturePPS = round1(p.CPUPct), round1(p.CaptureCPUPct), math.Round(p.CapturePPS)
	p.Note = capturePressureNote(p)
	return p
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// capturePressureNote words p for the console and the JSON note.
func capturePressureNote(p *CapturePressure) string {
	var why []string
	if p.Dropped > 0 {
		why = append(why, fmt.Sprintf("the %s's capture dropped %d packets (it fell behind)", p.Side, p.Dropped))
	}
	if p.CPUBound {
		s := fmt.Sprintf("the %s was CPU-bound (%.0f%% of its CPUs) while capturing", p.Side, p.CPUPct)
		if p.CaptureCPUPct > 0 {
			s += fmt.Sprintf(", the capture itself using %.0f%% of a CPU", p.CaptureCPUPct)
		}
		why = append(why, s)
	}
	off := "--pcap-auto=false"
	if p.Side == CaptureSideServer {
		off += " on the server"
	}
	return fmt.Sprintf("Packet capture may be limiting throughput: %s; rerun with %s to confirm", strings.Join(why, "; "), off)
}

// AddCapturePressure records p on r, replacing an earlier assessment of the
// same side. A nil p does nothing.
func (r *TestResult) AddCapturePressure(p *CapturePressure) {
	if r == nil || p == nil {
		return
	}
	for i := range r.CapturePressure {
		if r.CapturePressure[i].Side == p.Side {
			r.CapturePressure[i] = *p
			return
		}
	}
	r.CapturePressure = append(r.CapturePressure, *p)
}

// MergeCapturePressure folds the per-stream assessments of one side into
// one for an aggregate result: the streams share the leg's window, so the
// worst figures stand for all of them rather than their sum.
func MergeCapturePressure(ps []CapturePressure) []CapturePressure {
	var out []CapturePressure
	for _, p := range ps {
		found := false
		for i := range out {
			if out[i].Side != p.Side {
				continue
			}
			found = true
			o := &out[i]
			o.Dropped = max(o.Dropped, p.Dropped)
			o.CPUPct = max(o.CPUPct, p.CPUPct)
			o.CaptureCPUPct = max(o.CaptureCPUPct, p.CaptureCPUPct)
			o.CapturePPS = max(o.CapturePPS, p.CapturePPS)
			o.CPUBound = o.CPUBound || p.CPUBound
			o.Note = capturePressureNote(o)
		}
		if !found {
			out = append(out, p)
		}
	}
	return out
}

// CapturePressureNotes are the capture warnings of a throughput result's
// legs, each prefixed with its leg when the download leg was measured
// ("Down: Packet capture may be limiting throughput: ..."), for one-line
// result views such as the TUI's.
func CapturePressureNotes(r TestResult) []string {
	var notes []string
	prefix := ""
	if r.Download != nil {
		prefix = "Up: "
	}
	for _, p := range r.CapturePressure {
		notes = append(notes, prefix+p.Note)
	}
	if r.Download != nil {
		for _, p := range r.Download.CapturePressure {
			notes = append(notes, "Down: "+p.Note)
		}
	}
	return notes
}

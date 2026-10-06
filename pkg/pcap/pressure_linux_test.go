//go:build linux && cgo

package pcap

import (
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// CaptureLoad answers from the samples inside the window and takes the
// counters' deltas, across a 32-bit wrap of libpcap's counters.
func TestPressureMonitorWindow(t *testing.T) {
	m := &pressureMonitor{}
	t0 := time.Unix(1_700_000_000, 0)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	for i := 0; i <= 12; i++ {
		ms := i * 250
		m.add(pressureSample{
			at:      at(ms),
			procCPU: time.Duration(ms) * time.Millisecond * 2,
			capCPU:  time.Duration(ms) * time.Millisecond / 10,
			recv:    uint32(0xffff_ff00) + uint32(i*1000),
			drop:    uint32(i * i),
			cpuOK:   true, capCPUOK: true, statsOK: true,
		})
	}
	lc := &LiveCapture{pressure: m}

	l, ok := lc.CaptureLoad(at(100), at(2900))
	if !ok {
		t.Fatal("no load for a window with samples")
	}
	if l.Window != 2500*time.Millisecond || l.ProcessCPU != 5*time.Second || l.CaptureCPU != 250*time.Millisecond {
		t.Fatalf("load = %+v", l)
	}
	if !l.HaveCPU || !l.HaveCaptureCPU || !l.HaveStats || l.CPUs != runtime.GOMAXPROCS(0) {
		t.Fatalf("known flags = %+v", l)
	}
	if l.Received != 10000 || l.Dropped != 11*11-1 {
		t.Fatalf("counters: received %d dropped %d, want 10000 and %d", l.Received, l.Dropped, 11*11-1)
	}

	if _, ok := lc.CaptureLoad(at(5000), at(6000)); ok {
		t.Error("a window after the last sample has no load")
	}
	if _, ok := lc.CaptureLoad(at(1010), at(1240)); ok {
		t.Error("a window holding no sample has no load")
	}
	if _, ok := (&LiveCapture{}).CaptureLoad(at(0), at(3000)); ok {
		t.Error("a capture that never started has no load")
	}

	m2 := &pressureMonitor{}
	m2.add(pressureSample{at: at(0), statsOK: true})
	m2.add(pressureSample{at: at(2000), statsOK: true, drop: 3})
	l, ok = (&LiveCapture{pressure: m2}).CaptureLoad(at(0), at(2000))
	if !ok || l.HaveCPU || l.HaveCaptureCPU || !l.HaveStats || l.Dropped != 3 {
		t.Fatalf("partial samples: ok=%v load=%+v", ok, l)
	}
}

// The ring keeps the newest pressureSamples samples in order.
func TestPressureMonitorRing(t *testing.T) {
	m := &pressureMonitor{}
	t0 := time.Unix(1_700_000_000, 0)
	for i := 0; i < pressureSamples+10; i++ {
		m.add(pressureSample{at: t0.Add(time.Duration(i) * time.Second)})
	}
	if len(m.samples) != pressureSamples {
		t.Fatalf("ring holds %d samples", len(m.samples))
	}
	a, b, ok := m.window(t0, t0.Add(time.Duration(pressureSamples+20)*time.Second))
	if !ok || a.at != t0.Add(10*time.Second) || b.at != t0.Add(time.Duration(pressureSamples+9)*time.Second) {
		t.Fatalf("oldest %v newest %v ok %v", a.at.Sub(t0), b.at.Sub(t0), ok)
	}
}

func TestStatThreadCPU(t *testing.T) {
	line := []byte("4242 (net splain) S 1 2 3 0 -1 4194560 100 0 0 0 150 25 0 0 20 0 1 0 100 0 0")
	got, ok := statThreadCPU(line)
	if !ok || got != 1750*time.Millisecond {
		t.Fatalf("statThreadCPU = %v, %v; want 1.75s", got, ok)
	}
	if _, ok := statThreadCPU([]byte("garbage")); ok {
		t.Fatal("parsed a line without a command name")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tid := syscall.Gettid()
	before, ok := threadCPU(tid)
	if !ok {
		if _, err := os.Stat("/proc/self/task"); err != nil {
			t.Skip("no /proc")
		}
		t.Fatal("threadCPU failed for this thread")
	}
	deadline := time.Now().Add(30 * time.Millisecond)
	for time.Now().Before(deadline) {
	}
	after, _ := threadCPU(tid)
	if after <= before {
		t.Fatalf("thread CPU did not grow: %v then %v", before, after)
	}
}

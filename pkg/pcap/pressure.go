//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"runtime"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

const (
	pressureSampleInterval = 250 * time.Millisecond
	pressureSamples        = 4096
)

type pressureSample struct {
	at      time.Time
	procCPU time.Duration
	capCPU  time.Duration
	// recv and drop are libpcap's cumulative counters (mod 2^32).
	recv, drop uint32
	cpuOK      bool
	capCPUOK   bool
	statsOK    bool
}

type pressureMonitor struct {
	mu      sync.Mutex
	samples []pressureSample // ring, oldest at next once full
	next    int
	full    bool
	quit    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func startPressureMonitor(sample func() pressureSample) *pressureMonitor {
	m := &pressureMonitor{
		samples: make([]pressureSample, 0, 64),
		quit:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	m.add(sample())
	go func() {
		defer close(m.done)
		t := time.NewTicker(pressureSampleInterval)
		defer t.Stop()
		for {
			select {
			case <-m.quit:
				return
			case <-t.C:
				m.add(sample())
			}
		}
	}()
	return m
}

// stop ends the sampling; the samples stay readable. Nil-safe.
func (m *pressureMonitor) stop() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		close(m.quit)
		<-m.done
	})
}

func (m *pressureMonitor) add(s pressureSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.full && len(m.samples) < pressureSamples {
		m.samples = append(m.samples, s)
		return
	}
	m.full = true
	m.samples[m.next] = s
	m.next = (m.next + 1) % len(m.samples)
}

// window returns the first sample at or after from and the last at or
// before to. Taking the samples inside the window rather than around it
// keeps a neighbouring leg's drops out of this one's count.
func (m *pressureMonitor) window(from, to time.Time) (a, b pressureSample, ok bool) {
	if m == nil {
		return a, b, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.samples)
	var haveA, haveB bool
	for i := 0; i < n; i++ {
		s := m.samples[(m.next+i)%n]
		if !haveA && !s.at.Before(from) {
			a, haveA = s, true
		}
		if !s.at.After(to) {
			b, haveB = s, true
		}
	}
	return a, b, haveA && haveB && b.at.After(a.at)
}

// CaptureLoad reports what the capture and its process did between from and
// to (see common.CaptureLoad); ok is false when the window holds fewer than
// two samples, for example a capture that was not running then.
func (lc *LiveCapture) CaptureLoad(from, to time.Time) (common.CaptureLoad, bool) {
	a, b, ok := lc.pressure.window(from, to)
	if !ok {
		return common.CaptureLoad{}, false
	}
	l := common.CaptureLoad{Window: b.at.Sub(a.at), CPUs: runtime.GOMAXPROCS(0)}
	if a.cpuOK && b.cpuOK {
		l.ProcessCPU, l.HaveCPU = b.procCPU-a.procCPU, true
	}
	if a.capCPUOK && b.capCPUOK {
		l.CaptureCPU, l.HaveCaptureCPU = b.capCPU-a.capCPU, true
	}
	if a.statsOK && b.statsOK {
		l.Received, l.Dropped, l.HaveStats = uint64(b.recv-a.recv), uint64(b.drop-a.drop), true
	}
	return l, true
}

// pressureSample takes one sample of the running capture.
func (lc *LiveCapture) pressureSample() pressureSample {
	s := pressureSample{at: time.Now()}
	s.procCPU, s.cpuOK = processCPU()
	if tid := lc.loopTID.Load(); tid != 0 {
		s.capCPU, s.capCPUOK = threadCPU(tid)
	}
	s.recv, s.drop, s.statsOK = lc.kernelStats()
	return s
}

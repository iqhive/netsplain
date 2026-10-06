//go:build linux && cgo

package pcap

import (
	"bytes"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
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

	recv, drop uint32
	cpuOK      bool
	capCPUOK   bool
	statsOK    bool
}

type pressureMonitor struct {
	mu      sync.Mutex
	samples []pressureSample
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

func (lc *LiveCapture) pressureSample() pressureSample {
	s := pressureSample{at: time.Now()}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		s.procCPU = time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
		s.cpuOK = true
	}
	if tid := lc.loopTID.Load(); tid != 0 {
		s.capCPU, s.capCPUOK = threadCPU(int(tid))
	}
	s.recv, s.drop, s.statsOK = lc.kernelStats()
	return s
}

func threadCPU(tid int) (time.Duration, bool) {
	dir := "/proc/self/task/" + strconv.Itoa(tid) + "/"
	if b, err := os.ReadFile(dir + "schedstat"); err == nil {
		if f := bytes.Fields(b); len(f) > 0 {
			if ns, err := strconv.ParseInt(string(f[0]), 10, 64); err == nil {
				return time.Duration(ns), true
			}
		}
	}
	b, err := os.ReadFile(dir + "stat")
	if err != nil {
		return 0, false
	}
	return statThreadCPU(b)
}

func statThreadCPU(b []byte) (time.Duration, bool) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, false
	}
	f := bytes.Fields(b[i+1:])

	if len(f) < 13 {
		return 0, false
	}
	ut, err1 := strconv.ParseInt(string(f[11]), 10, 64)
	st, err2 := strconv.ParseInt(string(f[12]), 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return time.Duration(ut+st) * 10 * time.Millisecond, true
}

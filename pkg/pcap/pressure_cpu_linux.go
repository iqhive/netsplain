//go:build linux && cgo

package pcap

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
	"time"
)

// captureThreadID names the calling OS thread for threadCPU: its kernel
// thread ID.
func captureThreadID() int32 { return int32(syscall.Gettid()) }

// processCPU is the process's user and system CPU time (getrusage).
func processCPU() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}

// threadCPU is the CPU time of thread tid of this process: schedstat's
// nanosecond run time, or utime+stime from stat (USER_HZ ticks, 100 a
// second on Linux) where the kernel has no schedstat.
func threadCPU(tid int32) (time.Duration, bool) {
	dir := "/proc/self/task/" + strconv.Itoa(int(tid)) + "/"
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

// statThreadCPU parses utime and stime (fields 14 and 15) from a
// /proc/<pid>/task/<tid>/stat line. The command name (field 2) is in
// parentheses and may hold spaces, so fields are counted after its last ')'.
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

// releaseCaptureThread has nothing to release: a thread ID holds nothing.
func releaseCaptureThread(int32) {}

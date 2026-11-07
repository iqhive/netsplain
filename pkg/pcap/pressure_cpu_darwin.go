//go:build darwin && cgo

package pcap

/*
#include <mach/mach.h>

// netsplain_thread_cpu returns the user plus system time of thread t in
// nanoseconds, or -1 when the kernel will not say.
static long long netsplain_thread_cpu(mach_port_t t) {
	thread_basic_info_data_t info;
	mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
	if (thread_info(t, THREAD_BASIC_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS) {
		return -1;
	}
	return ((long long)info.user_time.seconds + info.system_time.seconds) * 1000000000LL +
	       ((long long)info.user_time.microseconds + info.system_time.microseconds) * 1000LL;
}

static void netsplain_thread_release(mach_port_t t) {
	mach_port_deallocate(mach_task_self(), t);
}
*/
import "C"

import (
	"syscall"
	"time"
)

// captureThreadID names the calling OS thread for threadCPU: its Mach
// thread port. mach_thread_self adds a reference to the port, which
// releaseCaptureThread gives back.
func captureThreadID() int32 { return int32(C.mach_thread_self()) }

// releaseCaptureThread drops the reference captureThreadID took.
func releaseCaptureThread(id int32) { C.netsplain_thread_release(C.mach_port_t(id)) }

// processCPU is the process's user and system CPU time (getrusage).
func processCPU() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}

// threadCPU is the CPU time of the thread whose Mach port captureThreadID
// returned (thread_info, microsecond resolution).
func threadCPU(id int32) (time.Duration, bool) {
	ns := C.netsplain_thread_cpu(C.mach_port_t(id))
	if ns < 0 {
		return 0, false
	}
	return time.Duration(ns), true
}

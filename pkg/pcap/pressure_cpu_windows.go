//go:build windows && (386 || amd64)

package pcap

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// procGetThreadTimes is kernel32's GetThreadTimes, which x/sys/windows
// does not wrap.
var procGetThreadTimes = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetThreadTimes")

// captureThreadID names the calling OS thread for threadCPU: its thread
// ID.
func captureThreadID() int32 { return int32(windows.GetCurrentThreadId()) }

// releaseCaptureThread has nothing to release: a thread ID holds nothing.
func releaseCaptureThread(int32) {}

// processCPU is the process's kernel and user CPU time (GetProcessTimes).
func processCPU() (time.Duration, bool) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &created, &exited, &kernel, &user); err != nil {
		return 0, false
	}
	return filetimeDuration(kernel) + filetimeDuration(user), true
}

// threadCPU is the CPU time of thread tid of this process
// (GetThreadTimes, 100 ns units, advancing at the scheduler tick).
func threadCPU(tid int32) (time.Duration, bool) {
	h, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, uint32(tid))
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	r, _, _ := procGetThreadTimes.Call(uintptr(h), uintptr(unsafe.Pointer(&created)), uintptr(unsafe.Pointer(&exited)),
		uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return 0, false
	}
	return filetimeDuration(kernel) + filetimeDuration(user), true
}

// filetimeDuration converts a FILETIME interval (100 ns units) to a
// duration.
func filetimeDuration(f windows.Filetime) time.Duration {
	return time.Duration(uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)) * 100
}

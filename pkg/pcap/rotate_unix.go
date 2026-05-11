//go:build unix

package pcap

import (
	"errors"
	"os"
	"syscall"
)

// ownedByCurrentUser reports whether info belongs to this process's user:
// the ring adopts and deletes only its own user's captures, never another
// user's file in a shared temp directory.
func ownedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Getuid()
}

// processAlive reports whether pid runs (signal 0 probes without
// signalling); known is false when that cannot be told.
func processAlive(pid int) (alive, known bool) {
	if pid <= 0 {
		return false, false
	}
	err := syscall.Kill(pid, 0)
	switch {
	case err == nil, errors.Is(err, syscall.EPERM):
		return true, true
	case errors.Is(err, syscall.ESRCH):
		return false, true
	}
	return false, false
}

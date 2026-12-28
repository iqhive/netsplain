//go:build !unix

package pcap

import (
	"errors"
	"os"
	"syscall"
)

// ownedByCurrentUser cannot read a file owner portably here; the temp
// directory is per user on these platforms, so every file counts as ours.
func ownedByCurrentUser(os.FileInfo) bool { return true }

// processAlive cannot probe a process here.
func processAlive(int) (alive, known bool) { return false, false }

// isDiskFull reports whether a write failed for lack of room, on the volume or in a
// quota.
func isDiskFull(err error) bool {
	const errorHandleDiskFull, errorDiskFull, errorDiskQuotaExceeded = syscall.Errno(39), syscall.Errno(112), syscall.Errno(1295)
	return errors.Is(err, errorHandleDiskFull) || errors.Is(err, errorDiskFull) || errors.Is(err, errorDiskQuotaExceeded)
}

// hold has nothing to do here: an open file is held until this process closes
// it or ends, however it ends.
func hold(*os.File) bool { return true }

// fileIsHeld reports whether a process has the file open; known is false when
// there is none. Windows refuses to rename an open file, also to the name that
// it has, and otherwise that changes nothing. Until an index says that its
// capture has ended, only the file does.
func fileIsHeld(path string) (held, known bool) {
	err := os.Rename(path, path)
	if os.IsNotExist(err) {
		return false, false
	}
	return err != nil, true
}

// removeAndEmpty deletes a file. Local file systems show its room at once here.
func removeAndEmpty(path string) error { return os.Remove(path) }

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

// isDiskFull reports whether a write failed for lack of room.
func isDiskFull(err error) bool {
	const errorHandleDiskFull, errorDiskFull = syscall.Errno(39), syscall.Errno(112)
	return errors.Is(err, errorHandleDiskFull) || errors.Is(err, errorDiskFull)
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

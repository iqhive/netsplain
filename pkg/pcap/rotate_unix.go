//go:build unix

package pcap

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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

// isDiskFull reports whether a write failed for lack of room.
func isDiskFull(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
}

// hold locks a file until this process closes it or ends, however it ends. It
// reports false on a file system without locks. Another run that asks at that
// moment whether the file is held (see fileIsHeld) can be in the way briefly.
func hold(f *os.File) bool {
	for range 10 {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err == nil
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

// fileIsHeld reports whether a process holds the file; known is false when
// there is none or the file system does not say. In a shared directory another
// user can have put something else there, a named pipe for example.
func fileIsHeld(path string) (held, known bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || !ownedByCurrentUser(info) {
		return false, false
	}
	err = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, true
	}
	return false, err == nil
}

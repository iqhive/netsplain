//go:build unix

package pcap

import (
	"errors"
	"os"
	"runtime"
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

// isDiskFull reports whether a write failed for lack of room, on the volume or in a
// quota.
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

// openOwn opens a regular file of this process's user. In a shared directory
// another user can have put something else there, a named pipe for example.
func openOwn(path string, flag int) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flag|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || !ownedByCurrentUser(info)) {
		err = os.ErrPermission
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// fileIsHeld reports whether a process holds the file; known is false when
// there is none or the file system does not say.
func fileIsHeld(path string) (held, known bool) {
	f, _, err := openOwn(path, os.O_RDONLY)
	if err != nil {
		return false, false
	}
	defer f.Close()
	err = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, true
	}
	return false, err == nil
}

// hasOtherName reports whether a file has a second name. Somebody may have linked it
// to keep it, and it takes its room until that name goes too.
func hasOtherName(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && isLinked(info)
}

func isLinked(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}

// removeAndEmpty deletes a file, and then empties it, where the volume does not show
// the room of deleted files at once. While another program has the file open only
// this gives its room back. ZFS shows it when it next writes out what has changed,
// up to five seconds later, but does so at once when it is asked where the data of a
// changed file is. A file that cannot be deleted keeps what is in it, and so does one
// with another name.
func removeAndEmpty(path string) error {
	f, info, err := openOwn(path, os.O_RDWR)
	if err != nil {
		return os.Remove(path)
	}
	defer f.Close()
	if err := os.Remove(path); err != nil {
		f.Close()
		return os.Remove(path) // a network drive can refuse while it is open
	}
	if isLinked(info) {
		return nil
	}
	seekData := 3 // lseek's SEEK_DATA, which a system without it refuses
	if runtime.GOOS == "darwin" {
		seekData = 4
	}
	_ = f.Truncate(1) // a full ZFS does this and says that it has no room for it
	_, _ = unix.Seek(int(f.Fd()), 0, seekData)
	return nil
}

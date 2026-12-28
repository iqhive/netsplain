package pcap

import (
	"os"

	"golang.org/x/sys/unix"
)

// volumeRoom returns how much of the volume of dir is free, and what this user can
// have: some file systems keep a part for root, and some have a limit to the number
// of files. known is false when the system does not say.
func volumeRoom(dir string) (free int64, usable share, known bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, share{}, false
	}
	unit := int64(st.Frsize)
	if unit == 0 {
		unit = int64(st.Bsize)
	}
	usable = share{int64(st.Bavail) * unit, anyFiles}
	if st.Files > 0 {
		usable[inFiles] = int64(min(st.Ffree, uint64(anyFiles)))
	}
	return int64(st.Bfree) * unit, usable, true
}

// isRemote reports whether an open file is on a network drive.
func isRemote(f *os.File) (remote bool) {
	conn, err := f.SyscallConn() // unlike Fd this leaves a pipe as it is
	if err != nil {
		return false
	}
	_ = conn.Control(func(fd uintptr) {
		var st unix.Statfs_t
		remote = unix.Fstatfs(int(fd), &st) == nil && isRemoteType(uint32(st.Type))
	})
	return remote
}

// isRemoteType reports whether a type of file system takes writes before the server
// has them.
func isRemoteType(kind uint32) bool {
	switch kind {
	case unix.NFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.SMB2_SUPER_MAGIC:
		return true
	}
	return false
}

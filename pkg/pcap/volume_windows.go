package pcap

import (
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// volumeRoom returns how much of the volume of dir is free, and what this user can
// have: there can be a quota. known is false when the system does not say. For a
// network path it wants a separator at the end.
func volumeRoom(dir string) (free int64, usable share, known bool) {
	name, err := windows.UTF16PtrFromString(strings.TrimRight(dir, `\/`) + `\`)
	if err != nil {
		return 0, share{}, false
	}
	var ours, all uint64
	if err := windows.GetDiskFreeSpaceEx(name, &ours, nil, &all); err != nil {
		return 0, share{}, false
	}
	return int64(min(all, math.MaxInt64)), share{int64(min(ours, math.MaxInt64)), anyFiles}, true
}

// isRemote reports whether an open file is on a network drive.
func isRemote(f *os.File) bool {
	path, err := filepath.Abs(f.Name())
	if err != nil {
		return false
	}
	// There can be links in it. The path that they lead to is asked for as it was
	// opened: the normalised one needs access to every directory in it.
	const asOpened = 8 // FILE_NAME_OPENED
	name := make([]uint16, windows.MAX_LONG_PATH)
	if n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &name[0], uint32(len(name)), asOpened); err == nil && int(n) < len(name) {
		path = windows.UTF16ToString(name[:n])
	}
	if strings.HasPrefix(path, `\\?\UNC\`) {
		return true
	}
	root, err := windows.UTF16PtrFromString(filepath.VolumeName(path) + `\`)
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_REMOTE
}

// hasOtherName reports whether a file has a second name. Somebody may have linked it
// to keep it, and it takes its room until that name goes too.
func hasOtherName(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil && info.NumberOfLinks > 1
}

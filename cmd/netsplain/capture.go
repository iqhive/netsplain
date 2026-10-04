package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
)

// autoCaptureKeep bounds the number of automatic capture files for each address family.
const autoCaptureKeep = 3

// pcapHeaderOnlySize is the size of a capture file holding only the pcap
// global header (pkg/pcap writes it when a capture starts): such a file
// recorded no packet.
const pcapHeaderOnlySize = 24

// autoCapturePath creates the automatic capture file in the temp directory;
// see autoCapturePathIn.
func autoCapturePath(prefix string) string {
	return autoCapturePathIn(os.TempDir(), prefix)
}

// autoCapturePathIn reserves a private file after pruning captures of the same kind.
func autoCapturePathIn(dir, prefix string) string {
	pruneAutoCaptures(dir, prefix, autoCaptureKeep-1)
	f, err := os.CreateTemp(dir, prefix+"*.pcap")
	if err != nil {
		iqlog.Debugf("automatic capture disabled: %v", err)
		return ""
	}
	name := f.Name()
	_ = f.Close()
	return name
}

// pruneAutoCaptures removes all but the newest keep files in dir named
// prefix*.pcap. Only regular files are considered (a symlink planted under
// the name is left alone) and failures are ignored: another user's capture
// in a sticky temp directory cannot be removed, and need not be. A capture
// another run is still writing is among the newest unless keep newer ones
// were started since.
func pruneAutoCaptures(dir, prefix string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type capture struct {
		path string
		mod  time.Time
	}
	var found []capture
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".pcap") || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		found = append(found, capture{filepath.Join(dir, name), info.ModTime()})
	}
	if len(found) <= keep {
		return
	}
	sort.Slice(found, func(i, j int) bool { return found[i].mod.After(found[j].mod) })
	if keep < 0 {
		keep = 0
	}
	for _, c := range found[keep:] {
		if err := os.Remove(c.path); err == nil {
			iqlog.Debugf("Removed old automatic capture %s", c.path)
		}
	}
}

// discardFailedCapture removes an automatic capture file whose capture did
// not start (the usual unprivileged case). An explicit --pcap file is left
// as it was.
func discardFailedCapture(path string, auto bool) {
	if auto && path != "" {
		_ = os.Remove(path)
	}
}

// finishCapture decides what happens to a capture file once its capture has
// stopped. An automatic capture that recorded no packet is removed and ""
// returned. Otherwise the path is returned so the caller can tell the user
// where the capture is (an explicit --pcap file always is: the user named it).
func finishCapture(path string, auto bool) string {
	if path == "" {
		return ""
	}
	if !auto {
		return path
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if info.Size() <= pcapHeaderOnlySize {
		_ = os.Remove(path)
		return ""
	}
	return path
}

// describeSavedCapture is the line that tells the user where a capture file
// is: an automatic one also says how to keep or avoid it, since the user did
// not ask for it.
func describeSavedCapture(what, path string, auto bool) string {
	size := ""
	if info, err := os.Stat(path); err == nil {
		size = fmt.Sprintf(" (%.1f MB)", float64(info.Size())/(1024*1024))
	}
	if !auto {
		return fmt.Sprintf("%s saved to %s%s", what, path, size)
	}
	return fmt.Sprintf("%s (automatic) saved to %s%s; only the newest %d automatic captures are kept, --pcap FILE keeps one, --pcap-auto=false turns them off",
		what, path, size, autoCaptureKeep)
}

// logCaptureFailure reports a capture that could not start: an error when
// the user asked for one with --pcap, a debug line for the automatic
// capture, which is expected to be unavailable without privileges.
func logCaptureFailure(auto bool, err error) {
	if auto {
		iqlog.Debugf("Automatic PCAP capture skipped: %v", err)
		return
	}
	iqlog.Errorf("Failed to start PCAP capture: %v", err)
}

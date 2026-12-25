//go:build unix

package pcap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Without a lock file, the number of a process that does not exist says that its
// capture has ended.
func TestRingAdoptsSetsOfDeadProcesses(t *testing.T) {
	const set, nobody = "netsplain_server_20250101T000000Z-1", 1 << 30
	for pid, want := range map[int]int{os.Getpid(): 0, nobody: 1} {
		dir := t.TempDir()
		writeAgedFile(t, filepath.Join(dir, set+"_000001.pcap"), 100, 0)
		if _, err := writeIndexFile(filepath.Join(dir, set+indexSuffix), RingIndex{Version: 1, Set: set, PID: pid}); err != nil {
			t.Fatal(err)
		}
		pc := startRing(t, dir, RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: 1 << 20})
		if got := pc.RingSummary().Earlier; got != want {
			t.Errorf("%d segments of process %d are adopted, want %d", got, pid, want)
		}
		if err := pc.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

// Where a clean-up has deleted the index, another user can put a link in its
// place. The file that it leads to keeps its time.
func TestRingDoesNotFollowALinkToGiveTheTime(t *testing.T) {
	target := filepath.Join(t.TempDir(), "target")
	writeAgedFile(t, target, 1, time.Hour)
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1500, BudgetBytes: 1 << 20})
	pc.ring.stopMaintenance(true) // it is done here instead
	if err := os.Remove(pc.ring.indexPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, pc.ring.indexPath); err != nil {
		t.Fatal(err)
	}
	pc.ring.showAlive(false)
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the file has a time of %v, want %v as before", after.ModTime(), before.ModTime())
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// In a shared directory another user can put anything where the lock file of an
// earlier version's capture would be. The capture starts all the same, and goes
// by the index.
func TestRingIsNotFooledByALock(t *testing.T) {
	const set = "netsplain_server_20250101T000000Z-1"
	for what, plant := range map[string]func(path string) error{
		"a named pipe": func(path string) error { return unix.Mkfifo(path, 0o644) },
		"a directory":  func(path string) error { return os.Mkdir(path, 0o755) },
		"a symlink": func(path string) error {
			target := path + ".target"
			if err := os.WriteFile(target, nil, 0o644); err != nil {
				return err
			}
			return os.Symlink(target, path)
		},
	} {
		t.Run(what, func(t *testing.T) {
			dir := t.TempDir()
			lock := filepath.Join(dir, set+lockSuffix)
			if err := plant(lock); err != nil {
				t.Skip(err)
			}
			// This process runs, and the index is new.
			if _, err := writeIndexFile(filepath.Join(dir, set+indexSuffix), RingIndex{Version: 1, Set: set, PID: os.Getpid()}); err != nil {
				t.Fatal(err)
			}
			writeAgedFile(t, filepath.Join(dir, set+"_000001.pcap"), 100, 0)
			started := make(chan *PacketCapture)
			go func() {
				started <- startRing(t, dir, RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: 1 << 20})
			}()
			select {
			case pc := <-started:
				if got := pc.RingSummary().Earlier; got != 0 {
					t.Errorf("%d segments adopted of a capture that is running", got)
				}
				if err := pc.Stop(); err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the capture does not start")
			}
			if _, err := os.Lstat(lock); err != nil {
				t.Errorf("what was there is gone: %v", err)
			}
		})
	}
}

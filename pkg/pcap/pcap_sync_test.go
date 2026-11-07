//go:build !windows

package pcap

import (
	"path/filepath"
	"testing"
	"time"
)

// Sync puts a running rotating capture's packets on disk and names its
// segments, the open one included, so they can be read before Stop; the
// files are complete pcaps holding every packet captured so far, in order.
func TestSyncRotatingCapture(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1 << 10, BudgetBytes: 1 << 20})
	defer func() { _ = pc.Stop() }()

	var want []uint32
	check := func(minFiles int) {
		t.Helper()
		paths, err := pc.Sync()
		if err != nil {
			t.Fatalf("Sync: %v", err)
		}
		if len(paths) < minFiles {
			t.Fatalf("Sync returned %d paths, want at least %d", len(paths), minFiles)
		}
		var got []uint32
		for _, p := range paths {
			if filepath.Dir(p) != dir {
				t.Fatalf("path %s outside the capture directory", p)
			}
			ids, _ := readPcap(t, p)
			if len(ids) == 0 {
				t.Errorf("%s holds no packet", p)
			}
			got = append(got, ids...)
		}
		if len(got) != len(want) {
			t.Fatalf("segments hold %d packets, want %d", len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("packet %d is %d, want %d", i, got[i], want[i])
			}
		}
	}

	for i := 0; i < 12; i++ {
		capture(t, pc, uint32(i), 300, testEpoch.Add(time.Duration(i)*time.Millisecond))
		want = append(want, uint32(i))
	}
	check(2)

	for i := 12; i < 15; i++ {
		capture(t, pc, uint32(i), 300, testEpoch.Add(time.Duration(i)*time.Millisecond))
		want = append(want, uint32(i))
	}
	check(3)
}

// A single-file capture syncs to its output file; a stopped capture has
// nothing to sync.
func TestSyncSingleFileCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.pcap")
	pc, err := NewPacketCapture(CaptureConfig{OutputFile: path, RingBufferSize: 16, MaxFileSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		capture(t, pc, uint32(i), 100, testEpoch.Add(time.Duration(i)*time.Millisecond))
	}
	paths, err := pc.Sync()
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(paths) != 1 || paths[0] != path {
		t.Fatalf("Sync = %v, want [%s]", paths, path)
	}
	if ids, _ := readPcap(t, path); len(ids) != 5 {
		t.Fatalf("file holds %d packets after Sync, want 5", len(ids))
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if paths, err := pc.Sync(); paths != nil || err != nil {
		t.Fatalf("Sync after Stop = %v, %v; want nil, nil", paths, err)
	}
}

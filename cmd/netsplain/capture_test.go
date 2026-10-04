package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func writeAged(t *testing.T, path string, size int, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func TestAutoCapturePathPrunesOldCapturesOfItsKind(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		writeAged(t, filepath.Join(dir, "netsplain_server_old"+string(rune('a'+i))+".pcap"), 100, time.Duration(i+1)*time.Hour)
	}
	writeAged(t, filepath.Join(dir, "netsplain_client_ipv4_x.pcap"), 100, 10*time.Hour)
	writeAged(t, filepath.Join(dir, "netsplain_server_notes.txt"), 10, 10*time.Hour)
	writeAged(t, filepath.Join(dir, "user.pcap"), 10, 10*time.Hour)
	// Symlinks may need privileges (Windows); the check is skipped then.
	linked := os.Symlink(filepath.Join(dir, "user.pcap"), filepath.Join(dir, "netsplain_server_link.pcap")) == nil

	path := autoCapturePathIn(dir, "netsplain_server_")
	if path == "" {
		t.Fatal("autoCapturePathIn returned no path")
	}
	if !strings.HasPrefix(filepath.Base(path), "netsplain_server_") || filepath.Ext(path) != ".pcap" {
		t.Fatalf("unexpected capture name %q", path)
	}

	want := []string{
		"netsplain_client_ipv4_x.pcap",
		"netsplain_server_notes.txt",
		// The two newest old captures plus the new one.
		"netsplain_server_olda.pcap",
		"netsplain_server_oldb.pcap",
		filepath.Base(path),
		"user.pcap",
	}
	if linked {
		want = append(want, "netsplain_server_link.pcap")
	}
	sort.Strings(want)
	if got := listDir(t, dir); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("after pruning:\n got %v\nwant %v", got, want)
	}
}

// An unprivileged run cannot start the capture; the file created for it
// must not be left behind. A --pcap file is the user's and stays.
func TestDiscardFailedCapture(t *testing.T) {
	dir := t.TempDir()
	auto := autoCapturePathIn(dir, "netsplain_client_ipv4_")
	explicit := filepath.Join(dir, "mine.pcap")
	writeAged(t, explicit, 0, 0)

	discardFailedCapture(auto, true)
	discardFailedCapture(explicit, false)
	discardFailedCapture("", true)

	if got := listDir(t, dir); len(got) != 1 || got[0] != "mine.pcap" {
		t.Fatalf("files left: %v, want only mine.pcap", got)
	}
}

// A capture that recorded nothing (header only) is removed when automatic;
// one with packets is kept and named, and an explicit file is always kept.
func TestFinishCapture(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "netsplain_client_ipv4_empty.pcap")
	full := filepath.Join(dir, "netsplain_client_ipv4_full.pcap")
	explicitEmpty := filepath.Join(dir, "mine.pcap")
	writeAged(t, empty, pcapHeaderOnlySize, 0)
	writeAged(t, full, pcapHeaderOnlySize+80, 0)
	writeAged(t, explicitEmpty, pcapHeaderOnlySize, 0)

	if got := finishCapture(empty, true); got != "" {
		t.Errorf("finishCapture(empty auto) = %q, want removed", got)
	}
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Errorf("empty automatic capture still exists (err %v)", err)
	}
	if got := finishCapture(full, true); got != full {
		t.Errorf("finishCapture(full auto) = %q, want %q", got, full)
	}
	if got := finishCapture(explicitEmpty, false); got != explicitEmpty {
		t.Errorf("finishCapture(explicit) = %q, want %q", got, explicitEmpty)
	}
	if _, err := os.Stat(explicitEmpty); err != nil {
		t.Errorf("explicit capture removed: %v", err)
	}
	if got := finishCapture("", true); got != "" {
		t.Errorf("finishCapture(\"\") = %q", got)
	}

	line := describeSavedCapture("IPv4 packet capture", full, true)
	for _, want := range []string{full, "automatic", "--pcap-auto=false", "--pcap FILE"} {
		if !strings.Contains(line, want) {
			t.Errorf("saved-capture line %q lacks %q", line, want)
		}
	}
	if line := describeSavedCapture("IPv4 packet capture", explicitEmpty, false); strings.Contains(line, "automatic") || !strings.Contains(line, explicitEmpty) {
		t.Errorf("explicit saved-capture line %q", line)
	}
}

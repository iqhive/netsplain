package analyze_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// segmentCapture is one ring segment: a TCP connection of n data segments
// starting at start.
func segmentCapture(t *testing.T, start time.Time, port uint16, n int) *analyzetest.Capture {
	t.Helper()
	c := analyzetest.New(t, analyzetest.WithStart(start))
	conn := analyzetest.NewTCP(c, c, netip.AddrPortFrom(client4.Addr(), port), server4, analyzetest.Step(10*time.Millisecond))
	conn.Handshake()
	for i := 0; i < n; i++ {
		conn.Data(true, 1448)
	}
	return c
}

// writeSet writes a ring set's segments and its index into dir: the first
// evicted segments are gone, the next ones written and the first listed of
// those in the index. It returns the index path and each written
// segment's first packet time.
func writeSet(t *testing.T, dir, set string, start time.Time, segments, listed int, evicted int) (string, []time.Time) {
	t.Helper()
	idx := pcap.RingIndex{Version: 1, Set: set, Prefix: "netsplain_client_ipv4_", Started: start, Closed: true, EvictedSegments: evicted}
	var firsts []time.Time
	for i := 0; i < segments; i++ {
		first := start.Add(time.Duration(i) * time.Minute)
		c := segmentCapture(t, first, uint16(40000+i), 4)
		name := segmentName(set, evicted+i+1)
		data := c.Bytes()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		firsts = append(firsts, first)
		if i < listed {
			idx.Segments = append(idx.Segments, pcap.IndexSegment{File: name, Seq: evicted + i + 1, FirstPacket: first,
				LastPacket: c.Now(), Bytes: int64(len(data)), Packets: int64(c.Packets())})
		}
	}
	path := filepath.Join(dir, set+".index.json")
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, firsts
}

// The index of a capture that is running says little about its open segment,
// which grows on. A window after the packets it lists still selects it.
func TestResolveIndexWindowInTheOpenSegment(t *testing.T) {
	dir := t.TempDir()
	set := "netsplain_server_20250101T070000Z-1"
	path, firsts := writeSet(t, dir, set, analyzetest.DefaultStart, 3, 3, 0)
	idx, err := pcap.ReadRingIndex(path)
	if err != nil {
		t.Fatal(err)
	}
	idx.Closed, idx.Segments[2].Open = false, true
	data, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	from := firsts[2].Add(time.Minute)
	inputs, err := analyze.ResolveInputs(path, from, from.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got := filesOf(inputs[0]); len(got) != 1 || got[0] != segmentName(set, 3) {
		t.Errorf("files %v, want the open segment", got)
	}
}

func segmentName(set string, seq int) string { return fmt.Sprintf("%s_%06d.pcap", set, seq) }

func filesOf(in analyze.Input) []string {
	var out []string
	for _, f := range in.Files {
		out = append(out, filepath.Base(f.Path))
	}
	return out
}

// An index with three segments and a window over the last two selects
// those two; analyzing the input reads only packets inside the window.
func TestResolveIndexWindow(t *testing.T) {
	dir := t.TempDir()
	set := "netsplain_client_ipv4_20250101T070000Z-1"
	path, firsts := writeSet(t, dir, set, analyzetest.DefaultStart, 3, 3, 0)
	from, to := firsts[1], firsts[2].Add(30*time.Second)
	inputs, err := analyze.ResolveInputs(path, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 1 {
		t.Fatalf("%d inputs", len(inputs))
	}
	in := inputs[0]
	if got := filesOf(in); len(got) != 2 || got[0] != segmentName(set, 2) || got[1] != segmentName(set, 3) {
		t.Fatalf("files %v, want segments 2 and 3", got)
	}
	if in.Label != "capture set "+set || in.Source != path || in.Files[0].First.IsZero() {
		t.Fatalf("input %+v", in)
	}
	f, rec := analyzetest.Recorder()
	rep, err := analyze.Analyze(context.Background(), in, analyze.Options{From: from, To: to, Analyzers: []analyze.Factory{f}})
	if err != nil {
		t.Fatal(err)
	}

	if rep.Packets != 14 || len(rec.Packets) != 14 || len(rep.Files) != 2 || rep.Flows != 2 {
		t.Fatalf("report: %d packets, %d files, %d flows", rep.Packets, len(rep.Files), rep.Flows)
	}
}

// A live set's newest segment can postdate the index: it is read too, in
// sequence order. A listed segment that is gone is noted, not an error.
func TestResolveIndexUnlistedAndMissing(t *testing.T) {
	dir := t.TempDir()
	set := "netsplain_server_20250101T070000Z-2"

	path, _ := writeSet(t, dir, set, analyzetest.DefaultStart, 4, 3, 2)
	if err := os.Remove(filepath.Join(dir, segmentName(set, 4))); err != nil {
		t.Fatal(err)
	}
	inputs, err := analyze.ResolveInputs(path, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	in := inputs[0]
	if got := filesOf(in); len(got) != 3 || got[0] != segmentName(set, 3) || got[1] != segmentName(set, 5) || got[2] != segmentName(set, 6) {
		t.Fatalf("files %v, want segments 3, 5 and the unlisted 6", got)
	}
	if len(in.Notes) != 1 || !strings.Contains(in.Notes[0], segmentName(set, 4)) || in.Evicted != 2 {
		t.Fatalf("notes %q, evicted %d", in.Notes, in.Evicted)
	}
	rep, err := analyze.Analyze(context.Background(), in, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "is missing") || rep.Packets != 21 {
		t.Fatalf("report: %d packets, notes %q", rep.Packets, rep.Notes)
	}

	if notes := strings.Join(rep.Notes, "\n"); !strings.Contains(notes, "first 2 segments were rotated out of the ring") || !strings.Contains(notes, "--pcap-ring-mb") {
		t.Fatalf("notes %q do not say the capture's start was rotated out", rep.Notes)
	}

	if fi := analyze.FileInput("capture", filepath.Join(dir, segmentName(set, 3))); fi.Evicted != 2 {
		t.Fatalf("FileInput of segment 3: evicted %d", fi.Evicted)
	}
	if fi := analyze.FileInput("capture", filepath.Join(dir, "capture_20250101.pcap")); fi.Evicted != 0 {
		t.Fatalf("a user's file read as segment %d", fi.Evicted+1)
	}
}

// A directory yields its sets by start time, then loose captures by name;
// segments of a set without an index form one input.
func TestResolveDirectory(t *testing.T) {
	dir := t.TempDir()
	later := "netsplain_client_ipv4_20250101T080000Z-3"
	earlier := "netsplain_client_ipv6_20250101T070000Z-4"
	writeSet(t, dir, later, analyzetest.DefaultStart.Add(time.Hour), 1, 1, 0)
	writeSet(t, dir, earlier, analyzetest.DefaultStart, 2, 2, 0)
	loose := segmentCapture(t, analyzetest.DefaultStart, 41000, 1)
	for _, name := range []string{"manual.pcap", "capture_20250101.pcap"} {
		if err := os.WriteFile(filepath.Join(dir, name), loose.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	orphan := "netsplain_server_20250101T060000Z-5"
	for seq := 2; seq >= 1; seq-- {
		if err := os.WriteFile(filepath.Join(dir, segmentName(orphan, seq)), loose.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	inputs, err := analyze.ResolveInputs(dir, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, in := range inputs {
		labels = append(labels, in.Label)
	}

	want := []string{"capture set " + earlier, "capture set " + later, "capture capture_20250101.pcap", "capture manual.pcap", "capture set " + orphan + " (no index)"}
	if strings.Join(labels, "|") != strings.Join(want, "|") {
		t.Fatalf("inputs %q\nwant %q", labels, want)
	}
	if got := filesOf(inputs[4]); len(got) != 2 || got[0] != segmentName(orphan, 1) {
		t.Fatalf("orphan set files %v", got)
	}

	inputs, err = analyze.ResolveInputs(dir, analyzetest.DefaultStart, analyzetest.DefaultStart.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 4 || inputs[0].Label != "capture set "+earlier {
		t.Fatalf("windowed inputs: %d, first %q", len(inputs), inputs[0].Label)
	}

	if _, err := analyze.ResolveInputs(filepath.Join(dir, "missing.pcap"), time.Time{}, time.Time{}); err == nil {
		t.Error("a missing path resolved")
	}
	if _, err := analyze.ResolveInputs(t.TempDir(), time.Time{}, time.Time{}); err == nil {
		t.Error("an empty directory resolved")
	}
}

// An index the user may not read (an automatic capture written by a run
// under sudo) is reported as such, with the way to read it, and not as
// something that is not an index.
func TestResolveUnreadableIndex(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not deny reads here")
	}
	path := filepath.Join(t.TempDir(), "netsplain_client_ipv4_20250101T080000Z-1.index.json")
	if err := os.WriteFile(path, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	_, err := analyze.ResolveInputs(path, time.Time{}, time.Time{})
	if err == nil {
		t.Fatal("an unreadable index resolved")
	}
	if msg := err.Error(); !strings.Contains(msg, "could not be read: permission denied") || !strings.Contains(msg, "with sudo") || strings.Count(msg, path) != 1 {
		t.Errorf("error %q", msg)
	}
}

// A pcapng file with two interfaces of different link types is read with
// each packet decoded by its own interface's link type.
func TestReadPcapNGInterfaces(t *testing.T) {
	eth := analyzetest.New(t)
	raw := analyzetest.New(t, analyzetest.WithLinkType(layers.LinkTypeRaw))
	path := filepath.Join(t.TempDir(), "two.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriterInterface(f, pcapgo.NgInterface{Name: "eth0", LinkType: layers.LinkTypeEthernet, SnapLength: 128, TimestampResolution: 9}, pcapgo.DefaultNgWriterOptions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.AddInterface(pcapgo.NgInterface{Name: "tun0", LinkType: layers.LinkTypeRaw, SnapLength: 128, TimestampResolution: 9}); err != nil {
		t.Fatal(err)
	}
	seg := dataSegment(eth, client4, server4)
	for i, c := range []*analyzetest.Capture{eth, raw, eth} {
		data, wire := c.Frame(seg)
		iface := 0
		if c == raw {
			iface = 1
		}
		ci := gopacket.CaptureInfo{Timestamp: analyzetest.DefaultStart.Add(time.Duration(i) * time.Millisecond),
			CaptureLength: len(data), Length: wire, InterfaceIndex: iface}
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	f.Close()

	rf, rec := analyzetest.Recorder()
	rep, err := analyze.Analyze(context.Background(), analyze.FileInput("capture", path), analyze.Options{Analyzers: []analyze.Factory{rf}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Decoded != 3 || rep.SnapLen != 128 || !rep.HeadersOnly {
		t.Fatalf("decoded %d, snaplen %d; notes %q", rep.Decoded, rep.SnapLen, rep.Notes)
	}
	for _, p := range rec.Packets {
		if p.PayloadLen != 1448 {
			t.Fatalf("payload %d", p.PayloadLen)
		}
	}
}

// A capture killed mid-record ends in a partial record: the whole records
// are analyzed and a note says where it stopped. A header-only capture is
// a report of nothing, not an error.
func TestReadPartialAndEmpty(t *testing.T) {
	c := segmentCapture(t, analyzetest.DefaultStart, 40000, 3)
	data := c.Bytes()
	path := filepath.Join(t.TempDir(), "killed.pcap")
	if err := os.WriteFile(path, data[:len(data)-30], 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := analyze.Analyze(context.Background(), analyze.FileInput("capture", path), analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Packets != 5 || !strings.Contains(strings.Join(rep.Notes, "\n"), "partial record") {
		t.Fatalf("%d packets, notes %q", rep.Packets, rep.Notes)
	}

	empty := analyzetest.New(t)
	rep, err = analyze.Analyze(context.Background(), analyze.FileInput("capture", empty.Path()), analyze.Options{})
	if err != nil {
		t.Fatalf("empty capture: %v", err)
	}
	if rep.Packets != 0 || len(rep.Findings) != 0 || rep.Flows != 0 || rep.Incomplete {
		t.Fatalf("empty capture report: %+v", rep)
	}

	junk := filepath.Join(t.TempDir(), "junk.pcap")
	if err := os.WriteFile(junk, []byte("this is not a capture file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := analyze.Analyze(context.Background(), analyze.FileInput("capture", junk), analyze.Options{}); err == nil {
		t.Fatal("a file that is no capture analyzed without an error")
	}
}

// MaxBytes stops before the file that would take the read past it; the
// report is incomplete and says so. A cancelled context is incomplete too.
func TestReadLimits(t *testing.T) {
	dir := t.TempDir()
	set := "netsplain_client_ipv4_20250101T070000Z-6"
	path, _ := writeSet(t, dir, set, analyzetest.DefaultStart, 3, 3, 0)
	inputs, err := analyze.ResolveInputs(path, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	in := inputs[0]
	size := in.Files[0].Bytes
	rep, err := analyze.Analyze(context.Background(), in, analyze.Options{MaxBytes: 2*size + size/2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Files) != 2 || !rep.Incomplete || !strings.Contains(strings.Join(rep.Notes, "\n"), "later packets were not analyzed") {
		t.Fatalf("files %d, incomplete %v, notes %q", len(rep.Files), rep.Incomplete, rep.Notes)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err = analyze.Analyze(ctx, in, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Incomplete || !strings.Contains(strings.Join(rep.Notes, "\n"), "interrupted") {
		t.Fatalf("cancelled: incomplete %v, notes %q", rep.Incomplete, rep.Notes)
	}
}

// The upper half of a pcap header's link type field says whether packets
// end with a frame check sequence and how long it is. Such a file reads
// like any other, and the check sequence is not payload.
func TestReadPcapWithFrameCheckSequence(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []analyzetest.Option
	}{
		{"ethernet", nil},
		{"linux sll2", []analyzetest.Option{analyzetest.WithSLL2()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t, append(tc.opts, wholePackets...)...)
			for _, payload := range []int{10, 1200} {
				data, wire := c.Frame(analyzetest.Segment{Src: client4, Dst: server4, PayloadLen: payload})
				c.WriteRaw(append(data, 0xde, 0xad, 0xbe, 0xef), wire+4)
			}
			file := bytes.Clone(c.Bytes())
			// Present, and two 16-bit words long.
			link := binary.LittleEndian.Uint32(file[20:24])
			binary.LittleEndian.PutUint32(file[20:24], link|1<<26|2<<28)
			path := filepath.Join(t.TempDir(), "fcs.pcap")
			if err := os.WriteFile(path, file, 0o600); err != nil {
				t.Fatal(err)
			}

			f, rec := analyzetest.Recorder()
			rep, err := analyze.Analyze(context.Background(), analyze.FileInput("capture", path), analyze.Options{Analyzers: []analyze.Factory{f}})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Decoded != 2 || len(rec.Packets) != 2 || rec.Packets[0].PayloadLen != 10 || rec.Packets[1].PayloadLen != 1200 {
				t.Fatalf("decoded %d of 2 packets: %+v; notes %q", rep.Decoded, rec.Packets, rep.Notes)
			}
		})
	}
}

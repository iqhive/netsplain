package common

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestFrameHeaderAndResultFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	hdr := make([]byte, FrameHeaderLen)
	ts := time.Unix(1_700_000_000, 123456789)

	PutFrameHeader(hdr, 4096, 0, ts)
	buf.Write(hdr)
	buf.Write(make([]byte, 4096))
	PutFrameHeader(hdr, 0, FrameFlagEnd|FrameFlagRefused, ts)
	buf.Write(hdr)
	want := &TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionDownload, BytesSent: 12345, PacketsSent: 7, Aborted: "write-stalled"}
	if err := WriteResultFrame(&buf, want); err != nil {
		t.Fatal(err)
	}

	scratch := make([]byte, FrameHeaderLen)
	f, err := ReadFrameHeader(&buf, scratch)
	if err != nil {
		t.Fatal(err)
	}
	if f.IsResult || f.Length != 4096 || f.Flags != 0 || f.Timestamp != uint64(ts.UnixNano()) {
		t.Fatalf("data frame decoded as %+v", f)
	}
	var got int64
	if err := CopyCounted(&buf, int64(f.Length), func(k int) { got += int64(k) }); err != nil {
		t.Fatal(err)
	}
	if got != 4096 {
		t.Fatalf("CopyCounted reported %d bytes, want 4096", got)
	}

	f, err = ReadFrameHeader(&buf, scratch)
	if err != nil {
		t.Fatal(err)
	}
	if f.IsResult || f.Length != 0 || f.Flags != FrameFlagEnd|FrameFlagRefused {
		t.Fatalf("end frame decoded as %+v", f)
	}

	f, err = ReadFrameHeader(&buf, scratch)
	if err != nil {
		t.Fatal(err)
	}
	if !f.IsResult || f.ResultLen == 0 {
		t.Fatalf("result header decoded as %+v", f)
	}
	r, err := ReadResultFrameBody(&buf, f.ResultLen)
	if err != nil {
		t.Fatal(err)
	}
	if r.Type != want.Type || r.Direction != DirectionDownload || r.BytesSent != 12345 || r.PacketsSent != 7 || r.Aborted != "write-stalled" {
		t.Fatalf("result round trip = %+v", r)
	}
	if buf.Len() != 0 {
		t.Fatalf("%d bytes left over after the result frame", buf.Len())
	}

	if _, err := ReadFrameHeader(&buf, scratch); err != io.EOF {
		t.Fatalf("empty stream: err = %v, want io.EOF", err)
	}
	if _, err := ReadFrameHeader(bytes.NewReader(scratch[:5]), scratch); err != io.ErrUnexpectedEOF {
		t.Fatalf("torn header: err = %v, want io.ErrUnexpectedEOF", err)
	}
	if _, err := ReadFrameHeader(&buf, scratch[:8]); err == nil {
		t.Fatal("a header buffer shorter than FrameHeaderLen must be rejected")
	}
}

// The QUIC aliases and the wire layout that the existing client and server
// read by hand must stay byte-compatible with the shared helpers.
func TestFrameConstantsMatchQUICAliases(t *testing.T) {
	if QUICFrameHeaderLen != FrameHeaderLen || QUICFrameFlagEnd != FrameFlagEnd || QUICResultMarker != ResultMarker ||
		MaxQUICFrameBytes != MaxFrameBytes || MaxQUICResultBytes != MaxResultFrameBytes {
		t.Fatal("QUIC aliases drifted from the shared frame constants")
	}
	if FrameFlagEnd&FrameFlagRefused != 0 {
		t.Fatal("FrameFlagEnd and FrameFlagRefused must be distinct bits")
	}
	var buf bytes.Buffer
	if err := WriteResultFrame(&buf, &TestResult{Type: QUICTest}); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	if binary.BigEndian.Uint64(raw[0:8]) != QUICResultMarker {
		t.Fatal("result frame does not start with the marker")
	}
	if n := binary.BigEndian.Uint64(raw[8:16]); int(n) != len(raw)-FrameHeaderLen {
		t.Fatalf("result length word = %d, body is %d bytes", n, len(raw)-FrameHeaderLen)
	}
}

// A source that ends early must still have reported every byte that did
// arrive, so a torn download is accounted up to the tear.
func TestCopyCountedReportsPartialProgress(t *testing.T) {
	src := bytes.NewReader(make([]byte, 100*1024))
	var reported int64
	var calls int
	err := CopyCounted(src, 200*1024, func(k int) {
		reported += int64(k)
		calls++
		if k > copyCountedChunk {
			t.Fatalf("piece of %d bytes exceeds %d", k, copyCountedChunk)
		}
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
	}
	if reported != 100*1024 {
		t.Fatalf("reported %d bytes before the tear, want %d", reported, 100*1024)
	}
	if calls < 2 {
		t.Fatalf("progress reported in %d call(s); 100 KiB must span more than one piece", calls)
	}

	boom := errors.New("boom")
	if err := CopyCounted(io.MultiReader(strings.NewReader("abc"), errReader{boom}), 10, nil); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the reader's error", err)
	}
	if err := CopyCounted(errReader{boom}, 0, nil); err != nil {
		t.Fatalf("zero-length copy read the source: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// A peer must not be able to make the reader allocate for a length it never
// sends, and an oversized JSON result is refused at the writer too.
func TestReadResultFrameBodyBounded(t *testing.T) {
	if _, err := ReadResultFrameBody(strings.NewReader(""), MaxResultFrameBytes+1); err == nil {
		t.Fatal("a result length above MaxResultFrameBytes must be rejected before reading")
	}
	if _, err := ReadResultFrameBody(strings.NewReader(`{"type":`), 8); err == nil {
		t.Fatal("malformed JSON must be an error")
	}
	if _, err := ReadResultFrameBody(strings.NewReader(`{"type":"tcp"}`), 20); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short body: err = %v, want io.ErrUnexpectedEOF", err)
	}
	huge := &TestResult{Type: TCPTest, QoSResults: map[string]interface{}{"pad": strings.Repeat("x", MaxResultFrameBytes)}}
	if err := WriteResultFrame(io.Discard, huge); err == nil {
		t.Fatal("WriteResultFrame must refuse a body above MaxResultFrameBytes")
	}
}

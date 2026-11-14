package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// quicBidirInit is the init line the client sends for a bidirectional test
// whose download leg lasts one second.
func quicBidirInit() map[string]any {
	return map[string]any{
		"type": common.QUICTest, "size": common.SmallTest, "duration": 5, "proto": common.QUICProtoVersion,
		"mode": common.TCPBidirMode, "download-duration": 1,
	}
}

type quicDownloadTally struct {
	bytes, frames int64
	end           common.Frame
}

// readQUICDownload consumes the server's data frames up to and including the
// end frame, acking each one as the client does.
func readQUICDownload(t *testing.T, q *quicTestStream) quicDownloadTally {
	t.Helper()
	var tally quicDownloadTally
	for {
		f := q.readHeader(t)
		if f.IsResult {
			t.Fatalf("result frame arrived before the end frame (after %d data frames)", tally.frames)
		}
		if f.Flags&common.FrameFlagEnd != 0 {
			if f.Length != 0 {
				t.Fatalf("end frame carries length %d, want 0", f.Length)
			}
			tally.end = f
			return tally
		}
		if f.Length == 0 || f.Length > common.MaxFrameBytes {
			t.Fatalf("data frame length %d out of range", f.Length)
		}
		if _, err := io.CopyN(io.Discard, q.br, int64(f.Length)); err != nil {
			t.Fatalf("frame %d payload: %v", tally.frames, err)
		}
		tally.bytes += int64(f.Length)
		tally.frames++
		q.writeAck(t, f)
	}
}

// A bidir init turns the stream around after the upload result: the server
// sends 64 KiB frames for download-duration, an end frame, and, once the
// client's result frame has closed the ack stream, a second result frame
// with the sender-side figures and the round trips its acks measured.
func TestQUICBidirSecondResultFrame(t *testing.T) {
	s := startTestServer(t)
	_, stream := dialQUICStream(t, s)
	q := quicReady(t, stream, quicBidirInit())

	up := quicUpload(t, q, 1000)
	if up.BytesReceived != 1000 {
		t.Fatalf("upload BytesReceived = %d, want 1000", up.BytesReceived)
	}

	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	tally := readQUICDownload(t, q)
	if tally.end.Flags&common.FrameFlagRefused != 0 {
		t.Fatal("download refused although no cap is in effect")
	}
	if tally.frames == 0 {
		t.Fatal("no data frames before the end frame")
	}

	if err := common.WriteResultFrame(stream, &common.TestResult{
		Type: common.QUICTest, Size: common.SmallTest, Direction: common.DirectionDownload,
		BytesReceived: tally.bytes, PacketsReceived: tally.frames,
	}); err != nil {
		t.Fatalf("client result frame: %v", err)
	}

	down := q.readResult(t)
	q.expectEOF(t)

	if down.Direction != common.DirectionDownload {
		t.Errorf("Direction = %q, want %q", down.Direction, common.DirectionDownload)
	}
	if down.Type != common.QUICTest || down.Size != common.SmallTest {
		t.Errorf("identity = %s/%s, want quic/small", down.Type, down.Size)
	}
	if down.BytesSent != tally.bytes {
		t.Errorf("BytesSent = %d, want the %d payload bytes framed", down.BytesSent, tally.bytes)
	}
	if down.PacketsSent != tally.frames {
		t.Errorf("PacketsSent = %d, want %d frames", down.PacketsSent, tally.frames)
	}
	if down.RequestSize != common.QUICMaxFrameChunk {
		t.Errorf("RequestSize = %d, want %d", down.RequestSize, common.QUICMaxFrameChunk)
	}
	if down.Duration < 0.9 || down.Duration > 1.5 {
		t.Errorf("Duration = %.2fs, want about the 1 s download-duration", down.Duration)
	}
	if !measured(down.MeanLatency) || !measured(down.MinLatency) || down.MaxLatency < down.MinLatency {
		t.Errorf("latency min/mean/max = %v/%v/%v, want positive figures from %d acks",
			down.MinLatency, down.MeanLatency, down.MaxLatency, tally.frames)
	}
	if tally.frames >= 2 && down.MeanJitter < 0 {
		t.Errorf("MeanJitter = %v, want a non-negative figure", down.MeanJitter)
	}
	if down.BytesReceived != 0 || down.Download != nil || down.DownloadError != "" || down.Aborted != "" {
		t.Errorf("sender-side result carries receiver fields: %+v", down)
	}
	if held := heldDownloadSlots(s); held != 0 {
		t.Errorf("%d download slots held after the download, want 0 (slot released)", held)
	}
}

// Without a mode the session is upload-only and closes after its result.
func TestQUICOneWayClosesAfterUploadResult(t *testing.T) {
	s := startTestServer(t)
	_, stream := dialQUICStream(t, s)
	q := quicReady(t, stream, map[string]any{
		"type": common.QUICTest, "size": common.SmallTest, "duration": 5, "proto": common.QUICProtoVersion,
	})

	up := quicUpload(t, q, 1000)
	if up.BytesReceived != 1000 || up.Direction != "" {
		t.Fatalf("upload result bytes=%d direction=%q, want 1000 and no direction", up.BytesReceived, up.Direction)
	}
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	q.expectEOF(t)
}

// A peer speaking an unsupported protocol version is told so at once: no ready
// ack, connection closed with the protocol-violation application error.
func TestQUICOldProtoRejected(t *testing.T) {
	s := startTestServer(t)
	sess, stream := dialQUICStream(t, s)
	if err := json.NewEncoder(stream).Encode(map[string]any{
		"type": common.QUICTest, "size": common.SmallTest, "duration": 1, "proto": common.QUICProtoVersion - 1,
	}); err != nil {
		t.Fatal(err)
	}

	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ack map[string]string
	if err := json.NewDecoder(stream).Decode(&ack); err == nil {
		t.Fatalf("an old protocol version was acknowledged: %v", ack)
	}
	select {
	case <-sess.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("server did not close the connection for an old protocol version")
	}
	var appErr *quic.ApplicationError
	if err := context.Cause(sess.Context()); !errors.As(err, &appErr) || !appErr.Remote || appErr.ErrorCode != quicErrProtocolViolation {
		t.Fatalf("connection closed with %v, want remote application error %d", err, quicErrProtocolViolation)
	}
}

// With no download slot available the server declines with a flagged end
// frame and closes its side; no result frame follows, so a client never
// waits for one.
func TestQUICBidirRefusedWhenSlotsExhausted(t *testing.T) {
	setDownloadCaps(t, 0, 32)
	s := startTestServer(t)
	_, stream := dialQUICStream(t, s)
	q := quicReady(t, stream, quicBidirInit())

	up := quicUpload(t, q, 1000)
	if up.BytesReceived != 1000 {
		t.Fatalf("upload BytesReceived = %d, want 1000", up.BytesReceived)
	}

	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	f := q.readHeader(t)
	if f.IsResult {
		t.Fatal("a result frame was sent for a refused download")
	}
	if f.Flags != common.FrameFlagEnd|common.FrameFlagRefused {
		t.Fatalf("flags = %#x, want End|Refused (%#x)", f.Flags, common.FrameFlagEnd|common.FrameFlagRefused)
	}
	if f.Length != 0 {
		t.Fatalf("refused end frame carries length %d, want 0", f.Length)
	}
	q.expectEOF(t)

	if held := heldDownloadSlots(s); held != 0 {
		t.Fatalf("%d download slots held after a refused download, want 0", held)
	}
}

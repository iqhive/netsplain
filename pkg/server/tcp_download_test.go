package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// dialTCPTest opens a raw TCP connection to the test server, sends the init
// line and consumes the ready ack, returning the connection and the buffered
// reader every later read must go through.
func dialTCPTest(t *testing.T, s *Server, init string) (*net.TCPConn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte(init + "\n")); err != nil {
		t.Fatalf("init: %v", err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.ReadBytes('\n'); err != nil {
		t.Fatalf("ack: %v", err)
	}
	return conn.(*net.TCPConn), r
}

// decodeUploadResult reads the JSON upload result and returns a reader
// positioned at the first byte after it. The decoder reads ahead, so the
// bytes it buffered (the start of the download frames) must be replayed in
// front of the connection, exactly as the client does.
func decodeUploadResult(t *testing.T, conn net.Conn, r *bufio.Reader, wait time.Duration) (common.TestResult, *bufio.Reader) {
	t.Helper()
	dec := json.NewDecoder(r)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	var result common.TestResult
	if err := dec.Decode(&result); err != nil {
		t.Fatalf("upload result: %v", err)
	}
	br := bufio.NewReaderSize(io.MultiReader(dec.Buffered(), r), 64*1024)
	if err := common.SkipJSONLineTail(br); err != nil {
		t.Fatalf("skip result tail: %v", err)
	}
	return result, br
}

type tcpDownloadTally struct {
	bytes, frames int64
	firstLen      int64
	end           common.Frame
}

// readTCPDownloadFrames consumes data frames up to and including the end
// frame, summing payload lengths.
func readTCPDownloadFrames(t *testing.T, br *bufio.Reader) tcpDownloadTally {
	t.Helper()
	var tally tcpDownloadTally
	hdr := make([]byte, common.FrameHeaderLen)
	for {
		f, err := common.ReadFrameHeader(br, hdr)
		if err != nil {
			t.Fatalf("frame header after %d frames: %v", tally.frames, err)
		}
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
		if tally.frames == 0 {
			tally.firstLen = int64(f.Length)
		}
		if _, err := io.CopyN(io.Discard, br, int64(f.Length)); err != nil {
			t.Fatalf("frame %d payload: %v", tally.frames, err)
		}
		tally.bytes += int64(f.Length)
		tally.frames++
	}
}

func readTCPDownloadResult(t *testing.T, br *bufio.Reader) *common.TestResult {
	t.Helper()
	hdr := make([]byte, common.FrameHeaderLen)
	f, err := common.ReadFrameHeader(br, hdr)
	if err != nil {
		t.Fatalf("result frame header: %v", err)
	}
	if !f.IsResult {
		t.Fatalf("frame after end is not a result frame: %+v", f)
	}
	result, err := common.ReadResultFrameBody(br, f.ResultLen)
	if err != nil {
		t.Fatalf("result frame body: %v", err)
	}
	return result
}

func expectEOF(t *testing.T, br *bufio.Reader) {
	t.Helper()
	if b, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the trailer: got byte %#x err %v, want EOF", b, err)
	}
}

// A bidir init turns the connection around after the upload result: the
// server streams length-framed data for download-duration, then an end
// frame, then a result frame describing exactly what it sent, then EOF.
func TestTCPBidirFramedDownloadAfterUploadResult(t *testing.T) {
	s := startTestServer(t)
	conn, r := dialTCPTest(t, s,
		`{"type":"tcp","size":"large","parallel":1,"duration":30,"buffer-size":0,"mode":"bidir","download-duration":1}`)

	payload := make([]byte, 100_000)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	up, br := decodeUploadResult(t, conn, r, 5*time.Second)
	if up.BytesReceived != int64(len(payload)) {
		t.Fatalf("upload BytesReceived = %d, want %d", up.BytesReceived, len(payload))
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	tally := readTCPDownloadFrames(t, br)
	if tally.end.Flags&common.FrameFlagRefused != 0 {
		t.Fatal("download refused although no cap is in effect")
	}
	if tally.frames == 0 {
		t.Fatal("no data frames before the end frame")
	}
	down := readTCPDownloadResult(t, br)
	expectEOF(t, br)

	if down.Direction != common.DirectionDownload {
		t.Errorf("Direction = %q, want %q", down.Direction, common.DirectionDownload)
	}
	if down.Type != common.TCPTest || down.Size != common.LargeTest || down.Parallel != 1 {
		t.Errorf("identity = %s/%s/%d, want tcp/large/1", down.Type, down.Size, down.Parallel)
	}
	if down.BytesSent != tally.bytes {
		t.Errorf("BytesSent = %d, want the %d payload bytes framed", down.BytesSent, tally.bytes)
	}
	if down.PacketsSent != tally.frames {
		t.Errorf("PacketsSent = %d, want %d frames", down.PacketsSent, tally.frames)
	}
	if down.RequestSize != tally.firstLen {
		t.Errorf("RequestSize = %d, want the first frame's %d", down.RequestSize, tally.firstLen)
	}
	if down.Duration < 0.9 || down.Duration > 1.5 {
		t.Errorf("Duration = %.2fs, want about the 1 s download-duration", down.Duration)
	}
	if down.BytesReceived != 0 || down.Download != nil || down.DownloadError != "" || down.Aborted != "" {
		t.Errorf("sender-side result carries receiver fields: %+v", down)
	}
	if !down.TCPSendBufferIsOSDefault {
		t.Error("buffer-size 0 must report the server's OS default send buffer")
	}
}

// When the server timer, not the client's half-close, ends the upload, the
// client is still sending. That tail must be drained during the download so
// the socket never closes with unread bytes (a RST would tear the download
// out from under the client).
func TestTCPBidirTimerPathDrainsClientTail(t *testing.T) {
	s := startTestServer(t)
	conn, r := dialTCPTest(t, s,
		`{"type":"tcp","size":"large","parallel":1,"duration":1,"buffer-size":0,"mode":"bidir","download-duration":1}`)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var writeErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		chunk := make([]byte, 64*1024)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(chunk); err != nil {
				writeErr = err
				return
			}
		}
	}()

	up, br := decodeUploadResult(t, conn, r, 10*time.Second)
	close(stop)
	wg.Wait()
	if writeErr != nil {
		t.Fatalf("upload write while the server timer ran: %v", writeErr)
	}
	if up.Duration < 0.9 {
		t.Fatalf("upload Duration = %.2fs: the timer path was not taken", up.Duration)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	tally := readTCPDownloadFrames(t, br)
	if tally.end.Flags&common.FrameFlagRefused != 0 {
		t.Fatal("download refused")
	}
	down := readTCPDownloadResult(t, br)
	if down.BytesSent != tally.bytes {
		t.Errorf("BytesSent = %d, want %d", down.BytesSent, tally.bytes)
	}
	switch b, err := br.ReadByte(); {
	case err == nil:
		t.Fatalf("unexpected byte %#x after the trailer", b)

	case errors.Is(err, syscall.ECONNRESET):
		t.Fatalf("connection reset after the download: the client's tail was not drained")

	case !errors.Is(err, io.EOF):
		t.Fatalf("after the trailer: %v, want EOF", err)
	}
}

// With no download slot available the server declines with a flagged end
// frame and half-closes; no result frame follows, so a client never waits
// for one.
func TestTCPBidirRefusedWhenSlotsExhausted(t *testing.T) {
	setDownloadCaps(t, 0, 32)
	s := startTestServer(t)
	conn, r := dialTCPTest(t, s,
		`{"type":"tcp","size":"large","parallel":1,"duration":30,"buffer-size":0,"mode":"bidir","download-duration":1}`)

	if _, err := conn.Write(make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	up, br := decodeUploadResult(t, conn, r, 5*time.Second)
	if up.BytesReceived != 1000 {
		t.Fatalf("upload BytesReceived = %d, want 1000", up.BytesReceived)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, common.FrameHeaderLen)
	f, err := common.ReadFrameHeader(br, hdr)
	if err != nil {
		t.Fatalf("end frame: %v", err)
	}
	if f.IsResult {
		t.Fatal("a result frame was sent for a refused download")
	}
	if f.Flags != common.FrameFlagEnd|common.FrameFlagRefused {
		t.Fatalf("flags = %#x, want End|Refused (%#x)", f.Flags, common.FrameFlagEnd|common.FrameFlagRefused)
	}
	if f.Length != 0 {
		t.Fatalf("refused end frame carries length %d, want 0", f.Length)
	}
	expectEOF(t, br)

	if s.dlGlobal != 0 {
		t.Fatalf("dlGlobal = %d after a refused download, want 0", s.dlGlobal)
	}
}

// slowPeer reads at most chunk bytes every pause.
type slowPeer struct {
	net.Conn
	chunk int
	pause time.Duration
}

func (p slowPeer) Read(b []byte) (int, error) {
	time.Sleep(p.pause)
	return p.Conn.Read(b[:min(len(b), p.chunk)])
}

// serveSlowPeer runs a one-second download leg for a peer that reads as p
// says and returns how long the server was busy with it, in the test's
// simulated time.
func serveSlowPeer(t *testing.T, p slowPeer, receive func(*bufio.Reader)) time.Duration {
	t.Helper()
	s := &Server{dlCtx: context.Background()}
	conn, peer := net.Pipe()
	p.Conn = peer
	received := make(chan struct{})
	go func() {
		defer close(received)
		receive(bufio.NewReaderSize(p, p.chunk))
	}()
	start := time.Now()
	s.tcpDownloadPhase(conn, common.TCPTestParams{}, common.TCPTest, 1, nil)
	took := time.Since(start)
	if held := heldDownloadSlots(s); held != 0 {
		t.Errorf("%d download slots held after the leg", held)
	}
	conn.Close()
	<-received
	return took
}

// A peer that takes a byte before every write deadline makes each write look
// like progress. It must not keep its download slot, one of a limited
// number, past the time at which a client gives up on the leg.
func TestTCPDownloadEndsForATricklingPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		took := serveSlowPeer(t, slowPeer{chunk: 1, pause: tcpDownloadWriteTimeout / 2}, func(r *bufio.Reader) {
			_, _ = io.Copy(io.Discard, r)
		})
		if limit := time.Second + common.TCPDownloadGrace; took > limit {
			t.Errorf("a one-second leg kept the server busy for %v, want at most %v", took, limit)
		}
	})
}

// A slow peer is still served to the end: the frame that was on its way when
// the time was up, the end frame and the server's result.
func TestTCPDownloadFinishesForASlowPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		took := serveSlowPeer(t, slowPeer{chunk: 64 << 10, pause: time.Second}, func(r *bufio.Reader) {
			tally := readTCPDownloadFrames(t, r)
			if tally.frames != 1 {
				t.Errorf("%d frames, want the one that was started in time", tally.frames)
			}
			if result := readTCPDownloadResult(t, r); result.BytesSent != tally.bytes || result.Aborted != "" {
				t.Errorf("result says %d bytes sent, aborted %q; %d bytes arrived", result.BytesSent, result.Aborted, tally.bytes)
			}
		})
		if took < 2*time.Second {
			t.Errorf("the leg took %v: the peer was too fast to be cut off", took)
		}
	})
}

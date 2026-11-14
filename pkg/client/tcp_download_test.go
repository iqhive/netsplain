package client

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// fakeTCPDownload selects what the fake server does once it has sent the
// upload result on a bidirectional connection.
type fakeTCPDownload int

const (
	fakeDownloadPaced fakeTCPDownload = iota
	fakeDownloadClose
	fakeDownloadRefuse
)

// fakeTCPServer speaks the client's TCP test protocol: it accepts the upload
// at full speed, answers with an upload result, and then runs the download
// leg the scenario asks for. It records every init line so a test can check
// what the client sent.
type fakeTCPServer struct {
	ln       net.Listener
	mode     fakeTCPDownload
	rateMbps int
	payload  int

	mu    sync.Mutex
	inits []map[string]any

	bytesSent int64
}

func startFakeTCPServer(t *testing.T, mode fakeTCPDownload, rateMbps int) *fakeTCPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeTCPServer{ln: ln, mode: mode, rateMbps: rateMbps, payload: 10000}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *fakeTCPServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *fakeTCPServer) client() *Client {
	return NewClient("127.0.0.1", s.port(), 0, 0, 0, 53, "", false, false, false, false, true, nil)
}

func (s *fakeTCPServer) initLines() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.inits...)
}

func initInt(init map[string]any, key string, def int) int {
	if v, ok := init[key].(float64); ok {
		return int(v)
	}
	return def
}

func (s *fakeTCPServer) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return
	}
	var init map[string]any
	_ = json.Unmarshal(line, &init)
	if init["type"] == string(common.ProbeTest) {
		_, _ = conn.Write([]byte("{\"status\":\"ready\"}\n"))
		return
	}
	s.mu.Lock()
	s.inits = append(s.inits, init)
	s.mu.Unlock()

	if _, err := conn.Write([]byte("{\"status\":\"ready\"}\n")); err != nil {
		return
	}
	start := time.Now()
	n, _ := io.Copy(io.Discard, r)
	end := time.Now()
	result := common.TestResult{
		Type:          common.TCPTest,
		Size:          common.TestSize(init["size"].(string)),
		Parallel:      initInt(init, "parallel", 1),
		StartTime:     start,
		EndTime:       end,
		Duration:      end.Sub(start).Seconds(),
		BytesReceived: n,
	}
	if err := json.NewEncoder(conn).Encode(result); err != nil {
		return
	}
	if _, bidir := init["mode"]; !bidir {
		return
	}

	hdr := make([]byte, common.FrameHeaderLen)
	switch s.mode {
	case fakeDownloadClose:
		return
	case fakeDownloadRefuse:
		common.PutFrameHeader(hdr, 0, common.FrameFlagEnd|common.FrameFlagRefused, time.Now())
		_, _ = conn.Write(hdr)
		return
	}

	seconds := initInt(init, "download-duration", initInt(init, "duration", 1))
	frame := make([]byte, common.FrameHeaderLen+s.payload)
	_, _ = rand.Read(frame[common.FrameHeaderLen:])

	gap := time.Duration(int64(s.payload) * 8 * int64(time.Second) / (int64(s.rateMbps) * 1000000))

	dlStart := time.Now()
	dlEnd := dlStart.Add(time.Duration(seconds) * time.Second)
	var sent, frames int64
	for i := 0; ; i++ {
		next := dlStart.Add(time.Duration(i) * gap)
		if !next.Before(dlEnd) {
			break
		}
		time.Sleep(time.Until(next))
		common.PutFrameHeader(frame, uint32(s.payload), 0, time.Now())
		if _, err := conn.Write(frame); err != nil {
			return
		}
		sent += int64(s.payload)
		frames++
	}
	now := time.Now()
	atomic.AddInt64(&s.bytesSent, sent)
	common.PutFrameHeader(hdr, 0, common.FrameFlagEnd, now)
	if _, err := conn.Write(hdr); err != nil {
		return
	}
	_ = common.WriteResultFrame(conn, &common.TestResult{
		Type:        common.TCPTest,
		Size:        result.Size,
		Parallel:    result.Parallel,
		Direction:   common.DirectionDownload,
		StartTime:   dlStart,
		EndTime:     now,
		Duration:    now.Sub(dlStart).Seconds(),
		BytesSent:   sent,
		PacketsSent: frames,
		RequestSize: int64(s.payload),
	})
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// assertNoCombinedFigure fails when any float field of either leg equals
// the arithmetic mean of the two mean throughputs: the legs are reported
// side by side and never blended.
func assertNoCombinedFigure(t *testing.T, up, down *common.TestResult) {
	t.Helper()
	if up.MeanThroughput == down.MeanThroughput {
		t.Fatal("legs report the same mean; the check needs distinct figures")
	}
	mean := (up.MeanThroughput + down.MeanThroughput) / 2
	for _, r := range []*common.TestResult{up, down} {
		v := reflect.ValueOf(r).Elem()
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if f.Kind() == reflect.Float64 && f.Float() != 0 && math.Abs(f.Float()-mean) < 1e-9 {
				t.Errorf("%s field %s = %v equals the mean of the two legs", r.Direction, v.Type().Field(i).Name, f.Float())
			}
		}
	}
}

// The two legs are measured independently: a fast upload next to a paced
// download must report each at its own rate over its own window.
func TestTCPBidirectionalDirectionsAreIndependent(t *testing.T) {
	const duration = 2
	const rate = 8
	srv := startFakeTCPServer(t, fakeDownloadPaced, rate)
	c := srv.client()

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 64 * 1024, Parallel: 1, Duration: duration})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.Direction != common.DirectionUpload {
		t.Fatalf("top-level Direction = %q, want upload", result.Direction)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	down := result.Download
	if down.Direction != common.DirectionDownload {
		t.Fatalf("Download.Direction = %q", down.Direction)
	}

	if result.MeanThroughput <= 1.5*down.MeanThroughput {
		t.Fatalf("upload %.1f Mbps is not well above the paced download %.1f Mbps", result.MeanThroughput, down.MeanThroughput)
	}
	if down.MeanThroughput < rate*0.8 || down.MeanThroughput > rate*1.2 {
		t.Fatalf("Download.MeanThroughput = %.2f Mbps, want %d +/-20%%", down.MeanThroughput, rate)
	}
	if want := atomic.LoadInt64(&srv.bytesSent); down.BytesReceived != want {
		t.Fatalf("Download.BytesReceived = %d, fake sent %d", down.BytesReceived, want)
	}
	if down.BytesSent != down.BytesReceived {
		t.Fatalf("Download.BytesSent = %d (server account), BytesReceived = %d", down.BytesSent, down.BytesReceived)
	}
	if math.Abs(result.Duration-duration) > 0.6 {
		t.Fatalf("upload Duration = %.2fs, want about %ds (not the whole run)", result.Duration, duration)
	}
	if down.Duration < duration-0.5 || down.Duration > duration+0.6 {
		t.Fatalf("Download.Duration = %.2fs, want about %ds", down.Duration, duration)
	}
	if len(down.IntervalMetrics) == 0 {
		t.Fatal("download leg has no interval series")
	}
	for i, m := range down.IntervalMetrics {
		if m.BytesReceived <= 0 || m.BytesSent != 0 || m.PacketsSent != 0 {
			t.Fatalf("download interval %d = %+v: want bytes_received only", i, m)
		}
	}
	for i, m := range result.IntervalMetrics {
		if m.BytesReceived != 0 || m.PacketsReceived != 0 {
			t.Fatalf("upload interval %d = %+v carries received counters", i, m)
		}
	}
	if down.Download != nil {
		t.Fatal("Download.Download must be nil")
	}
	assertNoCombinedFigure(t, result, down)
}

// Against the real server the download leg is a complete measurement with
// the server's sender-side figures attached, and the upload figures exclude
// the download bytes.
func TestTCPBidirectionalAgainstLocalServer(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	down := result.Download
	if down.BytesReceived <= 0 || down.BytesReceived != down.BytesSent {
		t.Fatalf("Download bytes: received %d, server sent %d", down.BytesReceived, down.BytesSent)
	}
	want := common.BytesToMbps(down.BytesReceived, down.Duration)
	if down.MeanThroughput < want*0.9 || down.MeanThroughput > want*1.1 {
		t.Fatalf("Download.MeanThroughput = %.1f, want %.1f (client bytes over client window)", down.MeanThroughput, want)
	}
	if down.Duration < 0.8 || down.Duration > 1.6 {
		t.Fatalf("Download.Duration = %.2fs, want about 1s", down.Duration)
	}
	if down.RequestSize <= 0 {
		t.Fatalf("server payload unit missing: RequestSize=%d", down.RequestSize)
	}
	if runtime.GOOS == "linux" && down.TCPRetransmitMethod != "tcp_info (server)" {
		t.Fatalf("Download.TCPRetransmitMethod = %q", down.TCPRetransmitMethod)
	}
	if down.Download != nil || down.DownloadError != "" {
		t.Fatal("the download leg must not nest another leg")
	}
	if !measured(down.TimeToFirstByte) {
		t.Fatalf("Download.TimeToFirstByte = %v", down.TimeToFirstByte)
	}
	if result.BytesSent != result.BytesReceived {
		t.Fatalf("upload BytesSent %d != server-delivered %d: the top level must not include download bytes", result.BytesSent, result.BytesReceived)
	}
	if result.Direction != common.DirectionUpload || down.Direction != common.DirectionDownload {
		t.Fatalf("directions: top %q, nested %q", result.Direction, down.Direction)
	}
}

// --one-way is the upload-only protocol: no download leg, no error, and no
// bidir keys in the init line.
func TestTCPOneWayHasNoDownload(t *testing.T) {
	srv := startFakeTCPServer(t, fakeDownloadPaced, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1, OneWay: true})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.Download != nil || result.DownloadError != "" {
		t.Fatalf("one-way run reported a download leg: Download=%v DownloadError=%q", result.Download, result.DownloadError)
	}
	inits := srv.initLines()
	if len(inits) != 1 {
		t.Fatalf("fake server saw %d connections, want 1", len(inits))
	}
	for _, key := range []string{"mode", "download-duration"} {
		if _, present := inits[0][key]; present {
			t.Fatalf("one-way init carries %q: %v", key, inits[0])
		}
	}
}

// A bidirectional init asks for the reverse phase with the client-computed
// download length.
func TestTCPBidirInitCarriesModeAndDownloadDuration(t *testing.T) {
	srv := startFakeTCPServer(t, fakeDownloadPaced, 8)
	c := srv.client()
	runWithTimeout(t, 30*time.Second, func() {
		if _, err := c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1}); err != nil {
			t.Errorf("RunTCPTest: %v", err)
		}
	})
	inits := srv.initLines()
	if len(inits) != 1 {
		t.Fatalf("fake server saw %d connections, want 1", len(inits))
	}
	if inits[0]["mode"] != common.TCPBidirMode {
		t.Fatalf("init mode = %v, want %q", inits[0]["mode"], common.TCPBidirMode)
	}
	if got := initInt(inits[0], "download-duration", 0); got != 1 {
		t.Fatalf("init download-duration = %d, want 1", got)
	}
}

// A server that closes right after the upload result leaves a valid upload
// with a download error, never a failed test.
func TestTCPDownloadFailureKeepsUpload(t *testing.T) {
	srv := startFakeTCPServer(t, fakeDownloadClose, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.BytesSent <= 0 {
		t.Fatalf("upload not reported: %+v", result)
	}
	if result.Download != nil {
		t.Fatal("Download must be nil when the leg failed")
	}
	if !strings.Contains(result.DownloadError, "download") {
		t.Fatalf("DownloadError = %q, want it to name the download", result.DownloadError)
	}
}

// A refused end frame is reported as a busy server.
func TestTCPDownloadRefusedReportsError(t *testing.T) {
	srv := startFakeTCPServer(t, fakeDownloadRefuse, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.Download != nil {
		t.Fatal("Download must be nil when the server refused")
	}
	if !strings.Contains(result.DownloadError, "busy") {
		t.Fatalf("DownloadError = %q, want a busy error", result.DownloadError)
	}
}

// Parallel streams aggregate their download legs the way the upload legs
// are aggregated: one object with the summed bytes and the stream count.
func TestTCPParallelBidir(t *testing.T) {
	srv := startFakeTCPServer(t, fakeDownloadPaced, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 2, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	if result.Download.Parallel != 2 {
		t.Fatalf("Download.Parallel = %d, want 2", result.Download.Parallel)
	}
	if want := atomic.LoadInt64(&srv.bytesSent); result.Download.BytesReceived != want {
		t.Fatalf("Download.BytesReceived = %d, fake sent %d over both connections", result.Download.BytesReceived, want)
	}
	if len(srv.initLines()) != 2 {
		t.Fatalf("fake server saw %d connections, want 2", len(srv.initLines()))
	}
}

// In auto mode the client asks for a download as long as its own forced
// plateau budget, so both legs are shorter than --duration.
func TestTCPBidirAutoModeShortensBothLegs(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	req := common.ConfigToTestRequest("127.0.0.1", c.serverTCPPort, 0, 0, 0, 53, "", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 64 * 1024, Parallel: 1, Duration: 3, MaxTimeToPlateauSeconds: 1, RunAfterPlateauSeconds: 0})
	if req.TestMode != "auto" {
		t.Fatalf("TestMode = %q, want the auto default", req.TestMode)
	}
	if got := req.DownloadDurationSeconds(); got != 1 {
		t.Fatalf("DownloadDurationSeconds() = %d, want 1", got)
	}
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runTCPTestSingleAddress(req, nil, nil)
	})
	if err != nil {
		t.Fatalf("runTCPTestSingleAddress: %v", err)
	}

	if result.Duration < 0.8 || result.Duration > 2.3 {
		t.Fatalf("upload Duration = %.2fs, want the plateau budget rather than the full 3s", result.Duration)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	if d := result.Download.Duration; d < 0.8 || d > 1.6 {
		t.Fatalf("Download.Duration = %.2fs, want the requested 1s", d)
	}
}

// attachTCPDownload reports a stream's own failure over the sibling abort
// it caused, aggregates only when every stream has a leg, and leaves a
// one-way run untouched.
func TestAttachTCPDownloadOutcomes(t *testing.T) {
	own := errors.New("download stalled")
	var total common.TestResult
	attachTCPDownload(&total, []tcpStreamResult{
		{DownloadErr: errSiblingDownloadFailed},
		{DownloadErr: own},
	}, nil, common.TCPTest, common.LargeTest, 2)
	if total.Download != nil || total.DownloadError != own.Error() {
		t.Fatalf("mixed failure: Download=%v DownloadError=%q", total.Download, total.DownloadError)
	}

	total = common.TestResult{}
	attachTCPDownload(&total, []tcpStreamResult{
		{Download: &common.TestResult{Direction: common.DirectionDownload, BytesReceived: 10, MeanThroughput: 1, RequestSize: 7}},
		{Download: &common.TestResult{Direction: common.DirectionDownload, BytesReceived: 20, MeanThroughput: 2, RequestSize: 7}},
	}, nil, common.TLSFastOpenTest, common.MediumTest, 2)
	if total.DownloadError != "" || total.Download == nil {
		t.Fatalf("all present: Download=%v DownloadError=%q", total.Download, total.DownloadError)
	}
	d := total.Download
	if d.Type != common.TLSFastOpenTest || d.Size != common.MediumTest || d.Parallel != 2 || d.Direction != common.DirectionDownload {
		t.Fatalf("aggregate labels: %+v", d)
	}
	if d.BytesReceived != 30 || !near(d.MeanThroughput, 3) || d.RequestSize != 7 {
		t.Fatalf("aggregate figures: bytes %d mean %v request %d", d.BytesReceived, d.MeanThroughput, d.RequestSize)
	}

	total = common.TestResult{}
	attachTCPDownload(&total, []tcpStreamResult{{}, {}}, nil, common.TCPTest, common.SmallTest, 2)
	if total.Download != nil || total.DownloadError != "" {
		t.Fatalf("one-way: Download=%v DownloadError=%q", total.Download, total.DownloadError)
	}
}

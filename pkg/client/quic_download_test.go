package client

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// fakeQUICDownload selects what the fake server does once it has sent the
// upload result frame on a bidirectional session.
type fakeQUICDownload int

const (
	fakeQUICPaced fakeQUICDownload = iota
	fakeQUICClose
	fakeQUICRefuse
)

// fakeQUICServer speaks the client's framed QUIC protocol: it acks the
// upload frames, answers with an upload result frame, and then runs the
// download leg the scenario asks for. It records every init line so a test
// can check what the client sent.
type fakeQUICServer struct {
	ln       *quic.Listener
	mode     fakeQUICDownload
	rateMbps int
	payload  int

	mu    sync.Mutex
	inits []map[string]any

	bytesSent int64
	acks      int64
}

// fakeQUICTLSConfig is a throwaway self-signed server certificate; the
// client skips verification against test servers by default.
func fakeQUICTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"netsplain-quic"},
	}
}

func startFakeQUICServer(t *testing.T, mode fakeQUICDownload, rateMbps int) *fakeQUICServer {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", fakeQUICTLSConfig(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeQUICServer{ln: ln, mode: mode, rateMbps: rateMbps, payload: 10000}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			sess, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go s.serve(sess)
		}
	}()
	return s
}

func (s *fakeQUICServer) port() int { return s.ln.Addr().(*net.UDPAddr).Port }

func (s *fakeQUICServer) client() *Client {
	return NewClient("127.0.0.1", 0, 0, 0, s.port(), 53, "", false, false, false, false, true, nil)
}

func (s *fakeQUICServer) initLines() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.inits...)
}

func (s *fakeQUICServer) serve(sess *quic.Conn) {
	defer func() { _ = sess.CloseWithError(0, "done") }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := sess.AcceptStream(ctx)
	if err != nil {
		return
	}

	awaitPeerClose := func() {
		_ = stream.Close()
		select {
		case <-sess.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}

	_ = stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	dec := json.NewDecoder(io.LimitReader(stream, 4096))
	var init map[string]any
	if err := dec.Decode(&init); err != nil {
		return
	}
	s.mu.Lock()
	s.inits = append(s.inits, init)
	s.mu.Unlock()

	if err := json.NewEncoder(stream).Encode(map[string]string{"status": "ready"}); err != nil {
		return
	}
	br := bufio.NewReaderSize(io.MultiReader(dec.Buffered(), stream), 64*1024)
	if err := common.SkipJSONLineTail(br); err != nil {
		return
	}

	hdr := make([]byte, common.FrameHeaderLen)
	ack := make([]byte, common.QUICAckLen)
	start := time.Now()
	var received, frames int64
	for {
		f, err := common.ReadFrameHeader(br, hdr)
		if err != nil {
			return
		}
		if f.Flags&common.FrameFlagEnd != 0 {
			break
		}
		if _, err := io.CopyN(io.Discard, br, int64(f.Length)); err != nil {
			return
		}
		received += int64(f.Length)
		frames++
		binary.BigEndian.PutUint64(ack[0:8], uint64(time.Now().UnixNano()))
		binary.BigEndian.PutUint64(ack[8:16], f.Timestamp)
		if _, err := stream.Write(ack); err != nil {
			return
		}
	}
	end := time.Now()
	up := common.TestResult{
		Type:            common.QUICTest,
		Size:            common.TestSize(init["size"].(string)),
		StartTime:       start,
		EndTime:         end,
		Duration:        end.Sub(start).Seconds(),
		BytesReceived:   received,
		PacketsReceived: frames,
	}
	up.MeanThroughput = common.BytesToMbps(received, up.Duration)
	if err := common.WriteResultFrame(stream, &up); err != nil {
		return
	}
	if _, bidir := init["mode"]; !bidir {
		awaitPeerClose()
		return
	}

	switch s.mode {
	case fakeQUICClose:
		awaitPeerClose()
		return
	case fakeQUICRefuse:
		common.PutFrameHeader(hdr, 0, common.FrameFlagEnd|common.FrameFlagRefused, time.Now())
		_, _ = stream.Write(hdr)
		awaitPeerClose()
		return
	}

	// The ack reader runs alongside the sender, as on the real server, and
	// ends at the client's result frame.
	type ackOutcome struct {
		rtts   []float64
		result *common.TestResult
	}
	ackCh := make(chan ackOutcome, 1)
	go func() {
		var out ackOutcome
		buf := make([]byte, common.QUICAckLen)
		for {
			if _, err := io.ReadFull(br, buf); err != nil {
				break
			}
			second := binary.BigEndian.Uint64(buf[8:16])
			if binary.BigEndian.Uint64(buf[0:8]) == common.ResultMarker {
				out.result, _ = common.ReadResultFrameBody(br, second)
				break
			}
			out.rtts = append(out.rtts, float64(time.Now().UnixNano()-int64(second))/float64(time.Millisecond))
			atomic.AddInt64(&s.acks, 1)
		}
		ackCh <- out
	}()

	seconds := initInt(init, "download-duration", initInt(init, "duration", 1))
	frame := make([]byte, common.FrameHeaderLen+s.payload)
	_, _ = rand.Read(frame[common.FrameHeaderLen:])

	gap := time.Duration(int64(s.payload) * 8 * int64(time.Second) / (int64(s.rateMbps) * 1000000))

	dlStart := time.Now()
	dlEnd := dlStart.Add(time.Duration(seconds) * time.Second)
	var sent, sentFrames int64
	for i := 0; ; i++ {
		next := dlStart.Add(time.Duration(i) * gap)
		if !next.Before(dlEnd) {
			break
		}
		time.Sleep(time.Until(next))
		common.PutFrameHeader(frame, uint32(s.payload), 0, time.Now())
		if _, err := stream.Write(frame); err != nil {
			return
		}
		sent += int64(s.payload)
		sentFrames++
	}
	now := time.Now()
	atomic.AddInt64(&s.bytesSent, sent)
	common.PutFrameHeader(hdr, 0, common.FrameFlagEnd, now)
	if _, err := stream.Write(hdr); err != nil {
		return
	}

	var acks ackOutcome
	select {
	case acks = <-ackCh:
	case <-time.After(15 * time.Second):
	}
	down := common.TestResult{
		Type:        common.QUICTest,
		Size:        up.Size,
		Direction:   common.DirectionDownload,
		StartTime:   dlStart,
		EndTime:     now,
		Duration:    now.Sub(dlStart).Seconds(),
		BytesSent:   sent,
		PacketsSent: sentFrames,
		RequestSize: int64(s.payload),
	}
	if len(acks.rtts) > 0 {
		down.MinLatency, down.MeanLatency, down.MedianLatency, down.MaxLatency = common.CalculateStatistics(acks.rtts)
	}
	if len(acks.rtts) >= 2 {
		down.MinJitter, down.MeanJitter, down.MedianJitter, down.MaxJitter, down.JitterP95, down.JitterP99 = common.CalculateJitterStatistics(acks.rtts)
	}
	_ = common.WriteResultFrame(stream, &down)
	awaitPeerClose()
}

// The two legs are measured independently: a fast upload next to a paced
// download must report each at its own rate over its own window, and the
// init line must ask for the reverse phase with the client-computed length.
func TestQUICBidirectionalDirectionsAreIndependent(t *testing.T) {
	const duration = 2
	const rate = 8
	srv := startFakeQUICServer(t, fakeQUICPaced, rate)
	c := srv.client()

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: duration})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	inits := srv.initLines()
	if len(inits) != 1 {
		t.Fatalf("fake server saw %d sessions, want 1", len(inits))
	}
	if inits[0]["mode"] != common.TCPBidirMode {
		t.Fatalf("init mode = %v, want %q", inits[0]["mode"], common.TCPBidirMode)
	}
	if got := initInt(inits[0], "download-duration", 0); got != duration {
		t.Fatalf("init download-duration = %d, want %d", got, duration)
	}
	if got := initInt(inits[0], "proto", 0); got != common.QUICProtoVersion {
		t.Fatalf("init proto = %d, want %d", got, common.QUICProtoVersion)
	}

	if result.Direction != common.DirectionUpload {
		t.Fatalf("top-level Direction = %q, want upload", result.Direction)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	down := result.Download
	if down.Direction != common.DirectionDownload || down.Type != common.QUICTest || down.Size != common.SmallTest {
		t.Fatalf("download identity: %s/%s/%s", down.Direction, down.Type, down.Size)
	}
	t.Logf("upload %.1f Mbps, download %.2f Mbps", result.MeanThroughput, down.MeanThroughput)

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
	if down.PacketsReceived != down.PacketsSent || down.PacketsReceived == 0 {
		t.Fatalf("Download frames: received %d, server sent %d", down.PacketsReceived, down.PacketsSent)
	}
	if got := atomic.LoadInt64(&srv.acks); got != down.PacketsReceived {
		t.Fatalf("fake server read %d acks for %d frames: every frame must be acked", got, down.PacketsReceived)
	}
	if down.RequestSize != int64(srv.payload) {
		t.Fatalf("Download.RequestSize = %d, want the server's payload unit %d", down.RequestSize, srv.payload)
	}
	if !measured(down.MeanLatency) || !measured(down.MinLatency) {
		t.Fatalf("download latency (server round trips of its frames) missing: %+v", down)
	}
	if math.Abs(result.Duration-duration) > 0.6 {
		t.Fatalf("upload Duration = %.2fs, want about %ds (not the whole run)", result.Duration, duration)
	}
	if down.Duration < duration-0.5 || down.Duration > duration+0.6 {
		t.Fatalf("Download.Duration = %.2fs, want about %ds", down.Duration, duration)
	}
	if !measured(down.TimeToFirstByte) {
		t.Fatalf("Download.TimeToFirstByte = %v", down.TimeToFirstByte)
	}
	if len(down.IntervalMetrics) == 0 {
		t.Fatal("download leg has no interval series")
	}
	for i, m := range down.IntervalMetrics {
		if m.BytesReceived <= 0 || m.BytesSent != 0 || m.PacketsSent != 0 || m.Latency != 0 {
			t.Fatalf("download interval %d = %+v: want bytes_received only", i, m)
		}
	}
	for i, m := range result.IntervalMetrics {
		if m.BytesReceived != 0 || m.PacketsReceived != 0 {
			t.Fatalf("upload interval %d = %+v carries received counters", i, m)
		}
	}
	if down.Download != nil || down.DownloadError != "" {
		t.Fatal("Download must not nest another leg")
	}
	assertNoCombinedFigure(t, result, down)
}

// Against the real server the download leg is a complete measurement: the
// server's 64 KiB frames, its sender-side account and the round trips of
// its own frames, next to the client's receive window.
func TestQUICBidirectionalAgainstLocalServer(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	down := result.Download
	if down.BytesReceived <= 0 || down.BytesReceived != down.BytesSent {
		t.Fatalf("Download bytes: received %d, server sent %d", down.BytesReceived, down.BytesSent)
	}
	if down.PacketsReceived != down.PacketsSent {
		t.Fatalf("Download frames: received %d, server sent %d", down.PacketsReceived, down.PacketsSent)
	}
	if down.RequestSize != common.QUICMaxFrameChunk {
		t.Fatalf("Download.RequestSize = %d, want the server's %d frame payload", down.RequestSize, common.QUICMaxFrameChunk)
	}
	want := common.BytesToMbps(down.BytesReceived, down.Duration)
	if down.MeanThroughput < want*0.9 || down.MeanThroughput > want*1.1 {
		t.Fatalf("Download.MeanThroughput = %.1f, want %.1f (client bytes over client window)", down.MeanThroughput, want)
	}
	if down.Duration < 0.8 || down.Duration > 1.6 {
		t.Fatalf("Download.Duration = %.2fs, want about 1s", down.Duration)
	}
	if !measured(down.MeanLatency) || !measured(down.MinLatency) || !measured(down.MedianLatency) || down.MaxLatency < down.MinLatency {
		t.Fatalf("download latency min/mean/median/max = %v/%v/%v/%v", down.MinLatency, down.MeanLatency, down.MedianLatency, down.MaxLatency)
	}
	if !measured(down.TimeToFirstByte) {
		t.Fatalf("Download.TimeToFirstByte = %v", down.TimeToFirstByte)
	}
	if down.Download != nil || down.DownloadError != "" || down.Aborted != "" {
		t.Fatalf("download leg carries nested or aborted fields: %+v", down)
	}
	if result.Direction != common.DirectionUpload || down.Direction != common.DirectionDownload {
		t.Fatalf("directions: top %q, nested %q", result.Direction, down.Direction)
	}
	if result.BytesSent != result.BytesReceived {
		t.Fatalf("upload BytesSent %d != server-delivered %d: the top level must not include download bytes", result.BytesSent, result.BytesReceived)
	}
}

// --one-way is the upload-only protocol: no download leg, no error, and no
// bidir keys in the init line.
func TestQUICOneWay(t *testing.T) {
	srv := startFakeQUICServer(t, fakeQUICPaced, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1, OneWay: true})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	if result.Download != nil || result.DownloadError != "" {
		t.Fatalf("one-way run reported a download leg: Download=%v DownloadError=%q", result.Download, result.DownloadError)
	}
	if result.Direction != common.DirectionUpload {
		t.Fatalf("Direction = %q, want upload", result.Direction)
	}
	inits := srv.initLines()
	if len(inits) != 1 {
		t.Fatalf("fake server saw %d sessions, want 1", len(inits))
	}
	for _, key := range []string{"mode", "download-duration"} {
		if _, present := inits[0][key]; present {
			t.Fatalf("one-way init carries %q: %v", key, inits[0])
		}
	}
}

// A server that closes the stream right after the upload result leaves a
// valid upload with a download error, never a failed test.
func TestQUICDownloadFailureKeepsUpload(t *testing.T) {
	srv := startFakeQUICServer(t, fakeQUICClose, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	if result.BytesSent <= 0 || result.MeanThroughput <= 0 {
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
func TestQUICDownloadRefusedReportsError(t *testing.T) {
	srv := startFakeQUICServer(t, fakeQUICRefuse, 8)
	c := srv.client()
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	if result.Download != nil {
		t.Fatal("Download must be nil when the server refused")
	}
	if !strings.Contains(result.DownloadError, "busy") {
		t.Fatalf("DownloadError = %q, want a busy error", result.DownloadError)
	}
}

// A cancellation that lands during the QUIC download leg must interrupt the
// blocked read rather than wait for the leg's full length or its grace.
func TestSetContextCancelsDuringQUICDownload(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)

	ctx, cancel := context.WithCancel(context.Background())
	c.SetContext(ctx)
	var armed sync.Once
	progress := func(p common.TestProgress) {
		if p.Direction == common.DirectionDownload && p.Status == "running" {
			armed.Do(func() { time.AfterFunc(300*time.Millisecond, cancel) })
		}
	}

	start := time.Now()
	var result *common.TestResult
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, err = c.RunQUICTestWithProgress(common.QUICTestParams{Size: common.SmallTest, Duration: 5}, progress)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("RunQUICTestWithProgress did not observe a cancellation during the download within 20s")
	}
	if elapsed := time.Since(start); elapsed > 9*time.Second {
		t.Fatalf("run took %v after a cancel 300ms into the download", elapsed)
	}
	if err == nil && (result == nil || result.DownloadError == "") {
		t.Fatalf("cancelled download reported neither an error nor a DownloadError: %+v", result)
	}
	if err == nil && result.Download != nil {
		t.Fatal("a cancelled download must not produce a Download leg")
	}
}

// The download progress reports carry the direction and received counters,
// with the progress fraction restarting at zero for the second leg.
func TestQUICDownloadProgressIsLabelled(t *testing.T) {
	srv := startFakeQUICServer(t, fakeQUICPaced, 8)
	c := srv.client()
	var mu sync.Mutex
	var reports []common.TestProgress
	progress := func(p common.TestProgress) {
		mu.Lock()
		reports = append(reports, p)
		mu.Unlock()
	}
	runWithTimeout(t, 30*time.Second, func() {
		if _, err := c.RunQUICTestWithProgress(common.QUICTestParams{Size: common.SmallTest, Duration: 1}, progress); err != nil {
			t.Errorf("RunQUICTestWithProgress: %v", err)
		}
	})
	mu.Lock()
	defer mu.Unlock()
	var downRunning, downFinishing int
	var firstDownProgress = -1.0
	for _, p := range reports {
		if p.Direction != common.DirectionDownload {
			if p.BytesReceived != 0 {
				t.Fatalf("upload progress carries received bytes: %+v", p)
			}
			continue
		}
		if p.TestType != common.QUICTest || p.BytesSent != 0 {
			t.Fatalf("download progress %+v: want quic with no sent bytes", p)
		}
		switch p.Status {
		case "running":
			if firstDownProgress < 0 {
				firstDownProgress = p.Progress
			}
			if p.BytesReceived <= 0 {
				t.Fatalf("running download progress without received bytes: %+v", p)
			}
			downRunning++
		case "finishing":
			downFinishing++
		}
	}
	if downRunning == 0 || downFinishing != 1 {
		t.Fatalf("download progress: %d running, %d finishing reports", downRunning, downFinishing)
	}
	if firstDownProgress >= 50 {
		t.Fatalf("first download progress = %.1f%%, want it restarted near zero", firstDownProgress)
	}
}

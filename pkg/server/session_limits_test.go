package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// readResultSkippingEchoes reads datagrams until one parses as a JSON result,
// discarding burst echoes queued ahead of it.
func readResultSkippingEchoes(t *testing.T, conn *net.UDPConn) common.TestResult {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	buf := make([]byte, 65536)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read result: %v", err)
		}
		var r common.TestResult
		if json.Unmarshal(buf[:n], &r) == nil && r.Type != "" {
			return r
		}
	}
	t.Fatal("no result within the deadline")
	return common.TestResult{}
}

// The server must not reflect a JSON result to an unauthenticated source
// that has sent nothing but a tiny control packet (8 bytes in, ~300 bytes
// out towards a spoofable address). A padded control packet, which is what
// clients send, is still answered so an all-lost test gets its result.
func TestUnsolicitedControlPacketIsNotAmplified(t *testing.T) {
	s := startTestServer(t)

	small := dialTestUDP(t, s)
	if _, err := small.Write(shortControlPacket(5)); err != nil {
		t.Fatal(err)
	}
	_ = small.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 65536)
	if n, _, err := small.ReadFromUDP(buf); err == nil {
		t.Fatalf("a %d-byte unsolicited control packet was answered with %d bytes", len(shortControlPacket(5)), n)
	}

	padded := dialTestUDP(t, s)
	if _, err := padded.Write(paddedControlPacket(5)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, padded)
	if r.PacketsReceived != 0 || r.PacketLoss != 100 || r.Type != common.UDPTest {
		t.Fatalf("padded control packet: got type=%s received=%d loss=%v, want udp/0/100", r.Type, r.PacketsReceived, r.PacketLoss)
	}
}

// A negative duration overflowed the context timeout to centuries and kept
// the handler and connection alive indefinitely; it must be clamped like an
// oversized one.
func TestNegativeDurationIsClamped(t *testing.T) {
	s := startTestServer(t)
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"type":"tcp","size":"large","parallel":1,"duration":-9223372037,"buffer-size":0}` + "\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.ReadBytes('\n'); err != nil {
		t.Fatalf("ack: %v", err)
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no result within 5s for a negative duration: %v", err)
	}
	var result common.TestResult
	if err := json.Unmarshal(line, &result); err != nil {
		t.Fatalf("result %q: %v", line, err)
	}
}

// crypto/tls makes write timeouts permanent. A download handler must end
// its session at the first timeout when its peer stops reading.
func TestTLSDownloadWriteTimeoutEndsSession(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start TLS server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })

	raw, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTLSPort())))
	if err != nil {
		t.Fatal(err)
	}

	if err := raw.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"type":"tcp","size":"large","parallel":1,"duration":60,"buffer-size":64,"mode":"download"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.ReadBytes('\n'); err != nil {
		t.Fatalf("ack: %v", err)
	}

	pause := 6 * time.Second
	if runtime.GOOS == "windows" {
		pause = 9 * time.Second
	}
	time.Sleep(pause)
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64*1024)
	var drained int64
	for {
		n, err := conn.Read(buf)
		drained += int64(n)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("TLS download handler kept the session open after a write timeout (%d bytes drained)", drained)
			}
			break
		}
		if el := time.Since(start); el > 10*time.Second {
			t.Fatalf("server kept streaming after its write timed out: %d bytes drained in %v (%.1f MB/s)", drained, el, float64(drained)/el.Seconds()/1e6)
		}
	}
	t.Logf("server closed the session %v after the pause, %d bytes drained", time.Since(start), drained)
}

// A frame header claiming more than common.MaxFrameBytes is a protocol
// violation: the server must close the session with an application error
// as soon as it reads the header, not buffer or discard the claimed payload
// first.
func TestQUICThroughputMessageIsBounded(t *testing.T) {
	s := startTestServer(t)
	sess, stream := dialQUICStream(t, s)
	q := quicReady(t, stream, map[string]interface{}{
		"type": "quic", "size": "small", "duration": 60, "proto": common.QUICProtoVersion,
	})

	hdr := make([]byte, common.FrameHeaderLen)
	common.PutFrameHeader(hdr, common.MaxFrameBytes+1, 0, time.Now())
	if _, err := q.stream.Write(hdr); err != nil {
		t.Fatal(err)
	}
	junk := []byte(strings.Repeat("A", 1<<20))
	var written int64
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		_ = q.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
		n, err := q.stream.Write(junk)
		written += int64(n)
		if err != nil {
			break
		}
		if written > 64<<20 {
			t.Fatalf("server accepted %d MiB of an oversized frame without closing", written>>20)
		}
	}
	select {
	case <-sess.Context().Done():
	case <-time.After(10 * time.Second):
		t.Fatal("server did not close the connection after an oversized frame")
	}
	var appErr *quic.ApplicationError
	if err := context.Cause(sess.Context()); !errors.As(err, &appErr) || !appErr.Remote || appErr.ErrorCode != quicErrProtocolViolation {
		t.Fatalf("connection closed with %v, want remote application error %d", err, quicErrProtocolViolation)
	}
}

// Stop() must end accepted QUIC sessions and release the QUIC port even
// while a session is still open, so a restart on the same ports succeeds.
func TestStopEndsQUICSessionsAndFreesPort(t *testing.T) {
	s := startTestServer(t)
	tcp, tlsPort, udp, quicPort := s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort()

	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"netsplain-quic"}} //nolint:gosec // test server
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := quic.DialAddr(ctx, s.quicListener.Addr().String(), tlsConf, nil)
	if err != nil {
		t.Fatalf("dial quic: %v", err)
	}
	defer func() { _ = sess.CloseWithError(0, "done") }()
	stream, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(stream)
	dec := json.NewDecoder(stream)
	if err := enc.Encode(map[string]interface{}{"type": common.QUICEchoTest}); err != nil {
		t.Fatal(err)
	}
	var ack map[string]string
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := dec.Decode(&ack); err != nil || ack["status"] != "ready" {
		t.Fatalf("ack: %v %v", ack, err)
	}
	if err := enc.Encode(map[string]int64{"timestamp": 1}); err != nil {
		t.Fatal(err)
	}
	var resp map[string]int64
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("echo: %v", err)
	}

	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("QUIC session still open 5s after Stop()")
	}

	again := NewServer("127.0.0.1", tcp, tlsPort, udp, quicPort, false, false, "", "")
	if err := again.Start(); err != nil {
		t.Fatalf("restart on the same ports with a QUIC session in flight failed: %v", err)
	}
	_ = again.Stop()
}

// After Start/Stop/Start, every packet must be counted once and Stop must
// return the goroutine count to baseline. Accept and UDP reader loops must
// not survive their server session.
func TestRestartSameServerObject(t *testing.T) {
	runtime.GC()
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()

	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("second start: %v", err)
	}

	conn := dialTestUDP(t, s)
	sendUDPData(t, conn, 200)
	if _, err := conn.Write(controlPacket(200, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)
	if r.PacketsReceived != 200 {
		t.Fatalf("PacketsReceived = %d after restart, want 200 (a stale UDP loop is competing for the socket)", r.PacketsReceived)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines after restart+stop: %d, baseline %d", runtime.NumGoroutine(), before)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Burst records per burst index are capped so the quadratic ordering
// analysis cannot be driven to seconds of work by a flood sharing one index.
func TestBurstFloodIsBoundedPerBurst(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	_ = conn.SetReadBuffer(4 << 20)

	hdr := make([]byte, 24)
	const flood = 20000
	for i := 0; i < flood; i++ {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(i%maxBurstSequence))
		binary.BigEndian.PutUint32(hdr[4:8], common.FlagQoSBurst)
		binary.BigEndian.PutUint32(hdr[8:12], 0)
		binary.BigEndian.PutUint32(hdr[12:16], 46)
		binary.BigEndian.PutUint64(hdr[16:24], uint64(i)+1)
		if _, err := conn.Write(hdr); err != nil {
			t.Fatal(err)
		}
	}

	drain := make([]byte, 2048)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := conn.ReadFromUDP(drain); err != nil {
			break
		}
	}
	if _, err := conn.Write(controlPacket(flood, 0)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r := readResultSkippingEchoes(t, conn)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("result took %v: ordering analysis is not bounded", d)
	}
	ordering, ok := r.QoSResults["ordering_server"].(map[string]interface{})
	if !ok {
		t.Fatalf("no ordering_server in %v", r.QoSResults)
	}
	if total := int(ordering["total"].(float64)); total > maxBurstRecordsPerBurst {
		t.Fatalf("ordering total = %d, want at most %d records per burst", total, maxBurstRecordsPerBurst)
	}
}

// Timestamped datagrams populate the RFC 3550 interarrival jitter result.
func TestUDPJitterIsMeasuredFromTimestamps(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	pkt := make([]byte, 64)
	const n = 20
	for i := 0; i < n; i++ {
		sendTime := time.Now()
		if i%2 == 1 {
			sendTime = sendTime.Add(-5 * time.Millisecond)
		}
		binary.BigEndian.PutUint32(pkt[0:4], uint32(i))
		binary.BigEndian.PutUint32(pkt[4:8], common.FlagUDPTimestamp)
		binary.BigEndian.PutUint64(pkt[8:16], uint64(sendTime.UnixNano()))
		if _, err := conn.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write(controlPacket(n, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)
	if r.PacketsReceived != n {
		t.Fatalf("PacketsReceived = %d, want %d", r.PacketsReceived, n)
	}
	if r.MeanJitter < 3 || r.MeanJitter > 8 {
		t.Fatalf("MeanJitter = %.3f ms, want about 5 ms", r.MeanJitter)
	}
	if r.MaxJitter < r.MeanJitter || r.MinJitter > r.MeanJitter {
		t.Fatalf("jitter min/mean/max = %.3f/%.3f/%.3f inconsistent", r.MinJitter, r.MeanJitter, r.MaxJitter)
	}

	plain := dialTestUDP(t, s)
	sendUDPData(t, plain, 10)
	if _, err := plain.Write(controlPacket(10, -1)); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, plain); r.MeanJitter != 0 {
		t.Fatalf("MeanJitter = %v for unflagged packets, want 0", r.MeanJitter)
	}
}

// A TLS-wrapped listener does not expose the raw TCP socket required for
// Fast Open configuration. Configure the raw listener before wrapping it;
// this helper must report when it cannot access that socket.
func TestFastOpenIsNotSilentlySkippedOnTLSWrapper(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wrapped := tls.NewListener(ln, &tls.Config{})
	switch err := enableTCPFastOpenListener(wrapped); {
	case err == nil:
		t.Fatal("enableTCPFastOpenListener reported success for a TLS wrapper it cannot configure")

	case isTCPFastOpenSupported() && !errors.Is(err, errNotTCPListener):
		t.Fatalf("unexpected error: %v", err)
	}
}

// dataPacketWithChecksum builds a UDP test data packet carrying a send
// timestamp and a correct (or, for corrupt=true, deliberately wrong)
// payload checksum, matching common.StampUDPDataPacket's wire format.
func dataPacketWithChecksum(t *testing.T, seq uint32, payload []byte, corrupt bool) []byte {
	t.Helper()
	pkt := make([]byte, common.UDPDataHeaderLen+len(payload))
	binary.BigEndian.PutUint32(pkt[0:4], seq)
	binary.BigEndian.PutUint32(pkt[4:8], common.FlagUDPTimestamp|common.FlagUDPChecksum)
	binary.BigEndian.PutUint64(pkt[8:16], uint64(time.Now().UnixNano()))
	copy(pkt[common.UDPDataHeaderLen:], payload)
	checksum := common.ChecksumUDPPayload(payload)
	if corrupt {
		checksum++
	}
	binary.BigEndian.PutUint32(pkt[16:20], checksum)
	return pkt
}

// A payload checksum mismatch on an in-sequence packet must be counted as
// genuine corruption (PayloadCorrupted) alone; it must not be mistaken for a
// sequence discontinuity, which is a different failure (loss/reordering, no
// bit errors).
func TestUDPPayloadCorruptionIsDetected(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	payload := []byte("the quick brown fox jumps over the lazy dog")
	for i := uint32(0); i < 4; i++ {
		var pkt []byte
		switch {
		case i == 2:
			pkt = dataPacketWithChecksum(t, i, payload, true)

		default:
			pkt = dataPacketWithChecksum(t, i, payload, false)
		}
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("send data packet %d: %v", i, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write(controlPacket(4, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)

	if r.PacketsReceived != 4 {
		t.Fatalf("PacketsReceived = %d, want 4 (a corrupted payload is still a received, in-sequence packet)", r.PacketsReceived)
	}
	if r.PayloadCorrupted != 1 {
		t.Fatalf("PayloadCorrupted = %d, want 1", r.PayloadCorrupted)
	}
	if r.PacketsLost != 0 || r.PacketsReordered != 0 {
		t.Fatalf("PacketsLost = %d, PacketsReordered = %d, want 0/0 (no sequence discontinuity here, only the one corrupted payload)", r.PacketsLost, r.PacketsReordered)
	}
}

// A sequence discontinuity (loss/reordering) with no checksum failures must
// not be counted as payload corruption.
func TestUDPSequenceGapIsNotPayloadCorruption(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	payload := []byte("stable payload, never corrupted")
	for _, seq := range []uint32{0, 2, 3} {
		if _, err := conn.Write(dataPacketWithChecksum(t, seq, payload, false)); err != nil {
			t.Fatalf("send data packet %d: %v", seq, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write(controlPacket(4, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)

	if r.PayloadCorrupted != 0 {
		t.Fatalf("PayloadCorrupted = %d, want 0 (every checksum was correct)", r.PayloadCorrupted)
	}
	if r.PacketsLost != 1 {
		t.Fatalf("PacketsLost = %d, want 1 (the single skipped sequence number)", r.PacketsLost)
	}
	if r.PacketsReordered != 0 {
		t.Fatalf("PacketsReordered = %d, want 0", r.PacketsReordered)
	}
}

// Both failure modes together must land in their own disjoint buckets: the
// skipped sequence number in PacketsLost, the bad checksum in
// PayloadCorrupted.
func TestUDPCorruptedCombinesBothFailureModes(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	payload := []byte("combined failure modes test payload")
	send := func(seq uint32, corrupt bool) {
		if _, err := conn.Write(dataPacketWithChecksum(t, seq, payload, corrupt)); err != nil {
			t.Fatalf("send data packet %d: %v", seq, err)
		}
	}
	send(0, false)
	send(1, true)

	send(3, false)
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write(controlPacket(4, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)

	if r.PayloadCorrupted != 1 {
		t.Fatalf("PayloadCorrupted = %d, want 1", r.PayloadCorrupted)
	}
	if r.PacketsLost != 1 {
		t.Fatalf("PacketsLost = %d, want 1 (the skipped sequence number)", r.PacketsLost)
	}
	if r.PacketsReordered != 0 {
		t.Fatalf("PacketsReordered = %d, want 0", r.PacketsReordered)
	}
}

// The gap detector's high-water mark must only move forward. A reordered
// packet must not cause subsequent in-order packets to be counted as
// additional ordering errors.
func TestUDPSingleReorderDoesNotCascade(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	payload := []byte("synthetic reordered stream payload")
	send := func(seq uint32) {
		if _, err := conn.Write(dataPacketWithChecksum(t, seq, payload, false)); err != nil {
			t.Fatalf("send data packet %d: %v", seq, err)
		}
	}

	send(0)
	send(2)
	send(1)
	send(3)
	send(4)
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write(controlPacket(5, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)

	if r.PacketsReceived != 5 {
		t.Fatalf("PacketsReceived = %d, want 5 (every packet arrived, just out of order)", r.PacketsReceived)
	}
	if r.PacketsReordered != 1 {
		t.Fatalf("PacketsReordered = %d, want 1 (packet 2 arriving early, packet 1 arriving late); a buggy cascade would also flag packet 3", r.PacketsReordered)
	}
	if r.PacketsLost != 0 {
		t.Fatalf("PacketsLost = %d, want 0 (the late packet filled the one counted gap)", r.PacketsLost)
	}
}

// End-to-end invariant through the server's real JSON result: in one session
// the receiver must split a sequence gap, a reordered pair and a checksum
// failure into their three disjoint buckets, and the reported PacketLoss must
// equal that bucket sum over the sender's claimed count. The upload leg is
// exercised through socket -> classify -> Apply -> JSON -> TestResult, not
// UDPReceiveStats in isolation.
func TestUDPResultBucketsSumToPacketLoss(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	payload := []byte("bucket invariant end-to-end payload")
	send := func(seq uint32, corrupt bool) {
		if _, err := conn.Write(dataPacketWithChecksum(t, seq, payload, corrupt)); err != nil {
			t.Fatalf("send data packet %d: %v", seq, err)
		}
	}
	send(0, false)
	send(2, false)
	send(4, false)
	send(3, false)
	send(5, true)
	time.Sleep(50 * time.Millisecond)

	const claimedSent = 5
	if _, err := conn.Write(controlPacket(claimedSent, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)

	if r.PacketsLost != 1 || r.PacketsReordered != 1 || r.PayloadCorrupted != 1 {
		t.Fatalf("buckets lost/reordered/corrupted = %d/%d/%d, want 1/1/1",
			r.PacketsLost, r.PacketsReordered, r.PayloadCorrupted)
	}
	sum := r.PacketsLost + r.PacketsReordered + r.PayloadCorrupted
	if want := math.Round(100*float64(sum)/float64(claimedSent)*100) / 100; r.PacketLoss != want {
		t.Fatalf("PacketLoss = %v, want %v (round2 of 100*%d/%d)", r.PacketLoss, want, sum, claimedSent)
	}
}

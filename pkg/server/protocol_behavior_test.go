package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func startTestServer(t *testing.T) *Server {
	t.Helper()
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

func dialTestUDP(t *testing.T, s *Server) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.GetUDPPort()})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// sendUDPData sends n sequenced data packets of the UDP test protocol.
func sendUDPData(t *testing.T, conn *net.UDPConn, n int) {
	t.Helper()
	pkt := make([]byte, 64)
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(pkt[0:4], uint32(i))
		binary.BigEndian.PutUint32(pkt[4:8], 0)
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("send data packet: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)
}

// controlPacket builds the end-of-test control packet claiming `sent` data
// packets, padded to common.UDPControlPacketLen as every client pads it:
// the server answers no shorter control from any source. dscp < 0 marks the
// per-DSCP QoS field out of range (a plain UDP test); otherwise it is the
// DSCP under test.
func controlPacket(sent uint32, dscp int) []byte {
	b := make([]byte, common.UDPControlPacketLen)
	binary.BigEndian.PutUint32(b[0:4], sent)
	binary.BigEndian.PutUint32(b[4:8], common.FlagUDPControl)
	binary.BigEndian.PutUint32(b[8:12], sent)
	switch {
	case dscp < 0:
		binary.BigEndian.PutUint32(b[12:16], 0xFFFFFFFF)

	default:
		binary.BigEndian.PutUint32(b[12:16], uint32(dscp))
	}
	return b
}

// shortControlPacket is the bare 12-byte control a malformed sender
// might emit; the server must never answer it, whether or not the source
// has a session.
func shortControlPacket(sent uint32) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint32(b[0:4], sent)
	binary.BigEndian.PutUint32(b[4:8], common.FlagUDPControl)
	binary.BigEndian.PutUint32(b[8:12], sent)
	return b
}

// paddedControlPacket builds the control packet a client sends for a plain
// UDP test: padded to common.UDPControlPacketLen with the per-DSCP field
// set out of range so the server does not mistake it for a QoS test.
func paddedControlPacket(sent uint32) []byte {
	return controlPacket(sent, -1)
}

func readResult(t *testing.T, conn *net.UDPConn) common.TestResult {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 65536)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	var r common.TestResult
	if err := json.Unmarshal(buf[:n], &r); err != nil {
		t.Fatalf("parse result %q: %v", buf[:n], err)
	}
	return r
}

// UDP accounting must exclude the control packet and report exactly one
// lost data packet as loss.
func TestUDPControlPacketNotCountedAsReceived(t *testing.T) {
	s := startTestServer(t)

	t.Run("lossless", func(t *testing.T) {
		conn := dialTestUDP(t, s)
		sendUDPData(t, conn, 10)
		if _, err := conn.Write(controlPacket(10, -1)); err != nil {
			t.Fatal(err)
		}
		r := readResult(t, conn)
		if r.PacketsReceived != 10 {
			t.Fatalf("PacketsReceived = %d, want 10", r.PacketsReceived)
		}
		if r.PacketLoss != 0 {
			t.Fatalf("PacketLoss = %v, want 0", r.PacketLoss)
		}
		if r.BytesReceived != 10*64 {
			t.Fatalf("BytesReceived = %d, want %d (control packet excluded)", r.BytesReceived, 10*64)
		}
		if r.PacketsLost != 0 || r.PacketsReordered != 0 || r.PayloadCorrupted != 0 {
			t.Fatalf("buckets = lost %d / reordered %d / payload %d, want 0/0/0 on a lossless run", r.PacketsLost, r.PacketsReordered, r.PayloadCorrupted)
		}
	})

	t.Run("one lost packet", func(t *testing.T) {
		conn := dialTestUDP(t, s)
		sendUDPData(t, conn, 9)
		if _, err := conn.Write(controlPacket(10, -1)); err != nil {
			t.Fatal(err)
		}
		r := readResult(t, conn)
		if r.PacketsReceived != 9 {
			t.Fatalf("PacketsReceived = %d, want 9", r.PacketsReceived)
		}
		if r.PacketLoss != 10 {
			t.Fatalf("PacketLoss = %v, want 10 (one of ten lost)", r.PacketLoss)
		}
		if r.PacketsLost != 1 {
			t.Fatalf("PacketsLost = %d, want 1 (the one packet of ten that never arrived)", r.PacketsLost)
		}
		if r.PacketsReordered != 0 || r.PayloadCorrupted != 0 {
			t.Fatalf("PacketsReordered = %d, PayloadCorrupted = %d, want 0/0", r.PacketsReordered, r.PayloadCorrupted)
		}
	})

	t.Run("control packet alone", func(t *testing.T) {
		conn := dialTestUDP(t, s)
		if _, err := conn.Write(paddedControlPacket(5)); err != nil {
			t.Fatal(err)
		}
		r := readResult(t, conn)
		if r.PacketsReceived != 0 || r.PacketLoss != 100 {
			t.Fatalf("got received=%d loss=%v, want 0/100", r.PacketsReceived, r.PacketLoss)
		}
	})
}

// A retransmitted control packet (the client retries when the result
// datagram is lost) must yield the original result, not a fresh empty
// session's.
func TestUDPDuplicateControlPacketResendsCachedResult(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	sendUDPData(t, conn, 8)
	if _, err := conn.Write(controlPacket(8, -1)); err != nil {
		t.Fatal(err)
	}
	first := readResult(t, conn)
	if _, err := conn.Write(controlPacket(8, -1)); err != nil {
		t.Fatal(err)
	}
	second := readResult(t, conn)
	if first.PacketsReceived != 8 || second.PacketsReceived != 8 {
		t.Fatalf("results: first=%d second=%d, want 8/8", first.PacketsReceived, second.PacketsReceived)
	}
	if !first.StartTime.Equal(second.StartTime) {
		t.Fatalf("duplicate control packet produced a different result (%v vs %v)", first.StartTime, second.StartTime)
	}
}

// Untrusted burst sequence numbers must use bounded processing and stay out of statistics.
func TestBurstForgedSequenceIsBoundedAndExcluded(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	hdr := make([]byte, 24)
	send := func(seq, burst, dscp uint32) {
		binary.BigEndian.PutUint32(hdr[0:4], seq)
		binary.BigEndian.PutUint32(hdr[4:8], common.FlagQoSBurst)
		binary.BigEndian.PutUint32(hdr[8:12], burst)
		binary.BigEndian.PutUint32(hdr[12:16], dscp)
		binary.BigEndian.PutUint64(hdr[16:24], uint64(seq)+1)
		if _, err := conn.Write(hdr); err != nil {
			t.Fatal(err)
		}
	}
	send(0, 0, 46)
	send(0xFFFFFFFF, 0, 0)
	send(1, 0, 0)

	buf := make([]byte, 2048)
	for i := 0; i < 3; i++ {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := conn.ReadFromUDP(buf); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
	}
	if _, err := conn.Write(controlPacket(3, 0)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r := readResult(t, conn)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("result took %v: ordering analysis is not bounded", time.Since(start))
	}
	ordering, ok := r.QoSResults["ordering_server"].(map[string]interface{})
	if !ok {
		t.Fatalf("no ordering_server in %v", r.QoSResults)
	}
	if int(ordering["total"].(float64)) != 2 {
		t.Fatalf("ordering total = %v, want 2 (forged packet excluded)", ordering["total"])
	}
}

// The echo handler must answer both probes when they arrive together in one
// TCP segment.
func TestTCPEchoAnswersCoalescedProbes(t *testing.T) {
	s := startTestServer(t)
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	init := `{"type":"tcp","size":"","parallel":0,"duration":0,"buffer-size":0}` + "\n"
	if _, err := conn.Write([]byte(init)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.ReadBytes('\n'); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if _, err := conn.Write([]byte(`{"timestamp":1}` + "\n" + `{"timestamp":2}` + "\n")); err != nil {
		t.Fatal(err)
	}
	var got []int64
	for i := 0; i < 2; i++ {
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("response %d: %v (got %v so far)", i+1, err, got)
		}
		var resp struct {
			Timestamp int64 `json:"timestamp"`
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatal(err)
		}
		got = append(got, resp.Timestamp)
	}
	if got[0] != 1 || got[1] != 2 {
		t.Fatalf("echoed timestamps %v, want [1 2]", got)
	}
}

// A client that stops sending early (auto-mode convergence) and half-closes
// must still receive its result instead of the server silently dropping the
// connection on EOF.
func TestTCPUploadResultSentOnClientEOF(t *testing.T) {
	s := startTestServer(t)
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	init := `{"type":"tcp","size":"large","parallel":1,"duration":30,"buffer-size":0}` + "\n"
	if _, err := conn.Write([]byte(init)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.ReadBytes('\n'); err != nil {
		t.Fatalf("ack: %v", err)
	}
	payload := make([]byte, 100_000)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var result common.TestResult
	if err := json.NewDecoder(r).Decode(&result); err != nil {
		t.Fatalf("no result after client EOF: %v", err)
	}
	if result.BytesReceived != int64(len(payload)) {
		t.Fatalf("BytesReceived = %d, want %d", result.BytesReceived, len(payload))
	}
}

// QUIC throughput sessions must reach the throughput handler and return
// server byte and packet counts. Echo sessions use their own dedicated
// type.
func TestQUICSessionRouting(t *testing.T) {
	s := startTestServer(t)
	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"netsplain-quic"}} //nolint:gosec // test server
	dial := func(t *testing.T) *quic.Stream {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		t.Cleanup(cancel)
		sess, err := quic.DialAddr(ctx, s.quicListener.Addr().String(), tlsConf, nil)
		if err != nil {
			t.Fatalf("dial quic: %v", err)
		}
		t.Cleanup(func() { _ = sess.CloseWithError(0, "done") })
		stream, err := sess.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		return stream
	}

	t.Run("throughput", func(t *testing.T) {
		q := quicReady(t, dial(t), map[string]interface{}{
			"type": "quic", "size": "small", "duration": 5, "proto": common.QUICProtoVersion,
		})
		result := quicUpload(t, q, 1000)
		if result.BytesReceived != 1000 || result.PacketsReceived != 1 {
			t.Fatalf("server result bytes=%d packets=%d, want 1000/1", result.BytesReceived, result.PacketsReceived)
		}
		if result.Size != common.SmallTest {
			t.Fatalf("server result size = %q, want the requested small", result.Size)
		}
	})

	t.Run("echo", func(t *testing.T) {
		stream := dial(t)
		enc := json.NewEncoder(stream)
		dec := json.NewDecoder(stream)
		_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := enc.Encode(map[string]interface{}{"type": common.QUICEchoTest}); err != nil {
			t.Fatal(err)
		}
		var ack map[string]string
		if err := dec.Decode(&ack); err != nil || ack["status"] != "ready" {
			t.Fatalf("ack: %v %v", ack, err)
		}
		if err := enc.Encode(map[string]int64{"timestamp": 12345}); err != nil {
			t.Fatal(err)
		}
		var resp struct {
			Received  int64 `json:"received"`
			Timestamp int64 `json:"timestamp"`
		}
		if err := dec.Decode(&resp); err != nil || resp.Timestamp != 12345 || resp.Received == 0 {
			t.Fatalf("echo: %+v %v", resp, err)
		}
	})
}

func itoa(i int) string { return fmtInt(i) }

// Stopping the server must release every listener so it can be restarted on
// the same ports.
func TestServerRestartOnSamePorts(t *testing.T) {
	s := startTestServer(t)
	tcp, tls, udp, quicPort := s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort()
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	again := NewServer("127.0.0.1", tcp, tls, udp, quicPort, false, false, "", "")
	if err := again.Start(); err != nil {
		t.Fatalf("restart on the same ports failed: %v", err)
	}
	_ = again.Stop()
}

// A client feeding an endless, never-terminating JSON token must not make
// the parameter decoder buffer without bound; the server drops the
// connection once the cap is hit and keeps serving others.
func TestTCPControlMessageIsBounded(t *testing.T) {
	s := startTestServer(t)
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	junk := make([]byte, 1<<20)
	for i := range junk {
		junk[i] = 'a'
	}
	_, _ = conn.Write([]byte(`{"type":"`))
	deadline := time.Now().Add(20 * time.Second)
	closed := false
	for time.Now().Before(deadline) {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(junk); err != nil {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("server kept accepting an unbounded control message")
	}

	probe, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatalf("server unresponsive after oversized message: %v", err)
	}
	probe.Close()
}

// Stop() must close accepted connections so in-flight tests end with it.
func TestStopClosesAcceptedConnections(t *testing.T) {
	s := startTestServer(t)
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"type":"tcp","size":"large","parallel":1,"duration":600,"buffer-size":0}` + "\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.ReadBytes('\n'); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	for {
		if _, err := conn.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("connection still open 5s after Stop(): handlers were left running")
			}
			return
		}
	}
}

// A wildcard IPv6 bind must produce a dual-stack UDP socket like the TCP
// listeners, or IPv4 clients lose every UDP-based test.
func TestWildcardIPv6BindIsDualStackForUDP(t *testing.T) {
	s := NewServer("::", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Skipf("cannot bind [::]: %v", err)
	}
	defer func() { _ = s.Stop() }()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.GetUDPPort()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sendUDPData(t, conn, 3)
	if _, err := conn.Write(controlPacket(3, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)
	if r.PacketsReceived != 3 {
		t.Fatalf("IPv4 client got %d packets counted on a [::] server, want 3", r.PacketsReceived)
	}
}

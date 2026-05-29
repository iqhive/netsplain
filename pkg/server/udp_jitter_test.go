package server

import (
	"encoding/binary"
	"encoding/json"
	"github.com/iqhive/netsplain/pkg/common"
	"net"
	"testing"
	"time"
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

func TestUDPPayloadCorruptionIsDetected(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	payload := []byte("the quick brown fox jumps over the lazy dog")
	for i := uint32(0); i < 4; i++ {
		var pkt []byte
		switch {
		case i == 2:
			pkt = dataPacketWithChecksum(t, i, payload, true) // corrupted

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
	if r.Corrupted != 1 {
		t.Fatalf("Corrupted = %d, want 1 (no sequence discontinuity here, only the one corrupted payload)", r.Corrupted)
	}
}

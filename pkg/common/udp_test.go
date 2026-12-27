package common

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/rand"
	"net"
	"syscall"
	"testing"
	"time"
)

// dataPacket builds a UDP test data packet carrying a send timestamp and a
// correct (or, for corrupt=true, deliberately wrong) payload checksum, the
// wire format StampUDPDataPacket produces.
func dataPacket(seq uint32, payload []byte, sendTime time.Time, corrupt bool) []byte {
	pkt := make([]byte, UDPDataHeaderLen+len(payload))
	binary.BigEndian.PutUint32(pkt[0:4], seq)
	binary.BigEndian.PutUint32(pkt[4:8], FlagUDPTimestamp|FlagUDPChecksum)
	binary.BigEndian.PutUint64(pkt[8:16], uint64(sendTime.UnixNano()))
	copy(pkt[UDPDataHeaderLen:], payload)
	checksum := ChecksumUDPPayload(payload)
	if corrupt {
		checksum++
	}
	binary.BigEndian.PutUint32(pkt[16:20], checksum)
	return pkt
}

func observe(s *UDPReceiveStats, pkt []byte, now time.Time) {
	s.Observe(binary.BigEndian.Uint32(pkt[0:4]), binary.BigEndian.Uint32(pkt[4:8]), pkt, now)
}

// Both upload and download use disjoint receiver loss buckets: a checksum
// mismatch is PayloadCorrupted, a sequence gap is NeverArrived, and a late
// arrival is OutOfOrder. The high-water mark advances monotonically so one
// reordered datagram does not cause cascading loss counts.
func TestUDPReceiveStatsObserve(t *testing.T) {
	payload := []byte("the quick brown fox jumps over the lazy dog")
	now := time.Now()

	t.Run("checksum mismatch counted separately", func(t *testing.T) {
		var s UDPReceiveStats
		for i := uint32(0); i < 4; i++ {
			observe(&s, dataPacket(i, payload, now, i == 2), now)
		}
		var r TestResult
		s.Apply(&r)
		if r.PacketsReceived != 4 {
			t.Fatalf("PacketsReceived = %d, want 4 (a corrupted payload is still a received, in-sequence packet)", r.PacketsReceived)
		}
		if r.PayloadCorrupted != 1 {
			t.Fatalf("PayloadCorrupted = %d, want 1", r.PayloadCorrupted)
		}
		if r.BytesReceived != 4*int64(UDPDataHeaderLen+len(payload)) {
			t.Fatalf("BytesReceived = %d", r.BytesReceived)
		}
	})

	t.Run("gap is not payload corruption", func(t *testing.T) {
		var s UDPReceiveStats
		for _, seq := range []uint32{0, 2, 3} {
			observe(&s, dataPacket(seq, payload, now, false), now)
		}
		var r TestResult
		s.Apply(&r)
		if r.PayloadCorrupted != 0 {
			t.Fatalf("PayloadCorrupted = %d, want 0 (every checksum was correct)", r.PayloadCorrupted)
		}
		if r.PacketsLost != 1 || r.PacketsReordered != 0 {
			t.Fatalf("PacketsLost/PacketsReordered = %d/%d, want 1/0 for the sequence gap", r.PacketsLost, r.PacketsReordered)
		}
		if s.HighestSeq != 3 || s.ExpectedSeq != 4 {
			t.Fatalf("HighestSeq/ExpectedSeq = %d/%d, want 3/4", s.HighestSeq, s.ExpectedSeq)
		}
	})

	t.Run("both modes add up", func(t *testing.T) {
		var s UDPReceiveStats
		observe(&s, dataPacket(0, payload, now, false), now)
		observe(&s, dataPacket(1, payload, now, true), now)
		observe(&s, dataPacket(3, payload, now, false), now)
		var r TestResult
		s.Apply(&r)
		if r.PayloadCorrupted != 1 || r.PacketsLost != 1 {
			t.Fatalf("PayloadCorrupted/PacketsLost = %d/%d, want 1/1", r.PayloadCorrupted, r.PacketsLost)
		}
	})

	t.Run("single reorder does not cascade", func(t *testing.T) {
		var s UDPReceiveStats
		for _, seq := range []uint32{0, 2, 1, 3, 4} {
			observe(&s, dataPacket(seq, payload, now, false), now)
		}
		var r TestResult
		s.Apply(&r)
		if r.PacketsReceived != 5 {
			t.Fatalf("PacketsReceived = %d, want 5", r.PacketsReceived)
		}
		if r.PacketsLost != 0 || r.PacketsReordered != 1 || r.PayloadCorrupted != 0 {
			t.Fatalf("lost/reordered/corrupted = %d/%d/%d, want 0/1/0 (packet 1 filled packet 2's gap)",
				r.PacketsLost, r.PacketsReordered, r.PayloadCorrupted)
		}
		if s.HighestSeq != 4 {
			t.Fatalf("HighestSeq = %d, want 4 (a late packet must not move the mark back)", s.HighestSeq)
		}
	})

	// Senders number from 0, so everything below the first arrival went
	// missing before it: a policer that starts empty, or a NAT or ARP entry
	// being set up.
	t.Run("packets lost before the first arrival", func(t *testing.T) {
		var s UDPReceiveStats
		if s.Started() {
			t.Fatal("Started before any packet")
		}
		observe(&s, dataPacket(17, payload, now, false), now)
		if !s.Started() || s.Packets != 1 || s.ExpectedSeq != 18 || s.HighestSeq != 17 || s.NeverArrived != 17 {
			t.Fatalf("after first packet: %+v", s)
		}
		if !s.FirstAt.Equal(now) || !s.LastAt.Equal(now) {
			t.Fatalf("FirstAt/LastAt = %v/%v, want %v", s.FirstAt, s.LastAt, now)
		}
		if got := s.LossPct(18); got != 94.44 {
			t.Fatalf("LossPct(18) = %v, want 94.44 (17 of 18)", got)
		}

		observe(&s, dataPacket(16, payload, now, false), now)
		if s.NeverArrived != 16 || s.OutOfOrder != 1 {
			t.Fatalf("after 16 came late: NeverArrived/OutOfOrder = %d/%d, want 16/1", s.NeverArrived, s.OutOfOrder)
		}
	})

	t.Run("counted packets have no place in the sequence", func(t *testing.T) {
		var s UDPReceiveStats
		later := now.Add(time.Second)
		s.Count(24, now)
		s.Count(24, later)
		if !s.Started() || s.Packets != 2 || s.Bytes != 48 || !s.FirstAt.Equal(now) || !s.LastAt.Equal(later) {
			t.Fatalf("totals: %+v", s)
		}
		if s.NeverArrived != 0 || s.OutOfOrder != 0 || s.ExpectedSeq != 0 {
			t.Fatalf("counted packets moved the sequence accounting: %+v", s)
		}
	})

	t.Run("jitter from timestamps", func(t *testing.T) {
		var s UDPReceiveStats
		for i := uint32(0); i < 20; i++ {
			arrival := now.Add(time.Duration(i) * time.Millisecond)
			sendTime := arrival
			if i%2 == 1 {
				sendTime = arrival.Add(-5 * time.Millisecond)
			}
			observe(&s, dataPacket(i, payload, sendTime, false), arrival)
		}
		var r TestResult
		s.Apply(&r)
		if r.MeanJitter < 4.99 || r.MeanJitter > 5.01 {
			t.Fatalf("MeanJitter = %.3f ms, want 5 ms", r.MeanJitter)
		}
		if r.MaxJitter < r.MeanJitter || r.MinJitter > r.MeanJitter {
			t.Fatalf("jitter min/mean/max = %.3f/%.3f/%.3f inconsistent", r.MinJitter, r.MeanJitter, r.MaxJitter)
		}

		// Packets without the flag (random payload at [8:16]) must not
		// produce a jitter figure, and without the checksum flag no payload
		// corruption can be claimed.
		var plain UDPReceiveStats
		for i := uint32(0); i < 10; i++ {
			pkt := make([]byte, 64)
			binary.BigEndian.PutUint32(pkt[0:4], i)
			plain.Observe(i, 0, pkt, now)
		}
		var pr TestResult
		plain.Apply(&pr)
		if pr.MeanJitter != 0 || pr.PayloadCorrupted != 0 || pr.PacketsReceived != 10 {
			t.Fatalf("unflagged packets: %+v", pr)
		}
	})
}

func TestUDPReceiveStatsLossPct(t *testing.T) {
	s := UDPReceiveStats{NeverArrived: 2, OutOfOrder: 1}
	if got := s.LossPct(1000); got != 0.3 {
		t.Fatalf("LossPct(1000) = %v, want 0.3 (3 anomalies)", got)
	}
	if got := s.LossPct(0); got != 0 {
		t.Fatalf("LossPct(0) = %v, want 0 (nothing claimed)", got)
	}
	s = UDPReceiveStats{NeverArrived: 2}
	if got := s.LossPct(3); got != 66.67 {
		t.Fatalf("LossPct rounds to two decimals: got %v", got)
	}
	if got := (&UDPReceiveStats{}).LossPct(1000); got != 0 {
		t.Fatalf("LossPct with no anomalies = %v, want 0", got)
	}

	if got := (&UDPReceiveStats{NeverArrived: 5}).LossPct(2); got != 100 {
		t.Fatalf("LossPct(2) with 5 anomalies = %v, want clamped 100", got)
	}

	if got := (&UDPReceiveStats{NeverArrived: 1}).LossPct(10); got != 10 {
		t.Fatalf("LossPct(10) with 1 lost = %v, want 10", got)
	}
	if got := (&UDPReceiveStats{NeverArrived: 10}).LossPct(10); got != 100 {
		t.Fatalf("LossPct all lost = %v, want 100", got)
	}
}

func TestClampUDPPacketSize(t *testing.T) {
	if got := ClampUDPPacketSize(1); got != MinUDPPacketSize {
		t.Errorf("tiny size clamped to %d, want %d", got, MinUDPPacketSize)
	}
	if got := ClampUDPPacketSize(1_000_000); got != MaxUDPPacketSize {
		t.Errorf("huge size clamped to %d, want %d", got, MaxUDPPacketSize)
	}
	if got := ClampUDPPacketSize(1400); got != 1400 {
		t.Errorf("valid size changed to %d", got)
	}
}

// Very high bandwidths produced a zero pacing interval, which panics
// time.NewTicker.
func TestUDPPacketDelayNeverZero(t *testing.T) {
	if d := UDPPacketDelay(1_000_000, 64); d < time.Microsecond {
		t.Fatalf("delay %v below the 1µs floor", d)
	}
	if d := UDPPacketDelay(0, 64); d != 100*time.Millisecond {
		t.Fatalf("zero bandwidth: delay %v, want 100ms (10 pps floor)", d)
	}
	if d := UDPPacketDelay(1, 1000); d != time.Second/125 {
		t.Fatalf("1 Mbps @ 1000B: delay %v, want 8ms", d)
	}
}

func TestUDPPacketsDue(t *testing.T) {
	delay := time.Millisecond
	cases := []struct {
		elapsed time.Duration
		sent    uint32
		want    int
	}{
		{0, 0, 1},
		{10 * time.Millisecond, 10, 1},
		{10 * time.Millisecond, 4, 6},
		{time.Second, 0, MaxUDPCatchUp},
		{10 * time.Millisecond, 20, 1},
	}
	for _, tc := range cases {
		if got := UDPPacketsDue(tc.elapsed, delay, tc.sent); got != tc.want {
			t.Errorf("UDPPacketsDue(%v, %v, %d) = %d, want %d", tc.elapsed, delay, tc.sent, got, tc.want)
		}
	}
	if got := UDPPacketsDue(time.Second, 0, 0); got != 1 {
		t.Errorf("zero delay must send one packet, got %d", got)
	}
}

func TestIsUDPSendBackpressure(t *testing.T) {
	if !IsUDPSendBackpressure(&net.OpError{Op: "write", Err: syscall.ENOBUFS}) {
		t.Fatal("ENOBUFS must be treated as back-pressure")
	}
	if IsUDPSendBackpressure(&net.OpError{Op: "write", Err: syscall.ECONNREFUSED}) {
		t.Fatal("ECONNREFUSED is a hard error")
	}
}

// The upload control packet is padded so the server's reply never exceeds
// it, and a stamped data packet is accepted by the receiver rules unchanged.
func TestUDPControlAndDataPacketFormats(t *testing.T) {
	pkt := NewUDPControlPacket(42, 0xFFFFFFFF)
	if len(pkt) != UDPControlPacketLen || len(pkt) < MinUnsolicitedControlLen {
		t.Fatalf("control packet is %d bytes", len(pkt))
	}
	if binary.BigEndian.Uint32(pkt[0:4]) != 42 || binary.BigEndian.Uint32(pkt[4:8]) != FlagUDPControl ||
		binary.BigEndian.Uint32(pkt[8:12]) != 42 || binary.BigEndian.Uint32(pkt[12:16]) != 0xFFFFFFFF {
		t.Fatalf("control packet header = % x", pkt[:16])
	}

	data := make([]byte, 200)
	for i := range data {
		data[i] = byte(i)
	}
	before := time.Now()
	StampUDPDataPacket(data, 9)
	if binary.BigEndian.Uint32(data[0:4]) != 9 || binary.BigEndian.Uint32(data[4:8]) != FlagUDPTimestamp|FlagUDPChecksum {
		t.Fatalf("stamped header = % x", data[:8])
	}
	if ts := int64(binary.BigEndian.Uint64(data[8:16])); ts < before.UnixNano() || ts > time.Now().UnixNano() {
		t.Fatalf("stamped timestamp %d is not now", ts)
	}
	var s UDPReceiveStats
	observe(&s, data, time.Now())
	if s.PayloadCorrupted != 0 {
		t.Fatal("a freshly stamped packet failed its own checksum")
	}

	StampUDPDataPacket(make([]byte, 16), 1)
}

func TestUDPJitterApplyNeedsTwoSamples(t *testing.T) {
	var j UDPJitter
	var r TestResult
	j.Observe(1000)
	j.Apply(&r)
	if r.MeanJitter != 0 {
		t.Fatal("one sample cannot yield a jitter figure")
	}
	j.Observe(1000 + int64(2*time.Millisecond))
	j.Apply(&r)
	if r.MinJitter != 2 || r.MeanJitter != 2 || r.MaxJitter != 2 {
		t.Fatalf("jitter = %v/%v/%v ms, want 2/2/2", r.MinJitter, r.MeanJitter, r.MaxJitter)
	}
}

// Every download handshake message round-trips through its builder and
// parser at its pinned length; a parser rejects any other length and any
// other flag word; and no download flag can reach the upload control path.
func TestUDPDownloadMessagesRoundTrip(t *testing.T) {
	const token, nonce = uint64(0x0102030405060708), uint64(0xf0e0d0c0b0a09080)

	if UDPControlPacketLen != 512 || UDPDownloadChallengeLen != 32 || UDPDownloadKeepaliveLen != 32 || UDPDownloadEndLen != 48 {
		t.Fatalf("pinned lengths changed: %d/%d/%d/%d", UDPControlPacketLen, UDPDownloadChallengeLen, UDPDownloadKeepaliveLen, UDPDownloadEndLen)
	}

	req := UDPDownloadRequest{BandwidthMbps: 950, PayloadSize: 1400, DurationSeconds: 10, Nonce: nonce}
	m1 := BuildUDPDownloadRequest(req)
	if len(m1) != 512 {
		t.Fatalf("M1 is %d bytes, want 512", len(m1))
	}
	if got, ok := ParseUDPDownloadRequest(m1); !ok || got != req {
		t.Fatalf("M1 round trip = %+v, %v", got, ok)
	}
	if binary.BigEndian.Uint32(m1[0:4]) != 0 || !bytes.Equal(m1[28:], make([]byte, 512-28)) {
		t.Fatal("M1 must carry a zero sequence word and zero padding")
	}

	ch := UDPDownloadChallenge{Token: token, Nonce: nonce, GrantedBandwidthMbps: 900, GrantedDurationSeconds: 5}
	m2 := BuildUDPDownloadChallenge(ch)
	if len(m2) != 32 {
		t.Fatalf("M2 is %d bytes, want 32", len(m2))
	}
	if got, ok := ParseUDPDownloadChallenge(m2); !ok || got != ch {
		t.Fatalf("M2 round trip = %+v, %v", got, ok)
	}

	m3 := BuildUDPDownloadGo(token, nonce)
	if len(m3) != 512 {
		t.Fatalf("M3 is %d bytes, want 512", len(m3))
	}
	if tk, nc, ok := ParseUDPDownloadGo(m3); !ok || tk != token || nc != nonce {
		t.Fatalf("M3 round trip = %x/%x/%v", tk, nc, ok)
	}

	m4a := BuildUDPDownloadKeepalive(1234, token, nonce)
	if len(m4a) != 32 {
		t.Fatalf("M4a is %d bytes, want 32", len(m4a))
	}
	if rcv, tk, nc, ok := ParseUDPDownloadKeepalive(m4a); !ok || rcv != 1234 || tk != token || nc != nonce {
		t.Fatalf("M4a round trip = %d/%x/%x/%v", rcv, tk, nc, ok)
	}

	end := UDPDownloadEnd{PacketsSent: 88888, Status: UDPDownloadStatusLivenessStopped, BytesSent: 1 << 40, WindowNanos: 9_999_999_999, Token: token}
	m5 := BuildUDPDownloadEnd(end)
	if len(m5) != 48 {
		t.Fatalf("M5 is %d bytes, want 48", len(m5))
	}
	if got, ok := ParseUDPDownloadEnd(m5); !ok || got != end {
		t.Fatalf("M5 round trip = %+v, %v", got, ok)
	}
	if binary.BigEndian.Uint32(m5[0:4]) != end.PacketsSent {
		t.Fatal("M5 [0:4] must mirror PacketsSent like an upload control packet")
	}

	m6 := BuildUDPDownloadDone(4321, token, nonce)
	if len(m6) != 512 {
		t.Fatalf("M6 is %d bytes, want 512", len(m6))
	}
	if rcv, tk, nc, ok := ParseUDPDownloadDone(m6); !ok || rcv != 4321 || tk != token || nc != nonce {
		t.Fatalf("M6 round trip = %d/%x/%x/%v", rcv, tk, nc, ok)
	}
	if binary.BigEndian.Uint32(m6[8:12]) != 4321 || binary.BigEndian.Uint32(m6[12:16]) != 0xFFFFFFFF {
		t.Fatalf("M6 [8:16] = % x", m6[8:16])
	}

	for name, msg := range map[string][]byte{"M1": m1, "M2": m2, "M3": m3, "M4a": m4a, "M5": m5, "M6": m6} {
		short := msg[:len(msg)-1]
		long := append(append([]byte{}, msg...), 0)
		if parseAny(short) {
			t.Errorf("%s parser accepted a message one byte short", name)
		}
		if parseAny(long) {
			t.Errorf("%s parser accepted a message one byte long", name)
		}

		wrong := append([]byte{}, msg...)
		flags := binary.BigEndian.Uint32(wrong[4:8])
		binary.BigEndian.PutUint32(wrong[4:8], flags|FlagUDPControl)
		if parseAny(wrong) {
			t.Errorf("%s parser accepted an extra flag bit", name)
		}
	}

	if _, ok := ParseUDPDownloadRequest(m3); ok {
		t.Error("Request parser accepted a Go")
	}
	if _, _, ok := ParseUDPDownloadGo(m6); ok {
		t.Error("Go parser accepted a Done")
	}
	if _, ok := ParseUDPDownloadChallenge(m4a); ok {
		t.Error("Challenge parser accepted a Keepalive")
	}

	taken := FlagUDPControl | FlagUDPMTUProbe | FlagQoSBurst | FlagUDPTimestamp | FlagUDPChecksum
	if taken != 1|2|4|8|16 {
		t.Fatalf("upload flag set changed: %b", taken)
	}
	if FlagUDPDownloadAny&taken != 0 {
		t.Fatalf("download flags %b overlap upload flags %b", FlagUDPDownloadAny, taken)
	}
	for _, f := range []uint32{FlagUDPDownloadRequest, FlagUDPDownloadChallenge, FlagUDPDownloadGo, FlagUDPDownloadKeepalive, FlagUDPDownloadEnd, FlagUDPDownloadDone} {
		if f&FlagUDPControl != 0 || f&FlagUDPDownloadAny == 0 || f&(f-1) != 0 {
			t.Fatalf("download flag %b is not a single bit outside FlagUDPControl", f)
		}
	}
}

// parseAny reports whether any download parser accepts p.
func parseAny(p []byte) bool {
	if _, ok := ParseUDPDownloadRequest(p); ok {
		return true
	}
	if _, ok := ParseUDPDownloadChallenge(p); ok {
		return true
	}
	if _, _, ok := ParseUDPDownloadGo(p); ok {
		return true
	}
	if _, _, _, ok := ParseUDPDownloadKeepalive(p); ok {
		return true
	}
	if _, ok := ParseUDPDownloadEnd(p); ok {
		return true
	}
	if _, _, _, ok := ParseUDPDownloadDone(p); ok {
		return true
	}
	return false
}

// Clause (i) of the anti-amplification guarantee without depending on JSON
// sizes: both binary replies are smaller than the smallest request the
// server answers, and the requests that elicit them are full control size.
func TestUDPDownloadReplySizes(t *testing.T) {
	if UDPDownloadChallengeLen >= MinUnsolicitedControlLen {
		t.Fatalf("challenge %d B must be below the %d B request floor", UDPDownloadChallengeLen, MinUnsolicitedControlLen)
	}
	if UDPDownloadEndLen >= MinUnsolicitedControlLen {
		t.Fatalf("end record %d B must be below the %d B request floor", UDPDownloadEndLen, MinUnsolicitedControlLen)
	}
	if UDPControlPacketLen < MinUnsolicitedControlLen {
		t.Fatal("the request size must clear the floor the server enforces")
	}
	if UDPDownloadLivenessTimeout < 6*UDPDownloadKeepaliveInterval {
		t.Fatal("liveness must tolerate several lost keepalives, not one")
	}
}

// Each received datagram lands in exactly one of the three disjoint buckets.
// These cases pin the classification rules, including the precedence of
// corruption over reordering and the gap-fill transfer.
func TestUDPReceiveStatsBuckets(t *testing.T) {
	payload := []byte("bucket classification payload")
	now := time.Now()

	type step struct {
		seq     uint32
		corrupt bool
	}
	cases := []struct {
		name        string
		steps       []step
		lost        int64
		reordered   int64
		corrupted   int64
		expectedSeq uint32
		highestSeq  uint32
	}{
		{
			name:        "a gap of four adds four, not one",
			steps:       []step{{0, false}, {5, false}},
			lost:        4,
			expectedSeq: 6,
			highestSeq:  5,
		},
		{
			name:        "a late packet filling a counted gap moves one from lost to reordered",
			steps:       []step{{0, false}, {2, false}, {1, false}},
			reordered:   1,
			expectedSeq: 3,
			highestSeq:  2,
		},
		{
			name:        "two separate late packets fill two gaps",
			steps:       []step{{0, false}, {4, false}, {1, false}, {3, false}},
			lost:        1,
			reordered:   2,
			expectedSeq: 5,
			highestSeq:  4,
		},
		{
			name:        "a duplicate does not decrement lost",
			steps:       []step{{0, false}, {2, false}, {1, false}, {1, false}},
			reordered:   2,
			expectedSeq: 3,
			highestSeq:  2,
		},
		{
			name:        "a late checksum-bad packet filling a gap is corrupted only",
			steps:       []step{{0, false}, {2, false}, {1, true}},
			corrupted:   1,
			expectedSeq: 3,
			highestSeq:  2,
		},
		{
			name:        "a late checksum-bad duplicate is corrupted only",
			steps:       []step{{0, false}, {2, false}, {1, false}, {1, true}},
			reordered:   1,
			corrupted:   1,
			expectedSeq: 3,
			highestSeq:  2,
		},
		{
			name:        "an in-sequence checksum-bad packet is corrupted only",
			steps:       []step{{0, false}, {1, true}, {2, false}},
			corrupted:   1,
			expectedSeq: 3,
			highestSeq:  2,
		},
		{
			name:        "a forward checksum-bad packet adds both the gap and the corruption",
			steps:       []step{{0, false}, {3, true}},
			lost:        2,
			corrupted:   1,
			expectedSeq: 4,
			highestSeq:  3,
		},
		{
			name:        "numbers below the first arrival never arrived",
			steps:       []step{{17, false}},
			lost:        17,
			expectedSeq: 18,
			highestSeq:  17,
		},
		{
			name:        "a clean in-order stream is anomaly-free",
			steps:       []step{{0, false}, {1, false}, {2, false}, {3, false}},
			expectedSeq: 4,
			highestSeq:  3,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s UDPReceiveStats
			for _, st := range tc.steps {
				observe(&s, dataPacket(st.seq, payload, now, st.corrupt), now)
			}
			var r TestResult
			s.Apply(&r)
			if r.PacketsLost != tc.lost || r.PacketsReordered != tc.reordered || r.PayloadCorrupted != tc.corrupted {
				t.Fatalf("lost/reordered/corrupted = %d/%d/%d, want %d/%d/%d",
					r.PacketsLost, r.PacketsReordered, r.PayloadCorrupted, tc.lost, tc.reordered, tc.corrupted)
			}
			if s.ExpectedSeq != tc.expectedSeq || s.HighestSeq != tc.highestSeq {
				t.Fatalf("ExpectedSeq/HighestSeq = %d/%d, want %d/%d",
					s.ExpectedSeq, s.HighestSeq, tc.expectedSeq, tc.highestSeq)
			}
			if live := s.NeverArrived + s.OutOfOrder + s.PayloadCorrupted; live != tc.lost+tc.reordered+tc.corrupted {
				t.Fatalf("live bucket sum = %d, want %d", live, tc.lost+tc.reordered+tc.corrupted)
			}
		})
	}
}

// refReceiveStats is an unbounded reference implementation of the bucket
// rules. The bounded production tracker must agree with it whenever the
// sequence numbers stay inside the reorder window, which isolates the ring
// bookkeeping from the classification rules.
type refReceiveStats struct {
	started   bool
	expected  uint32
	missing   map[uint32]bool
	lost      int64
	reordered int64
	corrupted int64
}

func (r *refReceiveStats) observe(seq uint32, corrupt bool) {
	if !r.started {
		r.started = true
		r.expected = seq + 1
		if corrupt {
			r.corrupted++
		}
		return
	}
	switch {
	case seq == r.expected:
		if corrupt {
			r.corrupted++
		}
		r.expected = seq + 1
	case seq > r.expected:
		if r.missing == nil {
			r.missing = make(map[uint32]bool)
		}
		for s := r.expected; s < seq; s++ {
			r.missing[s] = true
			r.lost++
		}
		if corrupt {
			r.corrupted++
		}
		r.expected = seq + 1
	default:
		if r.missing[seq] {
			delete(r.missing, seq)
			r.lost--
			switch {
			case corrupt:
				r.corrupted++

			default:
				r.reordered++
			}
			return
		}
		switch {
		case corrupt:
			r.corrupted++

		default:
			r.reordered++
		}
	}
}

// Property check: over many random duplicate/reorder/gap streams the bounded
// production tracker matches the reference bucket counts, the sum equals the
// number of anomalous packets, and LossPct is exactly round2(100*sum/claimed).
func TestUDPReceiveStatsRandomExactness(t *testing.T) {
	payload := []byte("random exactness payload")
	now := time.Now()
	rng := rand.New(rand.NewSource(1))

	for trial := 0; trial < 200; trial++ {
		var s UDPReceiveStats
		ref := &refReceiveStats{}
		next := uint32(0)
		for i := 0; i < 400; i++ {
			var seq uint32
			switch rng.Intn(10) {
			case 0, 1:
				if next > 0 {
					seq = uint32(rng.Intn(int(next)))
				}
			case 2:
				seq = next + uint32(rng.Intn(4))
			default:
				seq = next
				next++
			}
			corrupt := rng.Intn(8) == 0
			observe(&s, dataPacket(seq, payload, now, corrupt), now)
			ref.observe(seq, corrupt)
		}

		if s.NeverArrived != ref.lost || s.OutOfOrder != ref.reordered || s.PayloadCorrupted != ref.corrupted {
			t.Fatalf("trial %d: buckets = %d/%d/%d, reference = %d/%d/%d",
				trial, s.NeverArrived, s.OutOfOrder, s.PayloadCorrupted, ref.lost, ref.reordered, ref.corrupted)
		}
		sum := s.NeverArrived + s.OutOfOrder + s.PayloadCorrupted
		var r TestResult
		s.Apply(&r)
		if r.PacketsLost != s.NeverArrived ||
			r.PacketsReordered != s.OutOfOrder || r.PayloadCorrupted != s.PayloadCorrupted {
			t.Fatalf("trial %d: Apply did not publish the buckets: %+v", trial, r)
		}
		claimed := uint32(s.Packets) + 7
		want := math.Round(100*float64(sum)/float64(claimed)*100) / 100
		if got := s.LossPct(claimed); got != want {
			t.Fatalf("trial %d: LossPct(%d) = %v, want %v", trial, claimed, got, want)
		}
	}
}

// The reorder tracker keeps only the most recent udpReorderWindow missing
// sequence numbers, so its memory cannot grow with a multi-million-packet
// test. A late arrival older than that window is still reordered, but it
// must not move a packet out of the lost bucket (there is no gap record left
// to fill).
func TestUDPReceiveStatsReorderWindowIsBounded(t *testing.T) {
	payload := []byte("window bound payload")
	now := time.Now()

	var s UDPReceiveStats
	observe(&s, dataPacket(0, payload, now, false), now)

	high := uint32(udpReorderWindow + 100)
	observe(&s, dataPacket(high, payload, now, false), now)
	if s.NeverArrived != int64(high)-1 {
		t.Fatalf("NeverArrived = %d, want %d (the full gap)", s.NeverArrived, int64(high)-1)
	}
	if len(s.missing) != udpReorderWindow {
		t.Fatalf("tracker holds %d entries, want the bounded %d", len(s.missing), udpReorderWindow)
	}

	inside := high - 1
	before := s.NeverArrived
	observe(&s, dataPacket(inside, payload, now, false), now)
	if s.NeverArrived != before-1 || s.OutOfOrder != 1 {
		t.Fatalf("in-window fill: NeverArrived/OutOfOrder = %d/%d, want %d/1", s.NeverArrived, s.OutOfOrder, before-1)
	}

	before = s.NeverArrived
	observe(&s, dataPacket(5, payload, now, false), now)
	if s.NeverArrived != before || s.OutOfOrder != 2 {
		t.Fatalf("out-of-window arrival: NeverArrived/OutOfOrder = %d/%d, want %d/2", s.NeverArrived, s.OutOfOrder, before)
	}
}

// The plain-UDP upload result can answer a control-only source. Its encoded
// size must remain below 600 bytes even at high counter values, bounding
// amplification relative to MinUnsolicitedControlLen. The download handshake
// uses separate messages.
func TestUDPUploadResultSizeIsBounded(t *testing.T) {
	start := time.Date(2020, 1, 1, 12, 34, 56, 789012345, time.FixedZone("X", -7*3600))
	end := start.Add(3600*time.Second + 999*time.Millisecond)
	const bytesPerSecond = 10_000_000_000 / 8
	var stats UDPReceiveStats
	stats.Bytes = bytesPerSecond * 3600
	stats.Packets = stats.Bytes / 20
	stats.PayloadCorrupted = stats.Packets / 7
	stats.Jitter = UDPJitter{count: 3, sum: 3 * 123456789, min: 12345678, max: 987654321}
	r := TestResult{Type: UDPTest, StartTime: start, EndTime: end, Duration: end.Sub(start).Seconds()}
	stats.Apply(&r)
	r.PacketLoss = stats.LossPct(uint32(stats.Packets) + 12345)

	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 600 {
		t.Fatalf("bounded upload result is %d bytes: %s", len(body), body)
	}
	if len(body) <= MinUnsolicitedControlLen {
		t.Logf("bounded upload result is only %d bytes (below the %d B floor)", len(body), MinUnsolicitedControlLen)
	}
}

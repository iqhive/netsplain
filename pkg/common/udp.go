package common

import (
	"encoding/binary"
	"errors"
	"math"
	"syscall"
	"time"
)

// UDP test packets carry a UDPDataHeaderLen-byte header; the maximum is the
// largest UDP payload that fits an IPv4 datagram.
const (
	MinUDPPacketSize = UDPDataHeaderLen
	MaxUDPPacketSize = 65507
)

// ClampUDPPacketSize bounds a requested UDP payload size to a sendable
// datagram that still carries the sequence/flags header. The server applies
// it to a download request too, so a client can never make it allocate or
// send an unsendable size.
func ClampUDPPacketSize(size int) int {
	if size < MinUDPPacketSize {
		return MinUDPPacketSize
	}
	if size > MaxUDPPacketSize {
		return MaxUDPPacketSize
	}
	return size
}

// UDPPacketDelay converts a target bandwidth (Mbps) and packet size into the
// inter-packet pacing interval, never below 1µs (a zero interval panics
// time.NewTicker) and never above the 10 packets/s floor.
func UDPPacketDelay(bandwidthMbps int, packetSize int) time.Duration {
	if packetSize <= 0 {
		packetSize = 1
	}
	bitsPerSecond := float64(bandwidthMbps) * 1_000_000
	bitsPerPacket := float64(packetSize * 8)
	packetsPerSecond := bitsPerSecond / bitsPerPacket
	if packetsPerSecond < 10 {
		packetsPerSecond = 10
	}
	delay := time.Duration(float64(time.Second) / packetsPerSecond)
	if delay < time.Microsecond {
		delay = time.Microsecond
	}
	return delay
}

// MaxUDPCatchUp bounds how many packets one ticker wake-up may send when
// catching up with the pacing schedule.
const MaxUDPCatchUp = 64

// UDPPacketsDue returns how many packets the pacing schedule has fallen
// behind by after elapsed time (at least one per wake-up, at most
// MaxUDPCatchUp).
func UDPPacketsDue(elapsed time.Duration, delay time.Duration, sent uint32) int {
	if delay <= 0 {
		return 1
	}
	scheduled := int64(elapsed / delay)
	due := scheduled - int64(sent)
	if due < 1 {
		return 1
	}
	if due > MaxUDPCatchUp {
		return MaxUDPCatchUp
	}
	return int(due)
}

// UDPSendBackoff is the pause after a UDP send hit local back-pressure.
const UDPSendBackoff = 100 * time.Microsecond

// IsUDPSendBackpressure reports whether a UDP send failed only because the
// local interface output queue was full. darwin/FreeBSD return ENOBUFS from
// sendto in that case (Linux masks it for UDP sockets without IP_RECVERR);
// the datagram never left the host, so it is back-pressure, not a failure
// of the test.
func IsUDPSendBackpressure(err error) bool {
	return errors.Is(err, syscall.ENOBUFS)
}

// NewUDPControlPacket builds the end-of-test control packet claiming sent
// data packets, with dscp in the per-DSCP QoS field at [12:16]. It
// is padded to UDPControlPacketLen: the server only answers a control packet
// from an address it has received no data from when the request is at least
// as large as its reply, which keeps the reply from being usable as an
// amplification reflector while still letting a test whose data packets
// were all lost obtain its 100%-loss result.
func NewUDPControlPacket(sent uint32, dscp uint32) []byte {
	control := make([]byte, UDPControlPacketLen)
	binary.BigEndian.PutUint32(control[0:4], sent)
	binary.BigEndian.PutUint32(control[4:8], FlagUDPControl)
	binary.BigEndian.PutUint32(control[8:12], sent)
	binary.BigEndian.PutUint32(control[12:16], dscp)
	return control
}

// StampUDPDataPacket writes the sequence number, the timestamp and checksum
// flags, the send time and a payload checksum into a data packet header (see
// FlagUDPTimestamp / FlagUDPChecksum). The receiver derives interarrival
// jitter from the timestamp and, from the checksum, tells a genuinely
// corrupted payload apart from a merely missing or reordered packet. Both
// the client (upload) and the server (download) stamp with their own clock;
// the RFC 3550 jitter uses transit differences, so the clock offset cancels.
func StampUDPDataPacket(packet []byte, seq uint32) {
	binary.BigEndian.PutUint32(packet[0:4], seq)
	binary.BigEndian.PutUint32(packet[4:8], FlagUDPTimestamp|FlagUDPChecksum)
	binary.BigEndian.PutUint64(packet[8:16], uint64(time.Now().UnixNano()))
	if len(packet) >= UDPDataHeaderLen {
		checksum := ChecksumUDPPayload(packet[UDPDataHeaderLen:])
		binary.BigEndian.PutUint32(packet[16:20], checksum)
	}
}

// UDPJitter accumulates interarrival jitter for one UDP leg from the one-way
// transit time (arrival - send timestamp) of consecutive data packets, as in
// RFC 3550 §6.4.1. The clock offset between the two hosts is constant over a
// test, so it cancels in the transit differences and no clock
// synchronisation is required.
type UDPJitter struct {
	have        bool
	prevTransit int64 // nanoseconds
	estimate    float64
	sum         float64
	min         float64
	max         float64
	count       int64
}

// Observe feeds one packet's transit time in nanoseconds.
func (j *UDPJitter) Observe(transit int64) {
	if j.have {
		d := math.Abs(float64(transit - j.prevTransit))
		j.estimate += (d - j.estimate) / 16
		j.sum += d
		j.count++
		if d > j.max {
			j.max = d
		}
		if j.count == 1 || d < j.min {
			j.min = d
		}
	}
	j.have = true
	j.prevTransit = transit
}

// Apply fills the result's jitter fields (milliseconds) when at least one
// interarrival difference was observed.
func (j *UDPJitter) Apply(r *TestResult) {
	if j.count == 0 {
		return
	}
	ms := 1 / float64(time.Millisecond)
	r.MinJitter = j.min * ms
	r.MeanJitter = j.sum / float64(j.count) * ms
	r.MaxJitter = j.max * ms
}

// udpReorderWindow bounds the receiver's reorder bookkeeping to a fixed
// number of missing sequence numbers. Only a late packet within this distance
// of the high-water mark can still fill a gap already charged to
// NeverArrived; anything older is reported as plain reordering. Keeping the
// window fixed means a multi-million-packet test (or one huge forward jump)
// cannot grow the tracker's memory without bound. It must be a power of two,
// since it is used as a ring mask.
const (
	udpReorderWindow = 4096
	udpReorderMask   = udpReorderWindow - 1
	// udpMissingNone marks an empty ring slot and cannot equal a real sequence
	// number, including zero. This prevents replays from matching an empty
	// slot.
	udpMissingNone = int64(-1)
)

// UDPReceiveStats is the receiver-side accounting of one UDP test leg,
// shared by the server (upload) and the client (download) so both legs are
// judged by exactly the same rules.
//
// Every anomalous received datagram is classified into exactly one of three
// disjoint buckets, so their sum is the leg's packet-loss count. A clean,
// in-order, checksum-valid datagram belongs to no bucket:
//   - NeverArrived: sequence numbers that never arrived; a gap counts its
//     full size, not one per discontinuity.
//   - OutOfOrder: packets behind the high-water mark that did not fill a
//     gap already charged to NeverArrived (duplicates included).
//   - PayloadCorrupted: packets whose stamped checksum does not match,
//     whatever their position. Corruption takes precedence over reordering,
//     so such a packet is never also counted as OutOfOrder.
type UDPReceiveStats struct {
	Bytes   int64
	Packets int64
	// ExpectedSeq is a high-water mark (one past the highest sequence number
	// seen), not a strict "next packet" pointer; HighestSeq is that highest
	// number itself, which a client falls back to when the server's own sent
	// count never arrives.
	ExpectedSeq uint32
	HighestSeq  uint32
	// NeverArrived, OutOfOrder and PayloadCorrupted are the disjoint buckets
	// described above.
	NeverArrived     int64
	OutOfOrder       int64
	PayloadCorrupted int64
	Jitter           UDPJitter
	FirstAt, LastAt  time.Time
	started          bool
	// missing is a ring of the most recent udpReorderWindow missing
	// sequence numbers, indexed by seq&udpReorderMask; the sentinel -1 means
	// "not currently tracked" (zero cannot: sequence 0 is a valid entry). It
	// is allocated only once a gap is seen.
	missing []int64
}

// Observe assigns each packet to a disjoint anomaly bucket. The first
// seeds the sequence mark; forward gaps count as NeverArrived. A late
// arrival counts as OutOfOrder and clears its gap entry if retained.
// The high-water mark is monotonic. Checksum failures take precedence over
// ordering. Timestamps and checksums require their corresponding flags.
func (s *UDPReceiveStats) Observe(seq, flags uint32, pkt []byte, now time.Time) {
	n := len(pkt)
	corrupt := false
	if flags&FlagUDPChecksum != 0 && n >= UDPDataHeaderLen {
		want := binary.BigEndian.Uint32(pkt[16:20])
		corrupt = ChecksumUDPPayload(pkt[UDPDataHeaderLen:n]) != want
	}

	switch {
	case !s.started:
		s.started = true
		s.FirstAt = now
		s.ExpectedSeq = seq + 1
		s.HighestSeq = seq
		s.Bytes = int64(n)
		s.Packets = 1
		if corrupt {
			s.PayloadCorrupted++
		}

	default:
		s.Bytes += int64(n)
		s.Packets++
		s.classify(seq, corrupt)
	}
	s.LastAt = now

	if flags&FlagUDPTimestamp != 0 && n >= 16 {
		sendTime := int64(binary.BigEndian.Uint64(pkt[8:16]))
		s.Jitter.Observe(now.UnixNano() - sendTime)
	}
}

// classify places one already-clean-or-corrupt arrival into a single bucket.
func (s *UDPReceiveStats) classify(seq uint32, corrupt bool) {
	switch {
	case seq == s.ExpectedSeq:
		if corrupt {
			s.PayloadCorrupted++
		}
		s.ExpectedSeq = seq + 1
		s.HighestSeq = seq
	case seq > s.ExpectedSeq:
		s.NeverArrived += int64(seq - s.ExpectedSeq)
		s.recordMissing(s.ExpectedSeq, seq)
		if corrupt {
			s.PayloadCorrupted++
		}
		s.ExpectedSeq = seq + 1
		s.HighestSeq = seq
	default:
		if s.consumeMissing(seq) {
			s.NeverArrived--
			switch {
			case corrupt:
				s.PayloadCorrupted++

			default:
				s.OutOfOrder++
			}
			return
		}

		switch {
		case corrupt:
			s.PayloadCorrupted++

		default:
			s.OutOfOrder++
		}
	}
}

// recordMissing notes that every sequence number in [from, to) is missing,
// keeping only the most recent udpReorderWindow of them so the tracker stays
// bounded no matter how large the jump.
func (s *UDPReceiveStats) recordMissing(from, to uint32) {
	if s.missing == nil {
		s.missing = make([]int64, udpReorderWindow)
		for i := range s.missing {
			s.missing[i] = udpMissingNone
		}
	}
	if to-from > udpReorderWindow {
		from = to - udpReorderWindow
	}
	for seq := from; seq < to; seq++ {
		s.missing[seq&udpReorderMask] = int64(seq)
	}
}

// consumeMissing reports whether seq is one of the tracked missing sequence
// numbers and, if so, clears it.
func (s *UDPReceiveStats) consumeMissing(seq uint32) bool {
	if s.missing == nil {
		return false
	}
	slot := seq & udpReorderMask
	if s.missing[slot] != int64(seq) {
		return false
	}
	s.missing[slot] = udpMissingNone
	return true
}

// Started reports whether at least one data packet was observed.
func (s *UDPReceiveStats) Started() bool { return s.started }

// LossPct is the loss percentage against the sender's claimed packet count:
// the sum of the three disjoint anomaly buckets, rounded to two decimals; 0
// when the sender claimed nothing. The result is clamped to [0, 100]: when
// the claim is smaller than the anomalies the receiver observed (heavy
// duplicates or a forged high sequence number), the raw ratio would exceed
// 100 and a displayed PacketLoss must never do so.
func (s *UDPReceiveStats) LossPct(claimedSent uint32) float64 {
	if claimedSent == 0 {
		return 0
	}
	anomalies := s.NeverArrived + s.OutOfOrder + s.PayloadCorrupted
	loss := 100.0 * float64(anomalies) / float64(claimedSent)
	if loss < 0 {
		loss = 0
	}
	if loss > 100 {
		loss = 100
	}
	return math.Round(loss*100) / 100
}

// Apply fills the receiver-side fields of r with the three disjoint buckets.
func (s *UDPReceiveStats) Apply(r *TestResult) {
	r.BytesReceived = s.Bytes
	r.PacketsReceived = s.Packets
	r.PacketsLost = s.NeverArrived
	r.PacketsReordered = s.OutOfOrder
	r.PayloadCorrupted = s.PayloadCorrupted
	s.Jitter.Apply(r)
}

// UDPDownloadRequest is M1: the client's ask for the reverse stream.
type UDPDownloadRequest struct {
	BandwidthMbps   uint32
	PayloadSize     uint32
	DurationSeconds uint32
	Nonce           uint64
}

// BuildUDPDownloadRequest encodes M1 (UDPControlPacketLen bytes).
func BuildUDPDownloadRequest(r UDPDownloadRequest) []byte {
	p := make([]byte, UDPControlPacketLen)
	binary.BigEndian.PutUint32(p[4:8], FlagUDPDownloadRequest)
	binary.BigEndian.PutUint32(p[8:12], r.BandwidthMbps)
	binary.BigEndian.PutUint32(p[12:16], r.PayloadSize)
	binary.BigEndian.PutUint32(p[16:20], r.DurationSeconds)
	binary.BigEndian.PutUint64(p[20:28], r.Nonce)
	return p
}

// ParseUDPDownloadRequest decodes M1; it requires the exact length and flag
// word, so a padded-out upload control or a truncated request never passes.
func ParseUDPDownloadRequest(p []byte) (UDPDownloadRequest, bool) {
	if len(p) != UDPControlPacketLen || binary.BigEndian.Uint32(p[4:8]) != FlagUDPDownloadRequest {
		return UDPDownloadRequest{}, false
	}
	return UDPDownloadRequest{
		BandwidthMbps:   binary.BigEndian.Uint32(p[8:12]),
		PayloadSize:     binary.BigEndian.Uint32(p[12:16]),
		DurationSeconds: binary.BigEndian.Uint32(p[16:20]),
		Nonce:           binary.BigEndian.Uint64(p[20:28]),
	}, true
}

// UDPDownloadChallenge is M2: the server's token and grant. A zero
// GrantedBandwidthMbps means refused (busy); the client then sends no Go.
type UDPDownloadChallenge struct {
	Token                  uint64
	Nonce                  uint64
	GrantedBandwidthMbps   uint32
	GrantedDurationSeconds uint32
}

// BuildUDPDownloadChallenge encodes M2 (UDPDownloadChallengeLen bytes).
func BuildUDPDownloadChallenge(c UDPDownloadChallenge) []byte {
	p := make([]byte, UDPDownloadChallengeLen)
	binary.BigEndian.PutUint32(p[4:8], FlagUDPDownloadChallenge)
	binary.BigEndian.PutUint64(p[8:16], c.Token)
	binary.BigEndian.PutUint64(p[16:24], c.Nonce)
	binary.BigEndian.PutUint32(p[24:28], c.GrantedBandwidthMbps)
	binary.BigEndian.PutUint32(p[28:32], c.GrantedDurationSeconds)
	return p
}

// ParseUDPDownloadChallenge decodes M2 (exact length and flag word).
func ParseUDPDownloadChallenge(p []byte) (UDPDownloadChallenge, bool) {
	if len(p) != UDPDownloadChallengeLen || binary.BigEndian.Uint32(p[4:8]) != FlagUDPDownloadChallenge {
		return UDPDownloadChallenge{}, false
	}
	return UDPDownloadChallenge{
		Token:                  binary.BigEndian.Uint64(p[8:16]),
		Nonce:                  binary.BigEndian.Uint64(p[16:24]),
		GrantedBandwidthMbps:   binary.BigEndian.Uint32(p[24:28]),
		GrantedDurationSeconds: binary.BigEndian.Uint32(p[28:32]),
	}, true
}

// BuildUDPDownloadGo encodes M3 (UDPControlPacketLen bytes): the token echo
// that proves the requester can receive at its claimed address.
func BuildUDPDownloadGo(token, nonce uint64) []byte {
	p := make([]byte, UDPControlPacketLen)
	binary.BigEndian.PutUint32(p[4:8], FlagUDPDownloadGo)
	binary.BigEndian.PutUint64(p[8:16], token)
	binary.BigEndian.PutUint64(p[16:24], nonce)
	return p
}

// ParseUDPDownloadGo decodes M3 (exact length and flag word).
func ParseUDPDownloadGo(p []byte) (token, nonce uint64, ok bool) {
	if len(p) != UDPControlPacketLen || binary.BigEndian.Uint32(p[4:8]) != FlagUDPDownloadGo {
		return 0, 0, false
	}
	return binary.BigEndian.Uint64(p[8:16]), binary.BigEndian.Uint64(p[16:24]), true
}

// BuildUDPDownloadKeepalive encodes M4a (UDPDownloadKeepaliveLen bytes).
func BuildUDPDownloadKeepalive(received uint32, token, nonce uint64) []byte {
	p := make([]byte, UDPDownloadKeepaliveLen)
	binary.BigEndian.PutUint32(p[0:4], received)
	binary.BigEndian.PutUint32(p[4:8], FlagUDPDownloadKeepalive)
	binary.BigEndian.PutUint64(p[8:16], token)
	binary.BigEndian.PutUint64(p[16:24], nonce)
	return p
}

// ParseUDPDownloadKeepalive decodes M4a (exact length and flag word).
func ParseUDPDownloadKeepalive(p []byte) (received uint32, token, nonce uint64, ok bool) {
	if len(p) != UDPDownloadKeepaliveLen || binary.BigEndian.Uint32(p[4:8]) != FlagUDPDownloadKeepalive {
		return 0, 0, 0, false
	}
	return binary.BigEndian.Uint32(p[0:4]), binary.BigEndian.Uint64(p[8:16]), binary.BigEndian.Uint64(p[16:24]), true
}

// UDPDownloadEnd is M5: the server's complete sender-side view of the
// download leg. There is no JSON download result on UDP; this record is it,
// which keeps the reply to Done at 48 bytes.
type UDPDownloadEnd struct {
	PacketsSent uint32
	Status      uint32
	BytesSent   uint64
	WindowNanos uint64
	Token       uint64
}

// BuildUDPDownloadEnd encodes M5 (UDPDownloadEndLen bytes).
func BuildUDPDownloadEnd(e UDPDownloadEnd) []byte {
	p := make([]byte, UDPDownloadEndLen)
	binary.BigEndian.PutUint32(p[0:4], e.PacketsSent)
	binary.BigEndian.PutUint32(p[4:8], FlagUDPDownloadEnd)
	binary.BigEndian.PutUint32(p[8:12], e.PacketsSent)
	binary.BigEndian.PutUint32(p[12:16], e.Status)
	binary.BigEndian.PutUint64(p[16:24], e.BytesSent)
	binary.BigEndian.PutUint64(p[24:32], e.WindowNanos)
	binary.BigEndian.PutUint64(p[32:40], e.Token)
	return p
}

// ParseUDPDownloadEnd decodes M5 (exact length and flag word).
func ParseUDPDownloadEnd(p []byte) (UDPDownloadEnd, bool) {
	if len(p) != UDPDownloadEndLen || binary.BigEndian.Uint32(p[4:8]) != FlagUDPDownloadEnd {
		return UDPDownloadEnd{}, false
	}
	return UDPDownloadEnd{
		PacketsSent: binary.BigEndian.Uint32(p[8:12]),
		Status:      binary.BigEndian.Uint32(p[12:16]),
		BytesSent:   binary.BigEndian.Uint64(p[16:24]),
		WindowNanos: binary.BigEndian.Uint64(p[24:32]),
		Token:       binary.BigEndian.Uint64(p[32:40]),
	}, true
}

// BuildUDPDownloadDone encodes M6 (UDPControlPacketLen bytes). [12:16] is
// 0xFFFFFFFF, mirroring the "no DSCP" marker of the upload control packet.
func BuildUDPDownloadDone(received uint32, token, nonce uint64) []byte {
	p := make([]byte, UDPControlPacketLen)
	binary.BigEndian.PutUint32(p[0:4], received)
	binary.BigEndian.PutUint32(p[4:8], FlagUDPDownloadDone)
	binary.BigEndian.PutUint32(p[8:12], received)
	binary.BigEndian.PutUint32(p[12:16], 0xFFFFFFFF)
	binary.BigEndian.PutUint64(p[16:24], token)
	binary.BigEndian.PutUint64(p[24:32], nonce)
	return p
}

// ParseUDPDownloadDone decodes M6 (exact length and flag word).
func ParseUDPDownloadDone(p []byte) (received uint32, token, nonce uint64, ok bool) {
	if len(p) != UDPControlPacketLen || binary.BigEndian.Uint32(p[4:8]) != FlagUDPDownloadDone {
		return 0, 0, 0, false
	}
	return binary.BigEndian.Uint32(p[0:4]), binary.BigEndian.Uint64(p[16:24]), binary.BigEndian.Uint64(p[24:32]), true
}

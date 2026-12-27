package common

import (
	"bufio"
	"hash/crc32"
	"time"
)

// UDP test datagram layout shared by the client and the server.
//
//	[0:4]   sequence number (control packets: total data packets sent)
//	[4:8]   flags
//	[8:16]  send timestamp, UnixNano (data packets carrying FlagUDPTimestamp)
//	[16:20] CRC32 (IEEE) of the payload at [20:] (data packets carrying
//	        FlagUDPChecksum); see ChecksumUDPPayload.
//
// Control packets additionally carry the total packet count at [8:12] and,
// for the per-DSCP QoS test, the DSCP under test at [12:16].
//
// The download leg of a bidirectional UDP test rides on the same connected
// client socket after the upload result (R1) has been delivered. It is a
// token handshake (builders and parsers in udp.go; all integers big-endian):
//
//	M1 Request   C->S 512 B  [0:4]=0 | [4:8]=FlagUDPDownloadRequest | [8:12]=bandwidth Mbps |
//	                         [12:16]=datagram size | [16:20]=duration s | [20:28]=nonce | [28:512]=0
//	M2 Challenge S->C  32 B  [0:4]=0 | [4:8]=FlagUDPDownloadChallenge | [8:16]=token | [16:24]=nonce |
//	                         [24:28]=granted bandwidth Mbps (0 = refused/busy) | [28:32]=granted duration s
//	M3 Go        C->S 512 B  [0:4]=0 | [4:8]=FlagUDPDownloadGo | [8:16]=token | [16:24]=nonce | [24:512]=0
//	M4 data      S->C  size  the data layout above: seq from 0, FlagUDPTimestamp|FlagUDPChecksum,
//	                         server-clock UnixNano, CRC32, random payload
//	M4a Keepalive C->S 32 B  [0:4]=packets received | [4:8]=FlagUDPDownloadKeepalive | [8:16]=token |
//	                         [16:24]=nonce | [24:32]=0
//	M5 End       S->C  48 B  [0:4]=packetsSent | [4:8]=FlagUDPDownloadEnd | [8:12]=packetsSent |
//	                         [12:16]=status | [16:24]=bytesSent | [24:32]=send window ns | [32:40]=token | [40:48]=0
//	M6 Done      C->S 512 B  [0:4]=packetsReceived | [4:8]=FlagUDPDownloadDone | [8:12]=packetsReceived |
//	                         [12:16]=0xFFFFFFFF | [16:24]=token | [24:32]=nonce | [32:512]=0
//	reply to M6  S->C  48 B  the session's cached M5 record, byte for byte
//
// Why the handshake is shaped this way (the server enforces every clause):
//
//  1. An unvalidated source gains next to nothing by having replies sent
//     elsewhere. Every C->S message that gets a reply is at least
//     MinUnsolicitedControlLen; M2 (32 B) and M5 (48 B) are smaller than
//     the message they answer. R1 (JSON) can be larger than its control
//     packet, so the server keeps count, and sends an address no more than
//     half as much again as it has sent (UDPReplyCredit). M3 and M4a elicit
//     no datagram directly.
//  2. Bulk data flows only after return-routability proof: the token is
//     sent solely to the requesting AddrPort and must come back from that
//     same AddrPort in a Go, compared in constant time together with the
//     nonce; it is single-use and expires unused after 10 s.
//  3. Retries are idempotent: a repeated M1 with the same nonce returns the
//     same token and starts nothing; repeated Go/Done are ignored/answered
//     from the cached End, so control retries can never multiply streams.
//  4. Even a validated stream is bounded: MaxUDPDownloadBandwidthMbps,
//     MaxTestDurationSeconds, MaxUDPPacketSize, one stream per AddrPort,
//     per-IP and global slot caps, and it stops UDPDownloadLivenessTimeout
//     after the last keepalive. A slot is taken at the Go, never at the
//     request, so an unvalidated source cannot consume admission capacity
//     (a Go that finds no slot is answered with a 48 B busy End).
//  5. Lifecycle: session eviction, the janitor and server Stop cancel
//     senders, and Stop waits for them after closing the socket.
//  6. Never combined with an inflated result: the challenge is its own
//     datagram, and sessions that produced QoS/burst results are refused.
//
// None of the download flags includes FlagUDPControl, so no download
// datagram can reach the upload control path or its cached-result reply.
const (
	// FlagUDPControl marks the end-of-test control packet.
	FlagUDPControl uint32 = 1
	// FlagUDPMTUProbe marks an MTU discovery probe.
	FlagUDPMTUProbe uint32 = 2
	// FlagUDPTimestamp marks a UnixNano send timestamp at bytes [8:16].
	// Only flagged datagrams contribute RFC 3550 interarrival jitter;
	// unflagged packets may carry arbitrary payload there.
	FlagUDPTimestamp uint32 = 8
	// FlagUDPChecksum marks a data packet whose bytes [16:20] carry a
	// CRC32 of the payload that follows, so the receiver can count a
	// genuinely bit-corrupted payload (the PayloadCorrupted bucket) apart
	// from a lost or reordered one (the NeverArrived and OutOfOrder
	// buckets).
	FlagUDPChecksum uint32 = 16

	// Bidirectional download handshake (bits 1, 2, 4 = FlagQoSBurst, 8 and
	// 16 are taken). See the M1..M6 layouts above.
	FlagUDPDownloadRequest   uint32 = 32   // C->S, 512 B: ask for the reverse stream (M1)
	FlagUDPDownloadChallenge uint32 = 64   // S->C, 32 B: token + grant (M2)
	FlagUDPDownloadGo        uint32 = 128  // C->S, 512 B: echo the token (M3)
	FlagUDPDownloadKeepalive uint32 = 256  // C->S, 32 B: liveness while receiving (M4a)
	FlagUDPDownloadEnd       uint32 = 512  // S->C, 48 B: end record (M5), also the reply to Done
	FlagUDPDownloadDone      uint32 = 1024 // C->S, 512 B: client finished (M6)
	// FlagUDPDownloadAny selects every download handshake datagram so the
	// server can dispatch them before any upload data bookkeeping.
	FlagUDPDownloadAny = FlagUDPDownloadRequest | FlagUDPDownloadChallenge | FlagUDPDownloadGo |
		FlagUDPDownloadKeepalive | FlagUDPDownloadEnd | FlagUDPDownloadDone
)

// Fixed sizes and timings of the UDP download handshake.
const (
	UDPDownloadChallengeLen = 32
	UDPDownloadKeepaliveLen = 32
	UDPDownloadEndLen       = 48
	// UDPDownloadKeepaliveInterval is how often the receiving client proves
	// it is still there; UDPDownloadLivenessTimeout is how long the server
	// keeps sending without that proof (six consecutive lost keepalives),
	// which bounds what a stream aimed at a host that no longer wants it
	// can deliver.
	UDPDownloadKeepaliveInterval = 500 * time.Millisecond
	UDPDownloadLivenessTimeout   = 3 * time.Second
	// The End record is repeated so a single lost datagram does not force
	// the client onto its Done/fallback path.
	UDPDownloadEndRepeats   = 3
	UDPDownloadEndRepeatGap = 200 * time.Millisecond
	// MaxUDPDownloadBandwidthMbps caps what one validated stream may ask for.
	MaxUDPDownloadBandwidthMbps = 10000
)

// UDP download End status codes ([12:16] of M5).
const (
	UDPDownloadStatusOK              uint32 = 0
	UDPDownloadStatusRefusedBusy     uint32 = 1
	UDPDownloadStatusLivenessStopped uint32 = 2
	// UDPDownloadStatusCancelled: Done arrived before the timer, or the
	// server is stopping.
	UDPDownloadStatusCancelled uint32 = 3
)

// UDPDataHeaderLen is the size of a UDP test data packet's header (sequence
// + flags + timestamp + checksum); the payload the checksum covers starts
// right after it.
const UDPDataHeaderLen = 20

// ChecksumUDPPayload returns the CRC32 (IEEE) of a UDP test packet's
// payload. The client and the server both call this so their checksums can
// never drift apart.
func ChecksumUDPPayload(payload []byte) uint32 {
	return crc32.ChecksumIEEE(payload)
}

// UDPControlPacketLen is the size of the end-of-test control packet. It is
// padded well beyond the 12-16 bytes of information it carries because the
// server limits what it sends an address by what came from it
// (UDPReplyCredit): a test whose data packets were all lost has only its
// control packet to pay for the server's JSON reply.
const UDPControlPacketLen = 512

// MinUnsolicitedControlLen is the smallest control packet the server
// answers.
const MinUnsolicitedControlLen = 400

// UDPReplyCredit is how many bytes of replies a datagram of n bytes entitles
// its source address to: half as much again. The address is unproven, and
// whoever forges it aims the replies at someone else, so this is all that
// can be gained by it; QUIC allows three times (RFC 9000, section 8.1). One
// time would not do. The server echoes each packet of a QoS burst, which
// uses up what the packets carried, and the report has to be paid for as
// well: by a control packet of UDPControlPacketLen, smaller than the report,
// from every client released so far.
func UDPReplyCredit(n int) int64 { return int64(n) + int64(n)/2 }

// TCPBidirMode is the TCP/QUIC init "mode" that asks for the reverse phase:
// after the upload result the server sends to the client over the same
// connection for a second, independently timed leg. It is mutually
// exclusive with the bufferbloat "download" mode and omitted for --one-way.
const TCPBidirMode = "bidir"

// AckStatusBusy is the status of the reply to a bufferbloat "download"
// request the server has no download slot for. The connection then closes
// without any load.
const AckStatusBusy = "busy"

// TrialRequestPrefix opens the TCP test request of every client
// investigation trial (trialRequest in pkg/client). A trial is aborted with
// a RST on purpose, and the tfo_split arm can be aborted before the rest of
// its request arrives, so the marker comes first: a server that has read
// only part of the request can still tell the reset is deliberate. It is
// shorter than the split arm's SYN payload (trialSplitBytes) for that
// reason. Peers may ignore unknown fields.
const TrialRequestPrefix = `{"trial":true,`

// Frame layout shared by the QUIC throughput test (both directions) and the
// TCP download leg. The sender streams frames back to back, each a
// FrameHeaderLen header followed by the payload (see frame.go):
//
//	data   [0:4] payload length  | [4:8] flags = 0      | [8:16] sender UnixNano | payload
//	end    [0:4] 0               | [4:8] FrameFlagEnd (| FrameFlagRefused) | [8:16] UnixNano
//	result [0:8] ResultMarker    | [8:16] JSON length (<= MaxResultFrameBytes) | json.Marshal(TestResult)
//
// The TCP download is length-framed so the client can find the trailer after
// random payload; the timestamp is informational there. On QUIC the receiver
// answers every data frame with a QUICAckLen ack ([0:8] receive time, [8:16]
// echoed send timestamp), from which the sender derives round-trip latency
// under load; the result frame follows the end frame.
//
// QUIC framing uses mode and download-duration to select the transfer leg.
// Peers must agree on the wire identifier below.
const (
	FrameHeaderLen = 16
	// FrameFlagEnd marks the final, empty frame of a leg.
	FrameFlagEnd = 1
	// FrameFlagRefused, together with FrameFlagEnd, says the server declined
	// the download (no slot); no result frame follows.
	FrameFlagRefused = 2
	ResultMarker     = ^uint64(0)
	// MaxFrameBytes bounds one frame's payload (the largest built-in payload
	// is about 2 MB; a forced 64 KB MTU makes it ~94 MB).
	MaxFrameBytes = 128 << 20
	// MaxResultFrameBytes bounds a JSON result frame.
	MaxResultFrameBytes = 1 << 20
	// MaxTCPWriteSlice bounds upload writes and TCP download frames, including
	// headers. Bounded writes keep deadlines responsive on slow paths and
	// interval samples granular while limiting syscall overhead.
	MaxTCPWriteSlice = 256 * 1024
	// TCPDownloadGrace is how long after its requested length a TCP download
	// leg may still take to end: to finish the frame on its way, and to send
	// the end frame and the result. The client then gives up on it, so the
	// server has nobody left to send to.
	TCPDownloadGrace = 15 * time.Second
	// QUICMaxFrameChunk bounds a single QUIC frame's payload, so the
	// per-frame ack round trip that latency and jitter are measured from
	// stays dominated by path RTT rather than by serialising a large payload.
	QUICMaxFrameChunk = 64 * 1024
	// QUICProtoVersion identifies the framed transfer contract on the wire.
	QUICProtoVersion = 1
)

// QUIC-named aliases of the shared frame constants.
const (
	QUICFrameHeaderLen = FrameHeaderLen
	QUICFrameFlagEnd   = FrameFlagEnd
	QUICAckLen         = 16
	QUICResultMarker   = ResultMarker
	MaxQUICFrameBytes  = MaxFrameBytes
	MaxQUICResultBytes = MaxResultFrameBytes
)

// SkipJSONLineTail discards the whitespace (the newline json.Encoder appends
// to an object) that a json.Decoder buffered past the message it returned,
// so binary framing can start cleanly after a JSON handshake.
func SkipJSONLineTail(r *bufio.Reader) error {
	for {
		b, err := r.Peek(1)
		if err != nil {
			return err
		}
		switch b[0] {
		case ' ', '\t', '\r', '\n':
			if _, err := r.Discard(1); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

// MaxTestDurationSeconds caps a single test's duration. The server enforces
// it on every session; clients and the API reject longer requests up front,
// because a server that silently truncated an hour-long test made the client
// fail with a broken pipe at the cap.
const MaxTestDurationSeconds = 3600

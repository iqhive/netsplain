package common

import (
	"encoding/binary"
	"fmt"
	"math"
)

// macOS and FreeBSD share BSD's TCP state machine and count the congestion
// window and slow-start threshold in bytes. This file decodes the bytes
// each kernel returns by offset, so the layouts are tested on every
// platform; tcpinfo_darwin.go and tcpinfo_freebsd.go make the calls.

// Offsets of macOS' struct tcp_connection_info (xnu bsd/netinet/tcp.h,
// unchanged since at least macOS 11), little-endian on every Mac Go
// supports.
const (
	darwinTCPInfoSize = 112

	darwinOffState           = 0
	darwinOffSndWScale       = 1
	darwinOffRcvWScale       = 2
	darwinOffOptions         = 4
	darwinOffRto             = 12
	darwinOffMaxseg          = 16
	darwinOffSndSSThresh     = 20
	darwinOffSndCwnd         = 24
	darwinOffSndWnd          = 28
	darwinOffRcvWnd          = 36
	darwinOffSrtt            = 44
	darwinOffRttvar          = 48
	darwinOffTFO             = 52
	darwinOffTxBytes         = 64
	darwinOffTxRetransBytes  = 72
	darwinOffRxBytes         = 88
	darwinOffRxOOOBytes      = 96
	darwinOffTxRetransPacket = 104
)

// Bits of the TCP Fast Open word in struct tcp_connection_info, allocated
// from the least significant bit.
const (
	darwinTFOCookieReq    = 1 << 0
	darwinTFOSYNLoss      = 1 << 2
	darwinTFOSYNDataSent  = 1 << 3
	darwinTFOSYNDataAcked = 1 << 4
	darwinTFOSYNDataRcv   = 1 << 5
)

// Offsets of FreeBSD's struct tcp_info (sys/netinet/tcp.h). Releases turn
// trailing padding into fields, so an offset never moves but the size does:
// 236 bytes on FreeBSD 12 and on 32-bit 13 and 14, 240 on 64-bit 13 and 14,
// 256 on 15.
const (
	freebsdTCPInfoMinSize = 236
	freebsdTCPInfoBufSize = 512

	freebsdOffState         = 0
	freebsdOffOptions       = 5
	freebsdOffWScales       = 6
	freebsdOffRto           = 8
	freebsdOffSndMSS        = 16
	freebsdOffRtt           = 68
	freebsdOffRttvar        = 72
	freebsdOffSndSSThresh   = 76
	freebsdOffSndCwnd       = 80
	freebsdOffRcvSpace      = 96
	freebsdOffSndWnd        = 100
	freebsdOffSndRexmitPack = 120
	freebsdOffRcvOOOPack    = 124
	freebsdOffSndUna        = 176
	freebsdOffSndMax        = 180
)

const (
	// bsdOptCommon covers timestamps, SACK, window scaling and ECN, the
	// option bits both BSDs number as Linux does.
	bsdOptCommon = 0x0f
	bsdOptECN    = 0x08
	// freebsdOptACE replaces the ECN bit when Accurate ECN was negotiated,
	// which Linux still reports as ECN.
	freebsdOptACE = 0x40
	// linuxOptSynData is TCPI_OPT_SYN_DATA. FreeBSD uses the same bit for
	// "Fast Open enabled on this socket", which says nothing about the SYN.
	linuxOptSynData = 0x20

	// bsdInfiniteSSThresh is TCP_MAXWIN << TCP_MAX_WINSHIFT, the slow-start
	// threshold before the first loss; linuxInfiniteSSThresh is Linux's.
	bsdInfiniteSSThresh   = 65535 << 14
	linuxInfiniteSSThresh = 0x7fffffff
)

// bsdTCPStates maps TCPS_CLOSED = 0 ... TCPS_TIME_WAIT = 10 (tcp_fsm.h,
// the same on both systems) to Linux's tcpi_state numbering.
var bsdTCPStates = [...]uint8{
	0:  7,  // CLOSED -> TCP_CLOSE
	1:  10, // LISTEN
	2:  2,  // SYN_SENT
	3:  3,  // SYN_RECEIVED
	4:  1,  // ESTABLISHED
	5:  8,  // CLOSE_WAIT
	6:  4,  // FIN_WAIT_1
	7:  11, // CLOSING
	8:  9,  // LAST_ACK
	9:  5,  // FIN_WAIT_2
	10: 6,  // TIME_WAIT
}

// setBSDStateAndWindows fills the fields both systems report in BSD's
// terms. The windows stay unknown (zero) without an MSS to divide by.
func (s *TCPKernelStats) setBSDStateAndWindows(state uint8, mss, cwnd, ssthresh uint32) {
	if int(state) < len(bsdTCPStates) {
		s.State = bsdTCPStates[state]
	}
	s.SndMSS = mss
	if mss > 0 {
		s.SndCwnd = cwnd / mss
		s.SndSSThresh = ssthresh / mss
	}
	if ssthresh >= bsdInfiniteSSThresh {
		s.SndSSThresh = linuxInfiniteSSThresh
	}
}

// tcpKernelStatsFromDarwinTCPInfo decodes a struct tcp_connection_info.
// xnu keeps its timers in milliseconds, so an RTT below 1 ms reads as zero
// and is left out of the JSON like any unknown value; the RTO is zero while
// no retransmission timer runs.
//
// The kernel also counts packets, but one per send or receive call, which
// segmentation offload makes fewer than the segments on the wire, so they
// are not passed off as Linux's segment counters. Its retransmitted packets
// are counted the same way, one per send however many segments that resent,
// so TotalRetrans is the retransmitted bytes in segments unless more
// packets than that were sent.
func tcpKernelStatsFromDarwinTCPInfo(b []byte) (*TCPKernelStats, error) {
	if len(b) < darwinTCPInfoSize {
		return nil, fmt.Errorf("tcp_connection_info needs %d bytes, got %d", darwinTCPInfoSize, len(b))
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

	st := &TCPKernelStats{
		Source:         "TCP_CONNECTION_INFO",
		NoRTOCounts:    true,
		Options:        uint8(u32(darwinOffOptions) & bsdOptCommon),
		SndWScale:      b[darwinOffSndWScale],
		RcvWScale:      b[darwinOffRcvWScale],
		RTOUs:          u32(darwinOffRto) * 1000,
		RTTUs:          u32(darwinOffSrtt) * 1000,
		RTTVarUs:       u32(darwinOffRttvar) * 1000,
		SndWnd:         u32(darwinOffSndWnd),
		RcvWnd:         u32(darwinOffRcvWnd),
		TotalRetrans:   darwinRetransSegments(u64(darwinOffTxRetransPacket), u64(darwinOffTxRetransBytes), u32(darwinOffMaxseg)),
		BytesSent:      u64(darwinOffTxBytes),
		BytesRetrans:   u64(darwinOffTxRetransBytes),
		BytesReceived:  u64(darwinOffRxBytes),
		BytesReordered: u64(darwinOffRxOOOBytes),
	}
	st.setBSDStateAndWindows(b[darwinOffState], u32(darwinOffMaxseg), u32(darwinOffSndCwnd), u32(darwinOffSndSSThresh))

	tfo := u32(darwinOffTFO)
	if tfo&(darwinTFOSYNDataAcked|darwinTFOSYNDataRcv) != 0 {
		st.SYNData = true
		st.Options |= linuxOptSynData
	}
	switch {
	case st.SYNData:
		st.FastOpenClientFail = FastOpenFailNone
	case tfo&darwinTFOSYNLoss != 0:
		st.FastOpenClientFail = FastOpenFailSYNRetransmitted
	case tfo&darwinTFOSYNDataSent != 0:
		st.FastOpenClientFail = FastOpenFailDataNotAcked
	case tfo&darwinTFOCookieReq != 0:
		st.FastOpenClientFail = FastOpenFailCookieUnavailable
	}
	return st, nil
}

// darwinRetransSegments is the larger of the retransmitted packet count,
// which segmentation offload makes too low, and the segments the
// retransmitted bytes fill, which segments shorter than the MSS make too low.
func darwinRetransSegments(packets, bytes uint64, mss uint32) uint32 {
	return uint32(min(max(packets, segmentsForBytes(bytes, mss)), math.MaxUint32))
}

// tcpKernelStatsFromFreeBSDTCPInfo decodes the struct tcp_info FreeBSD
// returned, in the kernel's byte order. Its times are microseconds already.
//
// The struct shares Linux's field names but the kernel leaves many of them
// zero (those spelled __tcpi_ in the header), and it has no byte counters
// and no SYN-data verdict. tcpi_rttmin (FreeBSD 15) is left out because the
// default TCP stack fills it in clock ticks and RACK in microseconds, and
// the struct does not say which stack wrote it.
//
// TotalRetrans counts retransmitting sends. Segmentation offload can resend
// many segments in one, and without a byte count to correct it by, it is
// then a lower bound on the segments.
func tcpKernelStatsFromFreeBSDTCPInfo(b []byte, order binary.ByteOrder) (*TCPKernelStats, error) {
	if len(b) < freebsdTCPInfoMinSize {
		return nil, fmt.Errorf("tcp_info needs %d bytes, got %d", freebsdTCPInfoMinSize, len(b))
	}
	u32 := func(off int) uint32 { return order.Uint32(b[off:]) }

	st := &TCPKernelStats{
		Source:       "FreeBSD TCP_INFO",
		NoSYNData:    true,
		NoRTOCounts:  true,
		NoByteCounts: true,
		Options:      b[freebsdOffOptions] & bsdOptCommon,
		RTOUs:        u32(freebsdOffRto),
		RTTUs:        u32(freebsdOffRtt),
		RTTVarUs:     u32(freebsdOffRttvar),
		SndWnd:       u32(freebsdOffSndWnd),
		RcvWnd:       u32(freebsdOffRcvSpace),
		TotalRetrans: u32(freebsdOffSndRexmitPack),
		RcvOOOPack:   u32(freebsdOffRcvOOOPack),
		// Sequence numbers, so the difference survives a wrap. FreeBSD 12
		// and RACK leave both zero.
		BytesInFlight: u32(freebsdOffSndMax) - u32(freebsdOffSndUna),
	}
	if b[freebsdOffOptions]&freebsdOptACE != 0 {
		st.Options |= bsdOptECN
	}
	// Two 4-bit fields, allocated from the least significant bit on
	// little-endian ABIs and from the most significant on big-endian ones.
	low, high := b[freebsdOffWScales]&0x0f, b[freebsdOffWScales]>>4
	st.SndWScale, st.RcvWScale = low, high
	if order.Uint16([]byte{0, 1}) == 1 {
		st.SndWScale, st.RcvWScale = high, low
	}
	st.setBSDStateAndWindows(b[freebsdOffState], u32(freebsdOffSndMSS), u32(freebsdOffSndCwnd), u32(freebsdOffSndSSThresh))
	return st, nil
}

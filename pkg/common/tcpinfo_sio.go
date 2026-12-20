package common

import (
	"encoding/binary"
	"fmt"
)

// Windows reports a connection's TCP statistics through
// WSAIoctl(SIO_TCP_INFO), which needs no elevation (the extended
// statistics of GetPerTcpConnectionEStats only collect once an
// administrator enables them per connection). The caller passes the
// structure version it wants, newest first: TCP_INFO_v0 (Windows 10 1703
// and later), v1 (adds the sender-limited breakdown) and v2 (newer
// releases: adds out-of-order arrivals); the ioctl rejects a version the
// system does not know. This file only decodes the returned
// bytes, so the offsets are tested on every platform; tcpinfo_windows.go
// issues the ioctl.
//
// The offsets follow mstcpip.h under the MSVC layout every Windows ABI
// uses: ULONG64 fields are 8-byte aligned on 386 as well as on amd64 and
// arm64, which Go's own struct layout on 386 is not, hence the decoding by
// offset rather than a Go struct cast.
const (
	sioTCPInfoV0Size = 88
	sioTCPInfoV1Size = 136
	// sioTCPInfoV2MinSize covers v2's first field past v1; newer SDKs
	// append more, so the ioctl gets sioTCPInfoBufSize and the decoder
	// takes what came back.
	sioTCPInfoV2MinSize = 140
	sioTCPInfoBufSize   = 256

	sioOffState            = 0
	sioOffMss              = 4
	sioOffRttUs            = 20
	sioOffMinRttUs         = 24
	sioOffBytesInFlight    = 28
	sioOffCwnd             = 32
	sioOffSndWnd           = 36
	sioOffRcvWnd           = 40
	sioOffBytesOut         = 48
	sioOffBytesIn          = 56
	sioOffBytesReordered   = 64
	sioOffBytesRetrans     = 68
	sioOffFastRetrans      = 72
	sioOffDupAcksIn        = 76
	sioOffTimeoutEpisodes  = 80
	sioOffSynRetrans       = 84
	sioOffSndLimTimeRwin   = 92
	sioOffSndLimTimeCwnd   = 108
	sioOffSndLimTimeSnd    = 124
	sioOffOutOfOrderPktsIn = 136
)

// sioTCPInfoSize is the least TCP_INFO_v<version> the decoder needs: the
// whole structure for v0 and v1 (88 and 136 bytes, as Windows returns
// them), v2 up to OutOfOrderPktsIn. 0 for an unknown version.
func sioTCPInfoSize(version int) int {
	switch version {
	case 0:
		return sioTCPInfoV0Size
	case 1:
		return sioTCPInfoV1Size
	case 2:
		return sioTCPInfoV2MinSize
	}
	return 0
}

// windowsTCPStates maps the TCPSTATE enum (TCPSTATE_CLOSED = 0 ...
// TCPSTATE_TIME_WAIT = 10) to Linux's tcpi_state numbering, which
// TCPKernelStats.State uses on every platform.
var windowsTCPStates = [...]uint8{
	0:  7,  // CLOSED -> TCP_CLOSE
	1:  10, // LISTEN
	2:  2,  // SYN_SENT
	3:  3,  // SYN_RCVD -> TCP_SYN_RECV
	4:  1,  // ESTABLISHED
	5:  4,  // FIN_WAIT_1
	6:  5,  // FIN_WAIT_2
	7:  8,  // CLOSE_WAIT
	8:  11, // CLOSING
	9:  9,  // LAST_ACK
	10: 6,  // TIME_WAIT
}

// tcpKernelStatsFromSIOTCPInfo decodes the TCP_INFO_v<version> bytes
// WSAIoctl(SIO_TCP_INFO) returned into the platform-neutral stats, with
// Linux's units where the two differ: Windows counts the congestion
// window in bytes and the send-limit times in milliseconds, TCP_INFO in
// segments and microseconds.
//
// Windows does not report what Linux's TCP_INFO does for TCP Fast Open
// (whether the SYN carried data, why the client fell back, the option and
// window-scale bits), the slow-start threshold or individual RTOs, so
// NoSYNData and NoRTOCounts are set and those fields stay zero as
// unknown. What it counts instead (timeout episodes, fast retransmit
// episodes, duplicate ACKs, bytes reordered, SYN retransmissions) has its
// own fields rather than being passed off as the Linux counter of a
// similar name.
func tcpKernelStatsFromSIOTCPInfo(b []byte, version int) (*TCPKernelStats, error) {
	size := sioTCPInfoSize(version)
	if size == 0 {
		return nil, fmt.Errorf("unknown TCP_INFO version %d", version)
	}
	if len(b) < size {
		return nil, fmt.Errorf("TCP_INFO_v%d needs %d bytes, got %d", version, size, len(b))
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

	st := &TCPKernelStats{
		Source:          fmt.Sprintf("SIO_TCP_INFO v%d", version),
		NoSYNData:       true,
		NoRTOCounts:     true,
		RTTUs:           u32(sioOffRttUs),
		MinRTTUs:        u32(sioOffMinRttUs),
		SndMSS:          u32(sioOffMss),
		SndWnd:          u32(sioOffSndWnd),
		RcvWnd:          u32(sioOffRcvWnd),
		BytesSent:       u64(sioOffBytesOut),
		BytesReceived:   u64(sioOffBytesIn),
		BytesRetrans:    uint64(u32(sioOffBytesRetrans)),
		BytesInFlight:   u32(sioOffBytesInFlight),
		BytesReordered:  uint64(u32(sioOffBytesReordered)),
		FastRetrans:     u32(sioOffFastRetrans),
		DupAcksIn:       u32(sioOffDupAcksIn),
		TimeoutEpisodes: u32(sioOffTimeoutEpisodes),
		SYNRetrans:      b[sioOffSynRetrans],
	}
	if s := u32(sioOffState); int(s) < len(windowsTCPStates) {
		st.State = windowsTCPStates[s]
	}
	if st.SndMSS > 0 {
		st.SndCwnd = u32(sioOffCwnd) / st.SndMSS
	}
	if version >= 1 {
		// Linux's busy time is the time spent with data to send; Windows
		// splits that time by what limited the sender, so the sum is it.
		rwin, cwnd, snd := uint64(u32(sioOffSndLimTimeRwin)), uint64(u32(sioOffSndLimTimeCwnd)), uint64(u32(sioOffSndLimTimeSnd))
		st.RwndLimitedUs = rwin * 1000
		st.SndbufLimitedUs = snd * 1000
		st.BusyTimeUs = (rwin + cwnd + snd) * 1000
	}
	if version >= 2 {
		st.RcvOOOPack = u32(sioOffOutOfOrderPktsIn)
	}
	return st, nil
}

// EstimatedRetransSegments is TotalRetrans where the platform gives one
// (a lower bound on FreeBSD), and otherwise the number of segments
// BytesRetrans makes at the send MSS, rounded up: the count of a platform
// that reports bytes but not segments (Windows). 0 when neither is known.
func (s *TCPKernelStats) EstimatedRetransSegments() uint32 {
	if s == nil {
		return 0
	}
	if s.TotalRetrans > 0 {
		return s.TotalRetrans
	}
	return uint32(segmentsForBytes(s.BytesRetrans, s.SndMSS))
}

// segmentsForBytes is the fewest segments of mss bytes that carry n bytes,
// 0 when the MSS is unknown.
func segmentsForBytes(n uint64, mss uint32) uint64 {
	if n == 0 || mss == 0 {
		return 0
	}
	return (n-1)/uint64(mss) + 1
}

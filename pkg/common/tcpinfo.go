package common

import (
	"net"
	"strconv"
	"strings"
)

// TCPKernelStats is the platform-neutral subset of the kernel's TCP_INFO the
// TCP Fast Open diagnostics read, on either end of a connection. Fields the
// running kernel does not report (older kernels return a shorter struct)
// stay zero. Linux fills it from TCP_INFO, Windows from SIO_TCP_INFO
// (tcpinfo_sio.go), macOS from TCP_CONNECTION_INFO and FreeBSD from its own
// TCP_INFO (tcpinfo_bsd.go). Those report less: NoSYNData, NoRTOCounts and
// NoByteCounts mark the fields they leave unknown.
type TCPKernelStats struct {
	// Source names where the stats came from when it is not Linux's
	// TCP_INFO ("SIO_TCP_INFO v2" on Windows, "TCP_CONNECTION_INFO" on
	// macOS, "FreeBSD TCP_INFO"); empty on Linux.
	Source string `json:"source,omitempty"`
	// NoSYNData is set where the platform does not report the TCP Fast
	// Open outcome (Windows, FreeBSD): SYNData and FastOpenClientFail are
	// then unknown, not zero. On Windows so are Options and the window
	// scales.
	NoSYNData bool `json:"no_syn_data,omitempty"`
	// State and CAState are tcpi_state / tcpi_ca_state (Linux numbering:
	// state 1 = ESTABLISHED, 3 = SYN_RECV; ca_state 4 = Loss).
	State   uint8 `json:"state"`
	CAState uint8 `json:"ca_state,omitempty"`
	// Options is tcpi_options; SYNData is its TCPI_OPT_SYN_DATA bit (the
	// SYN carried data the peer acknowledged / this end accepted).
	Options uint8 `json:"options"`
	SYNData bool  `json:"syn_data,omitempty"`
	// SndWScale is the peer's window scale as received, RcvWScale this
	// end's own (TCP_INFO byte 6).
	SndWScale uint8 `json:"snd_wscale"`
	RcvWScale uint8 `json:"rcv_wscale"`
	// FastOpenClientFail is TCP_INFO byte 7 bits 1-2 (active opener only).
	FastOpenClientFail FastOpenClientFail `json:"fast_open_client_fail,omitempty"`

	RTOUs    uint32 `json:"rto_us,omitempty"`
	RTTUs    uint32 `json:"rtt_us,omitempty"`
	RTTVarUs uint32 `json:"rttvar_us,omitempty"`
	MinRTTUs uint32 `json:"min_rtt_us,omitempty"`

	SndMSS uint32 `json:"snd_mss,omitempty"`
	AdvMSS uint32 `json:"advmss,omitempty"`
	PMTU   uint32 `json:"pmtu,omitempty"`

	SndCwnd     uint32 `json:"snd_cwnd,omitempty"`
	SndSSThresh uint32 `json:"snd_ssthresh,omitempty"`
	SndWnd      uint32 `json:"snd_wnd,omitempty"`
	RcvWnd      uint32 `json:"rcv_wnd,omitempty"`

	Unacked uint32 `json:"unacked,omitempty"`
	Lost    uint32 `json:"lost,omitempty"`
	Retrans uint32 `json:"retrans,omitempty"`

	// TotalRetrans counts retransmitted segments. macOS and FreeBSD count
	// sends, which segmentation offload makes fewer: on macOS the count is
	// raised to the segments BytesRetrans fills, on FreeBSD it stays a
	// lower bound.
	TotalRetrans       uint32 `json:"total_retrans,omitempty"`
	TotalRTO           uint16 `json:"total_rto,omitempty"`
	TotalRTORecoveries uint16 `json:"total_rto_recoveries,omitempty"`
	TotalRTOTimeMs     uint32 `json:"total_rto_time_ms,omitempty"`
	// NoRTOCounts is set when the kernel predates tcpi_total_rto (Linux
	// 6.7) or the platform has no such count (Windows, macOS, FreeBSD):
	// TotalRTO, TotalRTORecoveries and TotalRTOTimeMs are then
	// unknown, not zero, and the stall rules that count RTOs cannot be
	// applied as they stand.
	NoRTOCounts bool `json:"no_rto_counts,omitempty"`

	// NoByteCounts is set where the platform does not count the
	// connection's bytes (FreeBSD): BytesSent, BytesAcked, BytesRetrans and
	// BytesReceived are then unknown, not zero, and so is RetransRatio.
	NoByteCounts bool `json:"no_byte_counts,omitempty"`

	BytesSent     uint64 `json:"bytes_sent,omitempty"`
	BytesAcked    uint64 `json:"bytes_acked,omitempty"`
	BytesRetrans  uint64 `json:"bytes_retrans,omitempty"`
	BytesReceived uint64 `json:"bytes_received,omitempty"`

	SegsOut     uint32 `json:"segs_out,omitempty"`
	SegsIn      uint32 `json:"segs_in,omitempty"`
	DataSegsOut uint32 `json:"data_segs_out,omitempty"`
	DataSegsIn  uint32 `json:"data_segs_in,omitempty"`

	RwndLimitedUs   uint64 `json:"rwnd_limited_us,omitempty"`
	SndbufLimitedUs uint64 `json:"sndbuf_limited_us,omitempty"`
	BusyTimeUs      uint64 `json:"busy_time_us,omitempty"`
	DeliveryRateBps uint64 `json:"delivery_rate_bps,omitempty"`
	NotsentBytes    uint32 `json:"notsent_bytes,omitempty"`

	ReordSeen  uint32 `json:"reord_seen,omitempty"`
	DSACKDups  uint32 `json:"dsack_dups,omitempty"`
	RcvOOOPack uint32 `json:"rcv_ooopack,omitempty"`

	// Counters with no Linux equivalent of the same meaning. They are
	// Windows' (SIO_TCP_INFO), which counts timeout and fast retransmit
	// episodes rather than retransmitted segments or each RTO; macOS also
	// reports BytesReordered and FreeBSD 13 and later BytesInFlight.
	BytesInFlight   uint32 `json:"bytes_in_flight,omitempty"`
	BytesReordered  uint64 `json:"bytes_reordered,omitempty"`
	FastRetrans     uint32 `json:"fast_retrans,omitempty"`
	DupAcksIn       uint32 `json:"dup_acks_in,omitempty"`
	TimeoutEpisodes uint32 `json:"timeout_episodes,omitempty"`
	SYNRetrans      uint8  `json:"syn_retrans,omitempty"`
}

// SegmentCounts reports whether the segment counters (SegsOut, SegsIn,
// DataSegsOut, DataSegsIn) were reported: Linux's TCP_INFO has them,
// Windows, macOS and FreeBSD do not, so a zero there is unknown rather than
// "nothing arrived".
func (s *TCPKernelStats) SegmentCounts() bool {
	return s != nil && s.Source == ""
}

// RetransRatio is BytesRetrans / BytesSent (0 when nothing was sent, and
// when NoByteCounts says the share is unknown).
func (s *TCPKernelStats) RetransRatio() float64 {
	if s == nil || s.BytesSent == 0 {
		return 0
	}
	return float64(s.BytesRetrans) / float64(s.BytesSent)
}

// kernelReportsTotalRTO reports whether a Linux release supports the total
// RTO fields in tcp_info (Linux 6.7 and later). Unparseable releases and
// versions below 6.7 use the RTO-free stall rule. Version detection cannot
// identify distribution backports, so these also use that conservative rule.
func kernelReportsTotalRTO(release string) bool {
	major, rest, ok := strings.Cut(release, ".")
	if !ok {
		return false
	}
	minor := rest
	if i := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		minor = rest[:i]
	}
	ma, err1 := strconv.Atoi(major)
	mi, err2 := strconv.Atoi(minor)
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > 6 || (ma == 6 && mi >= 7)
}

// ReadTCPKernelStats returns kernel statistics for a plain or TLS-wrapped TCP
// connection. It returns nil, false if the statistics are unavailable.
func ReadTCPKernelStats(conn net.Conn) (*TCPKernelStats, bool) {
	tc := TCPConnOf(conn)
	if tc == nil {
		return nil, false
	}
	return readTCPKernelStats(tc)
}

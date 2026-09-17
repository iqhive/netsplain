package common

import (
	"net"
	"strconv"
	"strings"
)

type TCPKernelStats struct {
	State   uint8 `json:"state"`
	CAState uint8 `json:"ca_state,omitempty"`

	Options uint8 `json:"options"`
	SYNData bool  `json:"syn_data,omitempty"`

	SndWScale uint8 `json:"snd_wscale"`
	RcvWScale uint8 `json:"rcv_wscale"`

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

	TotalRetrans       uint32 `json:"total_retrans,omitempty"`
	TotalRTO           uint16 `json:"total_rto,omitempty"`
	TotalRTORecoveries uint16 `json:"total_rto_recoveries,omitempty"`
	TotalRTOTimeMs     uint32 `json:"total_rto_time_ms,omitempty"`

	NoRTOCounts bool `json:"no_rto_counts,omitempty"`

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
}

// RetransRatio is BytesRetrans / BytesSent (0 when nothing was sent).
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

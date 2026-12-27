package common

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// FastOpenHostInfo is one host's kernel TCP Fast Open configuration. The
// server advertises its own in ServerInfo.FastOpen; the client records its
// own in FastOpenProbe.ClientHost. Unknown values are -1 / nil.
type FastOpenHostInfo struct {
	// Platform is runtime.GOOS; Kernel the kernel release when known.
	Platform string `json:"platform"`
	Kernel   string `json:"kernel,omitempty"`
	// Sysctl is Linux net.ipv4.tcp_fastopen (0x1 client, 0x2 server,
	// 0x4 client data without cookie, 0x200 server data without cookie,
	// 0x400 all listeners); -1 when unknown or not Linux.
	Sysctl int `json:"sysctl"`
	// ClientEnabled / ServerEnabled say whether the kernel will send /
	// accept TFO at all; nil when unknown.
	ClientEnabled *bool `json:"client_enabled,omitempty"`
	ServerEnabled *bool `json:"server_enabled,omitempty"`
	// BlackholeTimeoutSec is tcp_fastopen_blackhole_timeout_sec (0 = the
	// kernel never disables active TFO after a suspected blackhole); -1
	// unknown.
	BlackholeTimeoutSec int `json:"blackhole_timeout_sec"`
}

// ClientFixHint returns how to enable active TFO on this host, or "" when
// it is already enabled or unknown.
func (h FastOpenHostInfo) ClientFixHint() string {
	if h.ClientEnabled == nil || *h.ClientEnabled {
		return ""
	}
	if h.Platform == "linux" && h.Sysctl >= 0 {
		return fmt.Sprintf("sysctl -w net.ipv4.tcp_fastopen=%d (persist it in /etc/sysctl.d/)", h.Sysctl|0x1)
	}
	return "enable TCP Fast Open for outgoing connections in the OS"
}

// ServerFixHint returns how to enable passive TFO on this host, or "" when
// it is already enabled or unknown.
func (h FastOpenHostInfo) ServerFixHint() string {
	if h.ServerEnabled == nil || *h.ServerEnabled {
		return ""
	}
	if h.Platform == "linux" && h.Sysctl >= 0 {
		return fmt.Sprintf("on the server: sysctl -w net.ipv4.tcp_fastopen=%d (persist it in /etc/sysctl.d/)", h.Sysctl|0x3)
	}
	return "enable TCP Fast Open for incoming connections in the server's OS"
}

// HostCounters is a snapshot of the host's IP/TCP SNMP counters (Linux
// /proc/net/snmp and /proc/net/netstat; they are per network namespace).
// OK is false when nothing could be read; individual counters the kernel
// lacks stay 0.
type HostCounters struct {
	Time time.Time `json:"time"`
	OK   bool      `json:"ok"`

	IPInReceives    int64 `json:"ip_in_receives,omitempty"`
	IPInHdrErrors   int64 `json:"ip_in_hdr_errors,omitempty"`
	IPInAddrErrors  int64 `json:"ip_in_addr_errors,omitempty"`
	IPForwDatagrams int64 `json:"ip_forw_datagrams,omitempty"`
	IPInDiscards    int64 `json:"ip_in_discards,omitempty"`
	IPInDelivers    int64 `json:"ip_in_delivers,omitempty"`

	TCPInSegs       int64 `json:"tcp_in_segs,omitempty"`
	TCPOutSegs      int64 `json:"tcp_out_segs,omitempty"`
	TCPRetransSegs  int64 `json:"tcp_retrans_segs,omitempty"`
	TCPInErrs       int64 `json:"tcp_in_errs,omitempty"`
	TCPInCsumErrors int64 `json:"tcp_in_csum_errors,omitempty"`

	// TcpExt counters.
	TCPTimeouts       int64 `json:"tcp_timeouts,omitempty"`
	TCPSynRetrans     int64 `json:"tcp_syn_retrans,omitempty"`
	TFOActive         int64 `json:"tfo_active,omitempty"`
	TFOActiveFail     int64 `json:"tfo_active_fail,omitempty"`
	TFOPassive        int64 `json:"tfo_passive,omitempty"`
	TFOPassiveFail    int64 `json:"tfo_passive_fail,omitempty"`
	TFOListenOverflow int64 `json:"tfo_listen_overflow,omitempty"`
	TFOCookieReqd     int64 `json:"tfo_cookie_reqd,omitempty"`
	TFOBlackhole      int64 `json:"tfo_blackhole,omitempty"`
}

// HostCounterDelta is how HostCounters moved over an interval. The counters
// are host-wide: other traffic during the interval lands in them too, which
// ConcurrentConns (set by the server: other test connections it was
// serving) and IntervalMs help judge.
type HostCounterDelta struct {
	IntervalMs      float64 `json:"interval_ms"`
	ConcurrentConns int     `json:"concurrent_conns,omitempty"`

	IPInReceives    int64 `json:"ip_in_receives"`
	IPInHdrErrors   int64 `json:"ip_in_hdr_errors,omitempty"`
	IPInAddrErrors  int64 `json:"ip_in_addr_errors,omitempty"`
	IPForwDatagrams int64 `json:"ip_forw_datagrams,omitempty"`
	IPInDiscards    int64 `json:"ip_in_discards,omitempty"`
	IPInDelivers    int64 `json:"ip_in_delivers"`

	TCPInSegs       int64 `json:"tcp_in_segs"`
	TCPOutSegs      int64 `json:"tcp_out_segs,omitempty"`
	TCPRetransSegs  int64 `json:"tcp_retrans_segs,omitempty"`
	TCPInErrs       int64 `json:"tcp_in_errs,omitempty"`
	TCPInCsumErrors int64 `json:"tcp_in_csum_errors,omitempty"`

	TCPTimeouts       int64 `json:"tcp_timeouts,omitempty"`
	TCPSynRetrans     int64 `json:"tcp_syn_retrans,omitempty"`
	TFOActive         int64 `json:"tfo_active,omitempty"`
	TFOActiveFail     int64 `json:"tfo_active_fail,omitempty"`
	TFOPassive        int64 `json:"tfo_passive,omitempty"`
	TFOPassiveFail    int64 `json:"tfo_passive_fail,omitempty"`
	TFOListenOverflow int64 `json:"tfo_listen_overflow,omitempty"`
	TFOCookieReqd     int64 `json:"tfo_cookie_reqd,omitempty"`
	TFOBlackhole      int64 `json:"tfo_blackhole,omitempty"`
}

// HostDroppedPackets estimates packets that reached this host's IP layer
// but were neither delivered locally nor forwarded (netfilter drops,
// discards, header/address errors): IPInReceives - IPInDelivers -
// IPForwDatagrams. Only meaningful on a quiet host, and for an IPv4
// connection: the kernel counts IPv6 apart (/proc/net/snmp6).
func (d *HostCounterDelta) HostDroppedPackets() int64 {
	if d == nil {
		return 0
	}
	return d.IPInReceives - d.IPInDelivers - d.IPForwDatagrams
}

// Since returns how the counters moved from before to h. It returns nil
// when either snapshot is unavailable.
func (h HostCounters) Since(before HostCounters) *HostCounterDelta {
	if !h.OK || !before.OK {
		return nil
	}
	return &HostCounterDelta{
		IntervalMs:        float64(h.Time.Sub(before.Time)) / float64(time.Millisecond),
		IPInReceives:      h.IPInReceives - before.IPInReceives,
		IPInHdrErrors:     h.IPInHdrErrors - before.IPInHdrErrors,
		IPInAddrErrors:    h.IPInAddrErrors - before.IPInAddrErrors,
		IPForwDatagrams:   h.IPForwDatagrams - before.IPForwDatagrams,
		IPInDiscards:      h.IPInDiscards - before.IPInDiscards,
		IPInDelivers:      h.IPInDelivers - before.IPInDelivers,
		TCPInSegs:         h.TCPInSegs - before.TCPInSegs,
		TCPOutSegs:        h.TCPOutSegs - before.TCPOutSegs,
		TCPRetransSegs:    h.TCPRetransSegs - before.TCPRetransSegs,
		TCPInErrs:         h.TCPInErrs - before.TCPInErrs,
		TCPInCsumErrors:   h.TCPInCsumErrors - before.TCPInCsumErrors,
		TCPTimeouts:       h.TCPTimeouts - before.TCPTimeouts,
		TCPSynRetrans:     h.TCPSynRetrans - before.TCPSynRetrans,
		TFOActive:         h.TFOActive - before.TFOActive,
		TFOActiveFail:     h.TFOActiveFail - before.TFOActiveFail,
		TFOPassive:        h.TFOPassive - before.TFOPassive,
		TFOPassiveFail:    h.TFOPassiveFail - before.TFOPassiveFail,
		TFOListenOverflow: h.TFOListenOverflow - before.TFOListenOverflow,
		TFOCookieReqd:     h.TFOCookieReqd - before.TFOCookieReqd,
		TFOBlackhole:      h.TFOBlackhole - before.TFOBlackhole,
	}
}

// parseProcNetCounters parses the "Prefix: name name ...\nPrefix: value
// value ..." line pairs of /proc/net/snmp and /proc/net/netstat into
// prefix -> name -> value. Malformed pairs are skipped rather than failing
// the whole read: the files grow new counters between kernels.
func parseProcNetCounters(text string) map[string]map[string]int64 {
	out := make(map[string]map[string]int64)
	sc := bufio.NewScanner(strings.NewReader(text))
	var header []string
	var headerPrefix string
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ":") {
			header = nil
			continue
		}
		prefix := strings.TrimSuffix(fields[0], ":")
		if header == nil || headerPrefix != prefix {
			header, headerPrefix = fields[1:], prefix
			continue
		}
		values := fields[1:]
		if len(values) == len(header) {
			m := out[prefix]
			if m == nil {
				m = make(map[string]int64)
				out[prefix] = m
			}
			for i, name := range header {
				if v, err := strconv.ParseInt(values[i], 10, 64); err == nil {
					m[name] = v
				}
			}
		}
		header = nil
	}
	return out
}

// hostCountersFromProc fills a snapshot from the parsed contents of
// /proc/net/snmp and /proc/net/netstat.
func hostCountersFromProc(snmp, netstat string, at time.Time) HostCounters {
	s := parseProcNetCounters(snmp)
	n := parseProcNetCounters(netstat)
	ip, tcp, ext := s["Ip"], s["Tcp"], n["TcpExt"]
	if ip == nil && tcp == nil && ext == nil {
		return HostCounters{Time: at}
	}
	return HostCounters{
		Time:              at,
		OK:                true,
		IPInReceives:      ip["InReceives"],
		IPInHdrErrors:     ip["InHdrErrors"],
		IPInAddrErrors:    ip["InAddrErrors"],
		IPForwDatagrams:   ip["ForwDatagrams"],
		IPInDiscards:      ip["InDiscards"],
		IPInDelivers:      ip["InDelivers"],
		TCPInSegs:         tcp["InSegs"],
		TCPOutSegs:        tcp["OutSegs"],
		TCPRetransSegs:    tcp["RetransSegs"],
		TCPInErrs:         tcp["InErrs"],
		TCPInCsumErrors:   tcp["InCsumErrors"],
		TCPTimeouts:       ext["TCPTimeouts"],
		TCPSynRetrans:     ext["TCPSynRetrans"],
		TFOActive:         ext["TCPFastOpenActive"],
		TFOActiveFail:     ext["TCPFastOpenActiveFail"],
		TFOPassive:        ext["TCPFastOpenPassive"],
		TFOPassiveFail:    ext["TCPFastOpenPassiveFail"],
		TFOListenOverflow: ext["TCPFastOpenListenOverflow"],
		TFOCookieReqd:     ext["TCPFastOpenCookieReqd"],
		TFOBlackhole:      ext["TCPFastOpenBlackhole"],
	}
}

// fastOpenHostInfoFromSysctl decodes net.ipv4.tcp_fastopen (Linux).
func fastOpenHostInfoFromSysctl(platform, kernel string, sysctl, blackholeTimeout int) FastOpenHostInfo {
	h := FastOpenHostInfo{Platform: platform, Kernel: kernel, Sysctl: sysctl, BlackholeTimeoutSec: blackholeTimeout}
	if sysctl >= 0 {
		client := sysctl&0x1 != 0

		server := sysctl&0x2 != 0
		h.ClientEnabled, h.ServerEnabled = &client, &server
	}
	return h
}

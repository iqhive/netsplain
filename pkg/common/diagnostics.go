package common

import (
	"net"
	"time"
)

// FastOpenClientFail mirrors Linux's tcpi_fastopen_client_fail (TCP_INFO
// byte 7, bits 1-2; x/sys/unix.TCPInfo has no field for it): why the
// kernel's last active TCP Fast Open attempt on the socket did not carry
// data in the SYN.
type FastOpenClientFail uint8

const (
	// FastOpenFailNone: no failure recorded (TFO worked, was not tried, or
	// the kernel predates the field).
	FastOpenFailNone FastOpenClientFail = 0
	// FastOpenFailCookieUnavailable: no cookie cached for the server, so
	// the SYN was a cookie request without data. Benign on the first
	// connection to a server; persistent means the server never grants one.
	FastOpenFailCookieUnavailable FastOpenClientFail = 1
	// FastOpenFailDataNotAcked: the SYN carried data but the SYN-ACK did not
	// acknowledge it, so it was resent after the handshake.
	FastOpenFailDataNotAcked FastOpenClientFail = 2
	// FastOpenFailSYNRetransmitted: the SYN with data was retransmitted (no
	// answer), the classic TFO blackhole symptom.
	FastOpenFailSYNRetransmitted FastOpenClientFail = 3
)

// String returns the short label used in reports and JSON-adjacent text.
func (f FastOpenClientFail) String() string {
	switch f {
	case FastOpenFailNone:
		return "none"
	case FastOpenFailCookieUnavailable:
		return "cookie-unavailable"
	case FastOpenFailDataNotAcked:
		return "syn-data-not-acked"
	case FastOpenFailSYNRetransmitted:
		return "syn-retransmitted"
	}
	return "unknown"
}

// Severity grades a detected problem or an investigation verdict.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Problem kinds reported by the TCP Fast Open detector
// (DetectedProblem.Kind with Mode == InvestigationModeTFOPath).
const (
	// FastOpenProblemClientDisabled: this host's kernel will not send TFO
	// (Linux net.ipv4.tcp_fastopen lacks 0x1). Host configuration: fix
	// hint only, no investigation.
	FastOpenProblemClientDisabled = "client-disabled"
	// FastOpenProblemServerDisabled: the server says its kernel will not
	// accept TFO (lacks 0x2, or the listener option failed). Host
	// configuration: fix hint only, no investigation.
	FastOpenProblemServerDisabled = "server-disabled"
	// FastOpenProblemCookieNeverGranted: the server is (or may be) TFO
	// ready but no cookie ever came back: a middlebox may strip TCP option
	// 34, or a server without diagnostic capabilities's kernel has TFO off.
	FastOpenProblemCookieNeverGranted = "cookie-never-granted"
	// FastOpenProblemSYNDataDropped: SYN data was not acknowledged or the
	// SYN with data had to be retransmitted (tcpi_fastopen_client_fail 2/3,
	// TcpExt TCPFastOpenActiveFail growth).
	FastOpenProblemSYNDataDropped = "syn-data-dropped"
	// FastOpenProblemStall: TFO connections completed the handshake but
	// their upload collapsed (retransmission/RTO stall signature) while
	// plain connections did not.
	FastOpenProblemStall = "stall-after-handshake"
	// FastOpenProblemKernelBlackhole: the kernel's TFO blackhole detection
	// fired (TcpExt TCPFastOpenBlackhole grew) and it has disabled active
	// TFO for tcp_fastopen_blackhole_timeout_sec.
	FastOpenProblemKernelBlackhole = "kernel-blackhole"
)

// DetectedProblem is one finding of a cheap problem detector: it reads only
// what the normal tests already collected (no extra traffic). Investigate
// marks path problems worth localising; host-configuration problems only
// carry a FixHint.
type DetectedProblem struct {
	// Address is the server address (IP literal) the problem was seen on.
	Address string `json:"address,omitempty"`
	// Mode is the investigation mode that covers the problem
	// (InvestigationModeTFOPath, ...).
	Mode     string   `json:"mode"`
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	// Summary is one line for the CLI; Evidence lists the observations
	// behind it ("2 of 2 TFO streams: 40% retransmitted, cwnd 2, 4 RTOs").
	Summary  string   `json:"summary"`
	Evidence []string `json:"evidence,omitempty"`
	FixHint  string   `json:"fix_hint,omitempty"`
	// Investigate is true when the problem lies on the path and the mode's
	// investigation should run for it (InvestigateAuto).
	Investigate bool `json:"investigate"`
}

// TCPStreamDiag is the client's record of one TCP/TLS test connection's
// upload leg: how it was dialled, the kernel's TCP_INFO at the end of the
// upload, and the server's view of the same connection when the server
// reports one. The plain TCP, TLS and dedicated Fast Open paths all fill it.
type TCPStreamDiag struct {
	// Stream is the connection index within the run (0-based).
	Stream int  `json:"stream"`
	TLS    bool `json:"tls,omitempty"`
	// LocalAddr is the client's ip:port (before any NAT).
	LocalAddr string `json:"local_addr,omitempty"`
	// FastOpenAttempted: the stream dialled with TCP_FASTOPEN_CONNECT.
	FastOpenAttempted bool `json:"fast_open_attempted,omitempty"`
	// SYNData is the client kernel's verdict (TCPI_OPT_SYN_DATA) that the
	// SYN carried data the server acknowledged; nil when unknown.
	SYNData            *bool              `json:"syn_data,omitempty"`
	FastOpenClientFail FastOpenClientFail `json:"fast_open_client_fail,omitempty"`
	// SYNBytes is how many bytes were written before the handshake could
	// have completed (the JSON request, or the TLS ClientHello): the SYN
	// payload when SYNData is true.
	SYNBytes int `json:"syn_bytes,omitempty"`
	// ConnectMs is dial start to connect() returning (near zero for a TFO
	// dial with a cached cookie: the SYN leaves with the first write);
	// ReadyMs is dial start to the server's ready acknowledgement.
	ConnectMs float64 `json:"connect_ms,omitempty"`
	ReadyMs   float64 `json:"ready_ms,omitempty"`
	// EarlyResponse marks SYN data answered within about one minimum RTT
	// (SYNData && ReadyMs < 1.5 x MinRTT), potentially before the client's
	// handshake ACK passes every middlebox.
	EarlyResponse bool `json:"early_response,omitempty"`
	// InitialSndWnd is the peer's receive window (tcpi_snd_wnd) right after
	// the ready acknowledgement, the base of the stall fingerprint.
	InitialSndWnd uint32 `json:"initial_snd_wnd,omitempty"`
	// UploadMbps is this stream's upload rate as the client measured it.
	UploadMbps float64 `json:"upload_mbps,omitempty"`
	// Kernel is the client's TCP_INFO at the end of the upload leg (nil on
	// platforms without TCP_INFO).
	Kernel *TCPKernelStats `json:"kernel,omitempty"`
	// CongestionControl is the client socket's algorithm at the end of the
	// upload leg (TCP_CONGESTION; empty where the platform cannot read it).
	CongestionControl string `json:"congestion_control,omitempty"`
	// Server is the server's view of the connection (nil from servers that
	// predate it).
	Server *ServerConnInfo `json:"server,omitempty"`
	// Stalled is set when the stream matched the TFO stall signature
	// (classified by the client's detector); StallReason says which rule.
	Stalled     bool   `json:"stalled,omitempty"`
	StallReason string `json:"stall_reason,omitempty"`
}

// ServerConnInfo is a server's view of one accepted test connection,
// returned in TestResult.ServerConn on the per-connection result and in
// ServerInfo.Conn on a probe reply. It is what makes evidence robust behind
// NAT: the SYN exactly as it arrived, the server kernel's TFO verdict and
// its receive-side counters for the flow.
type ServerConnInfo struct {
	// ClientAddr is the client's ip:port as the server saw it (after NAT).
	ClientAddr string `json:"client_addr,omitempty"`
	// SYN is the client's SYN as received (TCP_SAVED_SYN on Linux); nil
	// when the platform or kernel cannot save it.
	SYN *SYNInfo `json:"syn,omitempty"`
	// FastOpenAccepted is the server kernel's verdict that the SYN carried
	// data it accepted; nil when unknown.
	FastOpenAccepted *bool `json:"fast_open_accepted,omitempty"`
	// TCP is the server's TCP_INFO for the connection at the end of the
	// leg the result describes (nil when unavailable). Compare its
	// DataSegsIn with the client's DataSegsOut for one-way loss.
	TCP *TCPKernelStats `json:"tcp,omitempty"`
	// CongestionControl is the server socket's algorithm (TCP_CONGESTION;
	// empty where the platform cannot read it): the sender's algorithm of
	// the connection's download leg.
	CongestionControl string `json:"congestion_control,omitempty"`
	// Host is how the server host's IP/TCP counters moved while the
	// connection ran, separating "reached the server host but dropped by
	// its own netfilter" from "lost on the path" (nil when unavailable).
	Host *HostCounterDelta `json:"host,omitempty"`
}

// OverIPv4 reports whether the server saw the connection over IPv4: from
// the saved SYN's family, else from the client address it saw (a v4-mapped
// address counts as IPv4, as the kernel counts it).
func (i *ServerConnInfo) OverIPv4() bool {
	if i.SYN != nil && i.SYN.Family != 0 {
		return i.SYN.Family == 4
	}
	host, _, err := net.SplitHostPort(i.ClientAddr)
	if err != nil {
		host = i.ClientAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}

// SYNInfo describes one TCP SYN as a receiver (the server, via
// TCP_SAVED_SYN) or a router (an ICMP quote) saw it. See ParseSavedSYN and
// ParseTCPHeader.
type SYNInfo struct {
	// Family is 4 or 6.
	Family int `json:"family"`
	// TTL is the IPv4 TTL / IPv6 hop limit on arrival; InitialTTLGuess is
	// the nearest common initial value at or above it (64, 128 or 255) and
	// HopsGuess their difference.
	TTL             int `json:"ttl"`
	InitialTTLGuess int `json:"initial_ttl_guess,omitempty"`
	HopsGuess       int `json:"hops_guess,omitempty"`
	DSCP            int `json:"dscp,omitempty"`
	ECN             int `json:"ecn,omitempty"`
	SrcPort         int `json:"src_port,omitempty"`
	DstPort         int `json:"dst_port,omitempty"`
	// Flags are the TCP flags byte (SYN = 0x02; ECE|CWR on an ECN setup).
	Flags  uint8 `json:"flags"`
	Window int   `json:"window"`
	// Options are the SYN's TCP options; nil when the header was too short
	// to hold them.
	Options *TCPOptions `json:"options,omitempty"`
	// PayloadLen is the SYN's data length (the TFO payload); -1 unknown.
	PayloadLen int `json:"payload_len"`
}

// ProbeRequest is sent on startup TCP Fast Open probe connections.
// WantInfo requests ServerInfo; a ready-only reply leaves it absent.
type ProbeRequest struct {
	Type     TestType `json:"type"`
	WantInfo bool     `json:"want-info,omitempty"`
}

// ProbeReply is the server's one-line answer to a ProbeRequest. ServerInfo
// is only present when the request asked for it, so a pre-ServerInfo
// client (which reads up to 64 bytes and never parses them) is unaffected.
type ProbeReply struct {
	Status     string      `json:"status"`
	ServerInfo *ServerInfo `json:"server-info,omitempty"`
}

// ServerProtocolVersion is the diagnostics protocol a server speaks; bump
// it when ServerInfo or ServerConnInfo semantics change.
const ServerProtocolVersion = 1

// Server capability names advertised in ServerInfo.Capabilities.
const (
	// CapServerConn: per-connection results carry ServerConn.
	CapServerConn = "server-conn"
	// CapSavedSYN: ServerConn.SYN is filled (TCP_SAVE_SYN works).
	CapSavedSYN = "saved-syn"
	// CapHostCounters: ServerConn.Host is filled.
	CapHostCounters = "host-counters"
	// CapCongestion: download-leg results carry CongestionControl,
	// ServerConn carries the socket's algorithm and ServerInfo.Congestion
	// is filled.
	CapCongestion = "congestion-control"
	// CapMPQUIC: the server runs an MP-QUIC listener on
	// ServerInfo.MPQUICPort.
	CapMPQUIC = "mp-quic"
)

// ServerInfo advertises TCP Fast Open readiness and diagnostic
// capabilities in a probe reply. nil means those details were not supplied.
type ServerInfo struct {
	ProtocolVersion int    `json:"protocol_version"`
	Version         string `json:"version,omitempty"`
	OS              string `json:"os,omitempty"`
	// FastOpen is the server host's kernel TFO configuration.
	FastOpen FastOpenHostInfo `json:"fast_open"`
	// FastOpenTCPListener / FastOpenTLSListener report whether the
	// TCP_FASTOPEN listener option was applied successfully.
	FastOpenTCPListener bool `json:"fast_open_tcp_listener"`
	FastOpenTLSListener bool `json:"fast_open_tls_listener,omitempty"`
	// TLSPort is the TLS listener's port; 0 when it is not running.
	TLSPort int `json:"tls_port,omitempty"`
	// MPQUICPort is the MP-QUIC listener's UDP port; 0 when the server was
	// not started with --mp-quic (or the listener failed).
	MPQUICPort int `json:"mp_quic_port,omitempty"`
	// Congestion is the server host's congestion-control configuration
	// and its QUIC libraries' controllers.
	Congestion   *CongestionHostInfo `json:"congestion,omitempty"`
	Capabilities []string            `json:"capabilities,omitempty"`
	// Conn is the probe connection itself as the server saw it: its SYN
	// and whether the server kernel accepted its SYN data.
	Conn *ServerConnInfo `json:"conn,omitempty"`
}

// FastOpenProbeConn is one probe connection's client-side outcome.
type FastOpenProbeConn struct {
	LocalAddr          string             `json:"local_addr,omitempty"`
	SYNData            *bool              `json:"syn_data,omitempty"`
	FastOpenClientFail FastOpenClientFail `json:"fast_open_client_fail,omitempty"`
	// ReplyMs is dial start to the server's probe reply.
	ReplyMs float64 `json:"reply_ms,omitempty"`
	Error   string  `json:"error,omitempty"`
}

// FastOpenProbe is the per-address result of the client's startup TCP Fast
// Open probe (two short connections to the TCP port: the first obtains a
// cookie, the second can carry data in its SYN), cached per address and
// read by the detector and the investigation.
type FastOpenProbe struct {
	// Address is the host:port probed.
	Address   string    `json:"address"`
	Time      time.Time `json:"time"`
	Reachable bool      `json:"reachable"`
	Error     string    `json:"error,omitempty"`
	// Usable is the overall verdict the test paths act on: the second
	// connection's SYN data was accepted (or that cannot be determined on
	// this platform and the server answered).
	Usable      bool                `json:"usable"`
	Connections []FastOpenProbeConn `json:"connections,omitempty"`
	// Server is the server's self-description; nil with LegacyServer set
	// when the server answered without one.
	Server       *ServerInfo `json:"server,omitempty"`
	LegacyServer bool        `json:"legacy_server,omitempty"`
	// ClientHost is this host's kernel TFO configuration at probe time.
	ClientHost FastOpenHostInfo `json:"client_host"`
	// Counters is this host's counter snapshot taken at probe time, the
	// baseline the detector diffs against (not serialised).
	Counters HostCounters `json:"-"`
}

package common

import "time"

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

type TCPStreamDiag struct {
	Stream int  `json:"stream"`
	TLS    bool `json:"tls,omitempty"`

	LocalAddr string `json:"local_addr,omitempty"`

	FastOpenAttempted bool `json:"fast_open_attempted,omitempty"`

	SYNData            *bool              `json:"syn_data,omitempty"`
	FastOpenClientFail FastOpenClientFail `json:"fast_open_client_fail,omitempty"`

	SYNBytes int `json:"syn_bytes,omitempty"`

	ConnectMs float64 `json:"connect_ms,omitempty"`
	ReadyMs   float64 `json:"ready_ms,omitempty"`

	EarlyResponse bool `json:"early_response,omitempty"`

	InitialSndWnd uint32 `json:"initial_snd_wnd,omitempty"`

	UploadMbps float64 `json:"upload_mbps,omitempty"`

	Kernel *TCPKernelStats `json:"kernel,omitempty"`

	Server *ServerConnInfo `json:"server,omitempty"`

	Stalled     bool   `json:"stalled,omitempty"`
	StallReason string `json:"stall_reason,omitempty"`
}

type ServerConnInfo struct {
	ClientAddr string `json:"client_addr,omitempty"`

	SYN *SYNInfo `json:"syn,omitempty"`

	FastOpenAccepted *bool `json:"fast_open_accepted,omitempty"`

	TCP *TCPKernelStats `json:"tcp,omitempty"`

	Host *HostCounterDelta `json:"host,omitempty"`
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

const (
	CapServerConn = "server-conn"

	CapSavedSYN = "saved-syn"

	CapHostCounters = "host-counters"
)

type ServerInfo struct {
	ProtocolVersion int    `json:"protocol_version"`
	Version         string `json:"version,omitempty"`
	OS              string `json:"os,omitempty"`

	FastOpen FastOpenHostInfo `json:"fast_open"`

	FastOpenTCPListener bool `json:"fast_open_tcp_listener"`
	FastOpenTLSListener bool `json:"fast_open_tls_listener,omitempty"`

	TLSPort      int      `json:"tls_port,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`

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

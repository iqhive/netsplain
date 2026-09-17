package common

import (
	"fmt"
	"strings"
)

// InvestigateMode selects when investigations run after the normal tests.
type InvestigateMode string

const (
	// InvestigateOff never runs an investigation. It is the zero value so
	// requests built without a config (API, scheduler) send no extra
	// traffic unless they ask for it.
	InvestigateOff InvestigateMode = ""
	// InvestigateAuto runs a mode only when its problem detector fires
	// (the CLI/TUI default).
	InvestigateAuto InvestigateMode = "auto"
	// InvestigateAll runs every mode whether or not a problem was detected
	// (--investigate).
	InvestigateAll InvestigateMode = "all"
)

// ParseInvestigateMode accepts "", "off", "none", "false" (off), "auto",
// and "all", "true", "on" (all), case-insensitively.
func ParseInvestigateMode(s string) (InvestigateMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "off", "none", "false":
		return InvestigateOff, nil
	case "auto":
		return InvestigateAuto, nil
	case "all", "true", "on":
		return InvestigateAll, nil
	}
	return InvestigateOff, fmt.Errorf("investigate must be one of off, auto, all; got %q", s)
}

// Investigation mode names (InvestigationReport.Mode, DetectedProblem.Mode).
const (
	// InvestigationModeTFOPath localises where on the path TCP Fast Open
	// breaks and how often. Auto-triggered by the TFO problem detector.
	InvestigationModeTFOPath = "tfo-path"
	// InvestigationModeMSSClamp walks TTL hops for MSS clamping (the
	// existing --tcp-mss-clamp-detect test). Forced only (--investigate).
	InvestigationModeMSSClamp = "mss-clamp"
	// InvestigationModeDSCPMap sends all 64 DSCP values to map every
	// remark on the path (the existing --qos-all-dscp test). Forced only.
	InvestigationModeDSCPMap = "dscp-map"
)

// InvestigationStatus is how far an investigation got.
type InvestigationStatus string

const (
	InvestigationCompleted InvestigationStatus = "completed"
	// InvestigationPartial: it ran but some techniques were unavailable or
	// the budget ran out; Reason and Techniques say which.
	InvestigationPartial InvestigationStatus = "partial"
	// InvestigationSkipped: it could not run at all (platform, privilege,
	// server or duplicate of a test already run); Reason says why.
	InvestigationSkipped InvestigationStatus = "skipped"
	InvestigationFailed  InvestigationStatus = "failed"
	// InvestigationNotImplemented is only produced by scaffold stubs.
	InvestigationNotImplemented InvestigationStatus = "not-implemented"
)

// TCP Fast Open failure mechanisms (InvestigationReport.Mechanism for the
// tfo-path mode).
const (
	// TFOMechanismEarlyResponseRace: a stateful middlebox mishandles server
	// data that arrives before the client's handshake ACK (it loses the
	// window scale), so TFO uploads stall after one SYN-ACK window.
	TFOMechanismEarlyResponseRace = "early-response-race"
	// TFOMechanismSYNDataDropped: SYNs carrying data are dropped or their
	// data is not acknowledged somewhere on the path.
	TFOMechanismSYNDataDropped = "syn-data-dropped"
	// TFOMechanismOptionStripped: a middlebox removes the TFO option, so
	// no cookie is ever granted.
	TFOMechanismOptionStripped = "option-stripped"
	// TFOMechanismServerDisabled: the server kernel does not accept TFO.
	TFOMechanismServerDisabled = "server-disabled"
	// TFOMechanismPathLoss: TFO and plain connections suffer alike; the
	// problem is not TFO-specific.
	TFOMechanismPathLoss = "path-loss"
	// TFOMechanismNotReproduced: no TFO-specific failure was observed.
	TFOMechanismNotReproduced = "not-reproduced"
	TFOMechanismUndetermined  = "undetermined"
)

// TCP Fast Open investigation trial arms (InvestigationTrial.Arm,
// RateEstimate.Arm).
const (
	// TFOArmEarly: the whole request rides in the SYN, so the server can
	// answer before the handshake completes (the normal test behaviour).
	TFOArmEarly = "tfo_early"
	// TFOArmPlain: no TFO; the control arm.
	TFOArmPlain = "plain"
	// TFOArmSplit: only the first <=40 request bytes ride in the SYN, so the
	// server cannot answer until after the handshake.
	TFOArmSplit = "tfo_split"
	// TFOArmDelayedAck: TCP_QUICKACK=0 before connect holds back the
	// handshake ACK, so the server's answer always overtakes it (Linux).
	TFOArmDelayedAck = "tfo_delayed_ack"
	// TFOArmCookieOnly: zero-length MSG_FASTOPEN (cookie, no SYN data).
	TFOArmCookieOnly = "tfo_cookie_only"
	// TFOArmNoCookie: TCP_FASTOPEN_NO_COOKIE (SYN data without a cookie).
	TFOArmNoCookie = "tfo_no_cookie"
	// TFOArmAckTTL: TFOArmEarly with the handshake ACK sent at a limited
	// TTL (InvestigationTrial.AckTTL) to find the hop holding the state.
	TFOArmAckTTL = "tfo_ack_ttl"
	// TFOArmTLS / TFOArmTLSPlain: the TLS port with and without TFO.
	TFOArmTLS      = "tls_tfo"
	TFOArmTLSPlain = "tls_plain"
)

// Trial outcomes (InvestigationTrial.Outcome).
const (
	TrialHealthy           = "healthy"
	TrialStalled           = "stalled"
	TrialSYNDataNotAcked   = "syn-data-not-acked"
	TrialCookieUnavailable = "cookie-unavailable"
	TrialConnectFailed     = "connect-failed"
	TrialError             = "error"
)

// Trial failure phases (InvestigationTrial.Phase).
const (
	PhaseHandshake   = "handshake"
	PhaseSYNData     = "syn-data"
	PhaseFirstWindow = "first-window"
	PhaseLater       = "later"
)

// Flow behaviours (InvestigationReport.FlowBehaviour).
const (
	// FlowPerConnection: the same 5-tuple both fails and succeeds; the
	// failure is random per connection (a race or per-packet effect).
	FlowPerConnection = "per-connection"
	// FlowSticky: a 5-tuple either always or never fails: per-flow load
	// balancing (ECMP/LAG/firewall cluster) with one bad member.
	FlowSticky       = "flow-sticky"
	FlowUndetermined = "undetermined"
)

// Path hop sentinels for PathLocation.
const (
	// HopThisHost is "this host" (before the first router).
	HopThisHost = 0
	// HopDestination is "the server host itself".
	HopDestination = -1
)

// Technique tiers and statuses (TechniqueResult).
const (
	TierUnprivileged   = "unprivileged"
	TierPrivileged     = "privileged"
	TierServerAssisted = "server-assisted"

	TechniqueRan            = "ran"
	TechniqueSkipped        = "skipped"
	TechniqueUnavailable    = "unavailable"
	TechniqueNotApplicable  = "not-applicable"
	TechniqueBudgetExceeded = "budget-exhausted"
)

// InvestigationReport is an investigation's verdict and evidence, carried
// on TestResult.Investigation. Every investigation mode fills Mode, Status,
// Verdict and, when it did not complete, Reason; the rest is mode-specific.
type InvestigationReport struct {
	Mode    string `json:"mode"`
	Address string `json:"address,omitempty"`
	// Forced is set when --investigate (InvestigateAll) ran it; otherwise
	// Trigger lists the detected problems that fired it.
	Forced  bool              `json:"forced,omitempty"`
	Trigger []DetectedProblem `json:"trigger,omitempty"`

	Status InvestigationStatus `json:"status"`
	Reason string              `json:"reason,omitempty"`

	Severity Severity `json:"severity,omitempty"`
	// Mechanism is a TFOMechanism* value for tfo-path.
	Mechanism string `json:"mechanism,omitempty"`
	// Verdict is the human answer in one or two sentences: what is broken,
	// where, how often.
	Verdict    string `json:"verdict"`
	Confidence string `json:"confidence,omitempty"` // high | medium | low

	// Location brackets the faulty element on the path (nil: not
	// determined; Techniques says why).
	Location *PathLocation `json:"location,omitempty"`
	// Rates holds one failure-rate estimate per trial arm.
	Rates []RateEstimate `json:"rates,omitempty"`
	// PValue is the one-sided Fisher exact p-value that TFO connections
	// fail more often than plain ones; nil when not computed.
	PValue *float64 `json:"p_value,omitempty"`
	// FlowBehaviour is a Flow* value; FlowsAffected estimates the share of
	// 5-tuples that fail when the behaviour is flow-sticky.
	FlowBehaviour string        `json:"flow_behaviour,omitempty"`
	FlowsAffected *RateEstimate `json:"flows_affected,omitempty"`

	Hops       []PathHop         `json:"hops,omitempty"`
	Techniques []TechniqueResult `json:"techniques,omitempty"`
	// Findings are supporting observations, most important first.
	Findings []string `json:"findings,omitempty"`
	// Fixes are actionable suggestions, most effective first.
	Fixes []string `json:"fixes,omitempty"`
	// Trials are the raw per-connection records (JSON/export only).
	Trials []InvestigationTrial `json:"trials,omitempty"`

	ElapsedSeconds float64 `json:"elapsed_seconds,omitempty"`
	TrafficBytes   int64   `json:"traffic_bytes,omitempty"`
}

// RateEstimate is a failure proportion with its Wilson 95% interval.
type RateEstimate struct {
	Arm      string  `json:"arm"`
	Label    string  `json:"label,omitempty"`
	Failures int     `json:"failures"`
	Trials   int     `json:"trials"`
	Rate     float64 `json:"rate"`
	Lower    float64 `json:"lower"`
	Upper    float64 `json:"upper"`
}

// PathLocation brackets a faulty element: it sits after hop AfterHop and at
// or before hop UpToHop. HopThisHost (0) means this host; HopDestination
// (-1) as UpToHop means the server host itself. Hop numbers are TTLs.
type PathLocation struct {
	AfterHop  int    `json:"after_hop"`
	AfterAddr string `json:"after_addr,omitempty"`
	UpToHop   int    `json:"up_to_hop"`
	UpToAddr  string `json:"up_to_addr,omitempty"`
	// Description is the human form, e.g. "between this host and hop 1
	// (192.0.2.1), inclusive".
	Description string `json:"description"`
	// Method names the technique that localised it.
	Method string `json:"method"`
}

// PathHop is one TTL of a hop walk.
type PathHop struct {
	TTL  int    `json:"ttl"`
	Addr string `json:"addr,omitempty"`
	// RTTMs is the probe's round trip; ReplyTTL the TTL the ICMP error
	// arrived with (a reverse-path length hint).
	RTTMs    float64 `json:"rtt_ms,omitempty"`
	ReplyTTL int     `json:"reply_ttl,omitempty"`
	// Destination is set on the TTL where the server itself answered.
	Destination bool `json:"destination,omitempty"`
	// Probes holds one entry per probe variant sent at this TTL.
	Probes []HopProbe `json:"probes,omitempty"`
	Note   string     `json:"note,omitempty"`
}

// HopProbe is one probe variant's outcome at a TTL.
type HopProbe struct {
	// Variant is "plain-syn", "tfo-syn" (cookie + data) or
	// "tfo-nocookie-syn" (data without cookie).
	Variant string `json:"variant"`
	// Outcome is "icmp", "synack", "rst", "silent" or "error".
	Outcome  string  `json:"outcome"`
	Addr     string  `json:"addr,omitempty"`
	RTTMs    float64 `json:"rtt_ms,omitempty"`
	QuoteLen int     `json:"quote_len,omitempty"`
	// Quoted is the SYN as the hop quoted it back (nil without a quote).
	Quoted *TCPHeaderInfo `json:"quoted,omitempty"`
	// FastOpenOption is whether the quote still held the TFO option; nil
	// when the quote was too short to tell.
	FastOpenOption *bool  `json:"fast_open_option,omitempty"`
	Error          string `json:"error,omitempty"`
}

// TechniqueResult records whether one localisation technique ran.
type TechniqueResult struct {
	Name    string `json:"name"`
	Tier    string `json:"tier"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// InvestigationTrial is one investigation connection.
type InvestigationTrial struct {
	Seq       int    `json:"seq"`
	Arm       string `json:"arm"`
	Port      int    `json:"port"`
	LocalPort int    `json:"local_port,omitempty"`
	// Pinned marks a trial bound to a chosen source port (flow
	// stickiness); AckTTL is the handshake ACK's TTL for TFOArmAckTTL.
	Pinned bool `json:"pinned,omitempty"`
	AckTTL int  `json:"ack_ttl,omitempty"`

	Outcome            string             `json:"outcome"`
	Phase              string             `json:"phase,omitempty"`
	SYNData            *bool              `json:"syn_data,omitempty"`
	FastOpenClientFail FastOpenClientFail `json:"fast_open_client_fail,omitempty"`
	SYNBytes           int                `json:"syn_bytes,omitempty"`
	ReadyMs            float64            `json:"ready_ms,omitempty"`
	DurationMs         float64            `json:"duration_ms,omitempty"`
	Mbps               float64            `json:"mbps"`
	BytesAcked         uint64             `json:"bytes_acked"`
	RetransPct         float64            `json:"retrans_pct,omitempty"`
	TotalRTO           int                `json:"total_rto,omitempty"`
	InitialSndWnd      uint32             `json:"initial_snd_wnd,omitempty"`
	// ServerDataSegsIn / ClientDataSegsOut compare both ends of the flow
	// (one-way loss) when the server reported its view.
	ServerDataSegsIn  int `json:"server_data_segs_in,omitempty"`
	ClientDataSegsOut int `json:"client_data_segs_out,omitempty"`
	// RaceGapUs is the server's first data arrival minus the client's
	// handshake ACK departure at the NIC (privileged pcap tier only).
	RaceGapUs *float64 `json:"race_gap_us,omitempty"`
	Error     string   `json:"error,omitempty"`
}

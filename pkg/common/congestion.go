package common

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// CongestionSide is the end whose sender the algorithm governs: the client
// for an upload leg, the server for a download leg.
type CongestionSide string

const (
	CCSideClient CongestionSide = "client"
	CCSideServer CongestionSide = "server"
)

// CongestionSource says how the algorithm was learnt.
type CongestionSource string

const (
	// CCSourceSocket: read from the measuring socket (TCP_CONGESTION on
	// Linux and FreeBSD); authoritative, including per-route congctl, BPF
	// and setsockopt overrides the host default cannot see.
	CCSourceSocket CongestionSource = "socket"
	// CCSourceSystemDefault: the host's configured default (a sysctl); the
	// socket uses it unless a route, policy or the application overrides.
	CCSourceSystemDefault CongestionSource = "system-default"
	// CCSourceInferred: from the OS version, or from a QUIC library version
	// outside the reviewed table; no query exists.
	CCSourceInferred CongestionSource = "inferred"
	// CCSourceLibrary: fixed by the user-space transport (quic-go,
	// mp-quic-go) at a reviewed version.
	CCSourceLibrary CongestionSource = "library"
	// CCSourceUnknown: nothing to go on; Detail says why.
	CCSourceUnknown CongestionSource = "unknown"
)

// DetailOlderServer is the Detail of a leg whose sender is a server that
// predates congestion reporting (its result frame carried no value).
const DetailOlderServer = "older server"

// CongestionControl names the algorithm that governed one leg's sender.
type CongestionControl struct {
	// Algorithm is the kernel's or library's lower-case name ("cubic",
	// "bbr", "reno", "newreno"); "mixed" when the leg's streams disagreed;
	// empty when unknown.
	Algorithm string           `json:"algorithm,omitempty"`
	Side      CongestionSide   `json:"side"`
	Source    CongestionSource `json:"source"`
	// Detail qualifies the value: the library version, the sysctl it came
	// from, the per-algorithm stream counts of a "mixed" leg, or why it is
	// unknown (DetailOlderServer).
	Detail string `json:"detail,omitempty"`
	// Streams counts the streams per algorithm when they disagreed.
	Streams map[string]int `json:"streams,omitempty"`
}

// CongestionCellMaxRunes bounds Cell's output so a congestion cell never
// widens a results-table column beyond its size header.
const CongestionCellMaxRunes = 22

// Cell renders the value for a results-table cell: "cubic (client)",
// "bbr (server)", "cubic? (client)" for a host default or an inference
// (no per-socket query), "mixed (client)", "unknown (old server)" and
// "unknown (client)"; "-" for nil. It stays within CongestionCellMaxRunes
// for every algorithm name the kernels use.
func (c *CongestionControl) Cell() string {
	if c == nil {
		return "-"
	}
	side := string(c.Side)
	switch {
	case c.Algorithm == "" && c.Detail == DetailOlderServer:
		return "unknown (old " + side + ")"
	case c.Algorithm == "":
		return "unknown (" + side + ")"
	case c.Source == CCSourceSystemDefault || c.Source == CCSourceInferred:
		return c.Algorithm + "? (" + side + ")"
	}
	return c.Algorithm + " (" + side + ")"
}

// MergeCongestion folds the per-stream values of one leg into the leg's
// value: the common value when every stream agrees, "mixed" with
// per-algorithm counts when they do not, nil when no stream had one.
func MergeCongestion(streams []*CongestionControl) *CongestionControl {
	var first *CongestionControl
	counts := map[string]int{}
	for _, s := range streams {
		if s == nil {
			continue
		}
		if first == nil {
			first = s
		}
		counts[s.Algorithm]++
	}
	if first == nil {
		return nil
	}
	if len(counts) == 1 {
		out := *first
		out.Streams = nil
		return &out
	}
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		label := n
		if label == "" {
			label = "unknown"
		}
		parts = append(parts, fmt.Sprintf("%s %d", label, counts[n]))
	}
	return &CongestionControl{
		Algorithm: "mixed",
		Side:      first.Side,
		Source:    first.Source,
		Detail:    strings.Join(parts, ", "),
		Streams:   counts,
	}
}

// CongestionHostInfo is one host's congestion-control configuration: what
// a server advertises in ServerInfo.Congestion, and what the client reads
// locally (ReadCongestionHostInfo).
type CongestionHostInfo struct {
	Platform string `json:"platform"`
	// Default is the algorithm new TCP sockets get unless something
	// overrides it; Source says whether it was read (system-default) or
	// inferred.
	Default   string           `json:"default,omitempty"`
	Source    CongestionSource `json:"source"`
	Available []string         `json:"available,omitempty"`
	// Allowed are the algorithms an unprivileged process may select
	// (Linux tcp_allowed_congestion_control).
	Allowed []string `json:"allowed,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	// QUIC and MPQUIC are the controllers of the QUIC libraries linked into
	// the binary (QUICCongestion), filled by a server for its probe reply.
	QUIC   *CongestionControl `json:"quic,omitempty"`
	MPQUIC *CongestionControl `json:"mp_quic,omitempty"`
}

// TCPSocketCongestion reads the algorithm of a plain or TLS TCP connection
// from its socket (ok=false where the platform has no per-socket query or
// the read failed).
func TCPSocketCongestion(conn net.Conn) (string, bool) {
	tc := TCPConnOf(conn)
	if tc == nil {
		return "", false
	}
	return socketCongestion(tc)
}

// LocalTCPCongestion is the value a leg reports for its own sender: the
// socket's algorithm where it can be read, otherwise the host default or
// the OS inference (marked as such by Source).
func LocalTCPCongestion(conn net.Conn, side CongestionSide) *CongestionControl {
	if name, ok := TCPSocketCongestion(conn); ok {
		return &CongestionControl{Algorithm: name, Side: side, Source: CCSourceSocket}
	}
	h := ReadCongestionHostInfo()
	return &CongestionControl{Algorithm: h.Default, Side: side, Source: h.Source, Detail: h.Detail}
}

// splitAlgorithms parses a whitespace- or comma-separated algorithm list.
func splitAlgorithms(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
}

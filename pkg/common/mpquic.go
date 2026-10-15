package common

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
)

const (
	DefaultMPQUICPort = 5203

	MPQUICALPN = "netsplain-mpquic-v1"

	DefaultMPQUICMaxPaths = 4
	MaxMPQUICMaxPaths     = 16
)

// MP-QUIC schedulers choose among paths permitted by their congestion
// windows and pacing. They prioritize quota or RTT, not link capacity.
const (
	// MPQUICSchedulerRoundRobin alternates packets across paths: aggregates
	// similar paths, capped at about twice the slower path on unequal ones.
	MPQUICSchedulerRoundRobin = "round-robin"
	// MPQUICSchedulerMinRTT prefers the lowest-RTT path with a bias; it
	// tends to swing traffic between paths.
	MPQUICSchedulerMinRTT = "min-rtt"
	// MPQUICSchedulerLowLatency always picks the lowest smoothed RTT; a path
	// without an RTT sample is never tried, so in practice it stays on one
	// path. It is the fork's own default, which is why netsplain's is
	// round-robin.
	MPQUICSchedulerLowLatency = "low-latency"
	DefaultMPQUICScheduler    = MPQUICSchedulerRoundRobin
)

// MPQUICSchedulers lists the accepted scheduler names in help order.
var MPQUICSchedulers = []string{MPQUICSchedulerRoundRobin, MPQUICSchedulerMinRTT, MPQUICSchedulerLowLatency}

// MPQUICOptions are the MP-QUIC test settings. The client uses all of
// them; the server uses Port, Scheduler and MaxPaths (LocalAddrs is
// client-only). The zero value of each field means its default.
type MPQUICOptions struct {
	// Port is the server's MP-QUIC UDP port; 0 means DefaultMPQUICPort on
	// the client and an ephemeral port on a server (tests).
	Port int `json:"port,omitempty"`
	// LocalAddrs are the client's source addresses, one path each, primary
	// first (IP literals). Only those in the server address's family are
	// used; none means one path from the routing table's source.
	LocalAddrs []string `json:"local_addrs,omitempty"`
	Scheduler  string   `json:"scheduler,omitempty"`
	MaxPaths   int      `json:"max_paths,omitempty"`
}

// WithDefaults returns o with every zero field set to its default (Port
// only when clientSide: a server's 0 means an ephemeral port).
func (o MPQUICOptions) WithDefaults(clientSide bool) MPQUICOptions {
	if o.Port == 0 && clientSide {
		o.Port = DefaultMPQUICPort
	}
	if o.Scheduler == "" {
		o.Scheduler = DefaultMPQUICScheduler
	}
	if o.MaxPaths == 0 {
		o.MaxPaths = DefaultMPQUICMaxPaths
	}
	return o
}

// MPQUICConfig is implemented by configuration objects that carry the
// --mp-quic* flags (notably *config.Config); ConfigToTestRequest copies
// them into TestRequest.MPQUIC.
type MPQUICConfig interface {
	RequestMPQUIC() MPQUICOptions
}

// ErrMPQUICMultiAddrUnsupported is returned (wrapped, with the platform's
// reason) when several MP-QUIC local addresses are configured on a platform
// that cannot choose the source address per packet.
var ErrMPQUICMultiAddrUnsupported = errors.New("multiple MP-QUIC local addresses are not supported on this platform")

// MPQUICMultiAddrSupported reports whether this platform can send one
// MP-QUIC connection's packets from several local addresses of a family.
// Windows cannot (the QUIC library has no packet-info path there);
// FreeBSD cannot for IPv4 (x/net does not marshal IP_SENDSRCADDR, so the
// per-path source is silently dropped); IPv6 works on FreeBSD.
func MPQUICMultiAddrSupported(goos string, ipv4 bool) error {
	switch {
	case goos == "windows":
		return fmt.Errorf("%w: Windows sends from one local address only", ErrMPQUICMultiAddrUnsupported)
	case goos == "freebsd" && ipv4:
		return fmt.Errorf("%w: FreeBSD cannot select the IPv4 source per packet (use IPv6 addresses or one IPv4 address)", ErrMPQUICMultiAddrUnsupported)
	}
	return nil
}

// ParseMPQUICLocalAddrs parses --mp-quic-local-addrs: a comma-separated
// list of IP literals (no ports, no zones), unique and not unspecified, in
// the order given (primary first). Empty input gives nil.
func ParseMPQUICLocalAddrs(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address", f)
		}
		if a.Zone() != "" {
			return nil, fmt.Errorf("%q: zoned addresses are not supported", f)
		}
		a = a.Unmap()
		if a.IsUnspecified() {
			return nil, fmt.Errorf("%q: give the interface's own address, not the wildcard", f)
		}
		if seen[a] {
			return nil, fmt.Errorf("%q is listed twice", f)
		}
		seen[a] = true
		out = append(out, a)
	}
	return out, nil
}

// ValidateMPQUICOptions checks options as configured on this host (goos is
// runtime.GOOS outside tests): scheduler name, MaxPaths range, local
// addresses, at least as many paths as addresses per family, and the
// platform's multi-address support per family.
func ValidateMPQUICOptions(o MPQUICOptions, goos string) error {
	if goos == "" {
		goos = runtime.GOOS
	}
	o = o.WithDefaults(false)
	if o.Port < 0 || o.Port > 65535 {
		return fmt.Errorf("mp-quic-port must be between 1 and 65535")
	}
	known := false
	for _, s := range MPQUICSchedulers {
		known = known || s == o.Scheduler
	}
	if !known {
		return fmt.Errorf("mp-quic-scheduler must be one of: %s", strings.Join(MPQUICSchedulers, ", "))
	}
	if o.MaxPaths < 1 || o.MaxPaths > MaxMPQUICMaxPaths {
		return fmt.Errorf("mp-quic-max-paths must be between 1 and %d", MaxMPQUICMaxPaths)
	}
	addrs, err := ParseMPQUICLocalAddrs(strings.Join(o.LocalAddrs, ","))
	if err != nil {
		return fmt.Errorf("mp-quic-local-addrs: %w", err)
	}
	var v4, v6 int
	for _, a := range addrs {
		switch {
		case a.Is4():
			v4++

		default:
			v6++
		}
	}
	if max(v4, v6) > o.MaxPaths {
		return fmt.Errorf("mp-quic-local-addrs lists %d addresses of one family but mp-quic-max-paths is %d", max(v4, v6), o.MaxPaths)
	}
	if v4 > 1 {
		if err := MPQUICMultiAddrSupported(goos, true); err != nil {
			return fmt.Errorf("mp-quic-local-addrs: %w", err)
		}
	}
	if v6 > 1 {
		if err := MPQUICMultiAddrSupported(goos, false); err != nil {
			return fmt.Errorf("mp-quic-local-addrs: %w", err)
		}
	}
	return nil
}

// MPQUICInfo is the MP-QUIC part of one leg's TestResult (TestResult.MPQUIC
// on the upload leg, Download.MPQUIC on the download leg).
//
// On the wire, in a server's result frame, only Negotiated, Scheduler,
// MaxPaths and ServerFlows are set (the server's own view of the leg). The
// client then builds the leg's final value: its own settings, Paths
// assembled from both ends, and ServerFlows passed through unchanged.
type MPQUICInfo struct {
	// Negotiated is true when both ends advertised multipath support
	// (mp-quic-go ConnectionState().SupportsMultipath); false means the
	// connection ran as single-path QUIC and Note says why.
	Negotiated bool   `json:"negotiated"`
	Scheduler  string `json:"scheduler,omitempty"`
	MaxPaths   int    `json:"max_paths,omitempty"`
	// LocalAddrs are the client source addresses used for this server
	// address (the configured ones of its family, primary first).
	LocalAddrs []string `json:"local_addrs,omitempty"`
	// Note explains a degraded run in one line: one usable local address,
	// a platform limit, multipath not negotiated, a path that never
	// carried traffic. Empty when nothing needs saying.
	Note string `json:"note,omitempty"`
	// Paths is the leg's per-path report, one entry per client tuple, in
	// path-ID order.
	Paths []MPQUICPath `json:"paths,omitempty"`
	// ServerFlows are the server's socket counters for this connection's
	// tuples over the leg, as its result frame reported them (kept when NAT
	// prevents matching them to Paths).
	ServerFlows []MPQUICFlow `json:"server_flows,omitempty"`
}

// MPQUICPath is one path of one leg. "Sent" fields are the leg's sender
// (the client on upload, the server on download), "Received" fields its
// receiver; packet and byte counts come from the UDP sockets and include
// QUIC ACK and control packets.
type MPQUICPath struct {
	// ID is the client's mp-quic-go path ID (0 is the handshake path).
	ID uint32 `json:"id"`
	// Local and Remote are the client's tuple (ip:port), as the client saw
	// it: client source -> server address.
	Local  string `json:"local"`
	Remote string `json:"remote"`
	// Mbps is the path's rate over the leg window from the client's own
	// socket bytes (sent on upload, received on download); SharePct is its
	// share of all paths' bytes on the same basis.
	Mbps     float64 `json:"mbps"`
	SharePct float64 `json:"share_pct"`
	// Socket counters of the leg's sender and receiver for this tuple.
	PacketsSent     uint64 `json:"packets_sent"`
	BytesSent       uint64 `json:"bytes_sent"`
	PacketsReceived uint64 `json:"packets_received"`
	BytesReceived   uint64 `json:"bytes_received"`
	// PeerMatched is false when the far end's counters for this tuple could
	// not be matched (NAT rewrote it, or the far end did not report); the
	// far end's fields are then zero and RealLost is not computed.
	PeerMatched bool `json:"peer_matched"`
	// DeclaredLost is what the sender's QUIC stack declared lost on this
	// path during the leg; RealLost is PacketsSent - PacketsReceived (only
	// when PeerMatched). Declared far above real loss on the higher-RTT
	// path is the library reacting to RTT skew, not network loss.
	DeclaredLost uint64 `json:"declared_lost"`
	RealLost     int64  `json:"real_lost,omitempty"`
	// SRTTMs / RTTVarMs are the sender's smoothed RTT and variance for the
	// path (ACKs may return on another path, so they mix both).
	SRTTMs   float64 `json:"srtt_ms,omitempty"`
	RTTVarMs float64 `json:"rttvar_ms,omitempty"`
	// UpMs is dial start to the path's first packet in each direction (its
	// bring-up time); 0 for a path that never carried traffic.
	UpMs float64 `json:"up_ms,omitempty"`
	// CwndBytes and BytesInFlight are the sender's congestion window and
	// bytes in flight for the path at the leg's end (the client's on
	// upload, the server's on download); PeakCwndBytes and
	// PeakBytesInFlight their highest values during the leg. The sender's
	// QUIC stack samples them with each ack-eliciting packet sent or
	// acknowledged on the path. Zero values are omitted when the sender
	// supplies no sample, the path carries no ack-eliciting packet, or
	// the server's download counters cannot be matched to the path.
	CwndBytes         uint64 `json:"cwnd_bytes,omitempty"`
	BytesInFlight     uint64 `json:"bytes_in_flight,omitempty"`
	PeakCwndBytes     uint64 `json:"peak_cwnd_bytes,omitempty"`
	PeakBytesInFlight uint64 `json:"peak_bytes_in_flight,omitempty"`
}

// MPQUICFlow is one local/remote UDP tuple's socket counters on one host
// over one leg, plus that host's controller statistics for the path that
// uses the tuple (PathID nil when none does).
type MPQUICFlow struct {
	Local  string `json:"local"`
	Remote string `json:"remote"`
	// ClientLocal is the client's source ip:port identified by its path tag.
	// It associates a translated server-side tuple with a client path.
	// Empty means no usable tag was reported.
	ClientLocal string  `json:"client_local,omitempty"`
	TxPackets   uint64  `json:"tx_packets"`
	TxBytes     uint64  `json:"tx_bytes"`
	RxPackets   uint64  `json:"rx_packets"`
	RxBytes     uint64  `json:"rx_bytes"`
	PathID      *uint32 `json:"path_id,omitempty"`
	// DeclaredLost, SRTTMs and RTTVarMs are this host's controller figures
	// for the path (meaningful when this host was the leg's sender).
	DeclaredLost uint64  `json:"declared_lost,omitempty"`
	SRTTMs       float64 `json:"srtt_ms,omitempty"`
	RTTVarMs     float64 `json:"rttvar_ms,omitempty"`
	// CwndBytes, BytesInFlight and their peaks are this host's congestion
	// figures for the path, as in MPQUICPath. The server reports them only
	// on the download leg, where it is the sender; they are absent on the
	// upload leg and when the server omits them.
	CwndBytes         uint64 `json:"cwnd_bytes,omitempty"`
	BytesInFlight     uint64 `json:"bytes_in_flight,omitempty"`
	PeakCwndBytes     uint64 `json:"peak_cwnd_bytes,omitempty"`
	PeakBytesInFlight uint64 `json:"peak_bytes_in_flight,omitempty"`
}

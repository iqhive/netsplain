// Package handshake analyzes TCP setup and Fast Open negotiation.
package handshake

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Thresholds of the findings.
const (
	// retxWarnShare makes a SYN or SYN-ACK retransmission a warning once
	// it hits this share of a server's attempts.
	retxWarnShare = 0.05
	// synDataLossMin and synDataLossMargin: SYNs carrying data must need a
	// retransmission at least this often, and their share must be at least
	// twice the plain SYNs' share plus the margin, before the data is
	// blamed.
	synDataLossMin    = 2
	synDataLossMargin = 0.10
	// optionMissingShare is the share of answers (or SYNs) lacking an
	// option before it counts as not answered (not offered).
	optionMissingShare = 0.90
	// maxConnections bounds the detail's connection list.
	maxConnections = 256
	// maxNamed bounds the endpoints a finding names.
	maxNamed = 3
)

// Standard MSS values of a 1500-byte path, and the IP plus TCP header
// lengths an MSS leaves room for.
const (
	stdMSS4 = 1460
	stdMSS6 = 1440
	hdr4    = 40
	hdr6    = 60
)

// unknownSide is the evidence line of every finding whose wording would
// depend on which end captured.
const unknownSide = analyze.UnknownSideEvidence

// The detail document.
type detail struct {
	Servers     []serverDetail `json:"servers"`
	Connections []connDetail   `json:"connections"`
	// ConnectionsTotal is how many connections there were when the list
	// is capped.
	ConnectionsTotal int `json:"connections_total,omitempty"`
	// Probes counts TTL-limited probe connections, left out of everything
	// else; Excluded the investigation connections by reason, which are in
	// the detail but not in findings.
	Probes   int            `json:"probes"`
	Excluded map[string]int `json:"excluded"`
}

// serverDetail aggregates one server endpoint's attempts. MSS and window
// scale "sent" are the clients' SYNs, "received" the server's SYN-ACKs.
type serverDetail struct {
	Server              string                  `json:"server"`
	ClientSide          string                  `json:"client_side"`
	Attempts            int                     `json:"attempts"`
	Completed           int                     `json:"completed"`
	Refused             int                     `json:"refused"`
	Unanswered          int                     `json:"unanswered"`
	NoACK               int                     `json:"no_ack,omitempty"`
	Investigation       int                     `json:"investigation,omitempty"`
	SYNRetransmitted    int                     `json:"syn_retransmitted"`
	SYNACKRetransmitted int                     `json:"synack_retransmitted"`
	HandshakeRTTMs      *rttDetail              `json:"handshake_rtt_ms,omitempty"`
	MSSSent             map[int]int             `json:"mss_sent"`
	MSSReceived         map[int]int             `json:"mss_received"`
	WScaleSent          map[int]int             `json:"wscale_sent"`
	WScaleReceived      map[int]int             `json:"wscale_received"`
	Options             map[string]*optionCount `json:"options"`
	TFO                 tfoDetail               `json:"tfo"`
}

type rttDetail struct {
	Min float64 `json:"min"`
	P50 float64 `json:"p50"`
	Max float64 `json:"max"`
}

// tfoDetail is a server's TCP Fast Open use. SYNDataBytes is the first
// SYN's payload size: it shows the client kernel's SYN-data cut (1420 B on
// a 1500-byte path for a longer first write) for comparison with the
// tfo-path investigation's server evidence.
type tfoDetail struct {
	CookieRequests        int         `json:"cookie_requests"`
	CookiesGranted        int         `json:"cookies_granted"`
	DataSYNs              int         `json:"data_syns"`
	DataAckedFull         int         `json:"data_acked_full"`
	DataAckedPartial      int         `json:"data_acked_partial"`
	DataNotAcked          int         `json:"data_not_acked"`
	SYNDataBytes          map[int]int `json:"syn_data_bytes"`
	DataSYNRetransmitted  int         `json:"data_syn_retransmitted"`
	PlainSYNRetransmitted int         `json:"plain_syn_retransmitted"`
}

// connDetail is one attempt. SYNDataAcked is set when the SYN-ACK answered
// a SYN that carried data.
type connDetail struct {
	Flow          string   `json:"flow"`
	Label         string   `json:"label,omitempty"`
	Excluded      string   `json:"excluded,omitempty"`
	SYNs          int      `json:"syns"`
	SYNACKs       int      `json:"synacks"`
	SYNTTL        uint8    `json:"syn_ttl"`
	SYNOptions    string   `json:"syn_options"`
	SYNACKOptions string   `json:"synack_options,omitempty"`
	SYNData       int      `json:"syn_data"`
	SYNDataAcked  *int     `json:"syn_data_acked,omitempty"`
	Outcome       string   `json:"outcome"`
	RTTMs         *float64 `json:"rtt_ms,omitempty"`
}

func (g *group) detail() serverDetail {
	d := serverDetail{
		Server: g.key.server.String(), ClientSide: g.key.client.String(),
		Attempts: len(g.attempts), Completed: g.completed, Refused: g.refused, Unanswered: g.unanswered,
		NoACK: g.noACK, Investigation: g.investigation,
		SYNRetransmitted: g.synRetx, SYNACKRetransmitted: g.synackRetx,
		MSSSent: g.mssSent, MSSReceived: g.mssRecv, WScaleSent: g.wsSent, WScaleReceived: g.wsRecv,
		Options: g.opts,
		TFO: tfoDetail{
			CookieRequests: g.cookieRequests, CookiesGranted: g.cookiesGranted,
			DataSYNs: g.dataSYNs, DataAckedFull: g.dataFull, DataAckedPartial: g.dataPartial, DataNotAcked: g.dataNone,
			SYNDataBytes: g.dataBytes, DataSYNRetransmitted: g.dataRetx, PlainSYNRetransmitted: g.plainRetx,
		},
	}
	if g.rtt.N() > 0 {
		d.HandshakeRTTMs = &rttDetail{Min: round3(g.rtt.Min()), P50: round3(g.rtt.Quantile(0.5)), Max: round3(g.rtt.Max())}
	}
	return d
}

func round3(v float64) float64 { return float64(int64(v*1000+0.5)) / 1000 }

// connRank orders the detail's connections: the ones with a problem
// first.
func connRank(env *analyze.Env, c *attempt) int {
	switch c.outcome(env) {
	case outcomeUnanswered:
		return 0
	case outcomeRefused:
		return 1
	case outcomeNoACK:
		return 2
	}
	if c.syns > 1 || c.synackRetx > 0 || (c.dataJudged() && c.acked < max(c.answeredData, c.maxSynData)) {
		return 3
	}
	if c.outcome(env) == outcomeCaptureEnded {
		return 4
	}
	return 5
}

func connections(env *analyze.Env, attempts []*attempt) []connDetail {
	sorted := slices.Clone(attempts)
	slices.SortStableFunc(sorted, func(a, b *attempt) int { return connRank(env, a) - connRank(env, b) })
	out := make([]connDetail, 0, min(len(sorted), maxConnections))
	for _, c := range sorted[:min(len(sorted), maxConnections)] {
		d := connDetail{
			Flow: c.flow.ID, Label: c.flow.Label, Excluded: env.Excluded(c.flow),
			SYNs: c.syns, SYNACKs: c.synacks, SYNTTL: c.synTTL,
			SYNOptions: c.synOpts.Summary, SYNData: c.synData, Outcome: c.outcome(env),
		}
		if c.synackSeen {
			d.SYNACKOptions = c.synackOpts.Summary
		}
		if c.dataJudged() {
			acked := c.acked
			d.SYNDataAcked = &acked
		}
		if c.rttOK {
			ms := round3(float64(c.rtt) / float64(time.Millisecond))
			d.RTTMs = &ms
		}
		out = append(out, d)
	}
	return out
}

// serverName names a group's server in a finding: "this host's port 5201"
// when it is local, else ip:port.
func serverName(env *analyze.Env, ap netip.AddrPort) string {
	if env.Locality(ap.Addr()) == analyze.LocalityLocal {
		return fmt.Sprintf("this host's port %d", ap.Port())
	}
	return ap.String()
}

// peerOf is a finding's Peer: the server when it is remote, else the one
// client all the group's attempts came from (none when there are several).
func peerOf(env *analyze.Env, g *group) string {
	if env.Locality(g.key.server.Addr()) != analyze.LocalityLocal {
		return g.key.server.String()
	}
	clients := clientAddrs(g.attempts)
	if len(clients) == 1 {
		return clients[0].String()
	}
	return ""
}

func clientAddrs(attempts []*attempt) []netip.Addr {
	var out []netip.Addr
	for _, c := range attempts {
		a := c.flow.Client.Addr()
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// flowIDs lists the flows of the attempts that match, in capture order.
func flowIDs(attempts []*attempt, match func(*attempt) bool) []string {
	var out []string
	for _, c := range attempts {
		if match(c) {
			out = append(out, c.flow.ID)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func share(n, m int) float64 {
	if m == 0 {
		return 0
	}
	return float64(n) / float64(m)
}

// seconds formats a duration in seconds: "1 s", "3 s", "0.4 s".
func seconds(d time.Duration) string {
	s := d.Seconds()
	if s >= 1 {
		return fmt.Sprintf("%.0f s", s)
	}
	return fmt.Sprintf("%.1f s", s)
}

func millis(v float64) string {
	if v >= 10 {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.1f", v)
}

// named lists up to maxNamed endpoints, "a, b, c and 4 more".
func named(addrs []string) string {
	if len(addrs) <= maxNamed {
		return strings.Join(addrs, ", ")
	}
	return strings.Join(addrs[:maxNamed], ", ") + fmt.Sprintf(" and %d more", len(addrs)-maxNamed)
}

func findingsFor(env *analyze.Env, groups map[groupKey]*group, order []groupKey, counted []*attempt) []common.PCAPFinding {
	var out []common.PCAPFinding
	for _, k := range order {
		g := groups[k]
		out = append(out, synRetransmitted(env, g)...)
		out = append(out, synackRetransmitted(env, g)...)
		out = append(out, unanswered(env, g)...)
		out = append(out, refused(env, g)...)
		out = append(out, synDataLost(env, g)...)
		out = append(out, synDataNotAcked(env, g)...)
		out = append(out, cookieNotGranted(env, g)...)
		out = append(out, optionsNotAnswered(env, g)...)
	}
	out = append(out, optionsNotOffered(env, counted)...)
	out = append(out, mssBelowLocalMTU(env, counted)...)
	out = append(out, peerMSSReduced(env, counted)...)
	return out
}

func synRetransmitted(env *analyze.Env, g *group) []common.PCAPFinding {
	n, m := g.synRetx, len(g.attempts)
	if n == 0 {
		return nil
	}
	sev := common.SeverityInfo
	if n >= 2 || share(n, m) >= retxWarnShare {
		sev = common.SeverityWarning
	}
	srv := serverName(env, g.key.server)
	minGap := time.Duration(-1)
	answered := 0
	for _, c := range g.attempts {
		if c.syns > 1 {
			if minGap < 0 || c.retxGap < minGap {
				minGap = c.retxGap
			}
			if c.synackBeforeRetx {
				answered++
			}
		}
	}
	unansweredFirst := n - answered
	f := common.PCAPFinding{
		Kind: "syn-retransmitted", Severity: sev, Peer: peerOf(env, g),
		Summary: fmt.Sprintf("%d of %d connection attempts to %s needed a SYN retransmission (each costs at least %s): the SYN or the SYN-ACK was lost",
			n, m, srv, seconds(minGap)),
		Counts: map[string]int64{"connections": int64(n), "attempts": int64(m)},
		Flows:  flowIDs(g.attempts, func(c *attempt) bool { return c.syns > 1 }),
	}
	switch g.key.client {
	case analyze.LocalityLocal:
		if unansweredFirst > 0 {
			f.Evidence = append(f.Evidence, prefixOf(unansweredFirst, n)+
				fmt.Sprintf("no SYN-ACK reached this host before the retransmission: the SYN was lost on the way to %s or the SYN-ACK on the way back", srv))
		}
		if answered > 0 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("on %d of them a SYN-ACK for the SYN reached this host before it resent the SYN: this host dropped the SYN-ACK (a local firewall, or a bad checksum)", answered))
		}
	case analyze.LocalityRemote:
		if answered > 0 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("this host answered the first SYN on %d of them: its SYN-ACK was lost on the way to the client, or arrived after the client's timeout", answered))
		}
		if unansweredFirst > 0 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("this host did not answer the first SYN on %d of them: its own stack dropped it (a full listen queue, or a local firewall)", unansweredFirst))
			f.FixHint = "check the listen backlog (ss -lnt: Recv-Q against Send-Q) and the TcpExtListenDrops counter (nstat -az)"
		}
		f.Evidence = append(f.Evidence, "a SYN lost before it reached this host does not show here, so a connection whose first SYN was lost looks like a single SYN; the client's capture shows those")
	default:
		f.Evidence = append(f.Evidence, unknownSide)
	}
	return []common.PCAPFinding{f}
}

// prefixOf starts an evidence line about k of n connections: "" when it is
// all of them.
func prefixOf(k, n int) string {
	if k == n {
		return ""
	}
	return fmt.Sprintf("on %d of them ", k)
}

func synackRetransmitted(env *analyze.Env, g *group) []common.PCAPFinding {
	n := g.synackRetx
	if n == 0 {
		return nil
	}
	m := 0
	ackedFirst := 0
	for _, c := range g.attempts {
		if c.synackSeen {
			m++
		}
		if c.synackRetx > 0 && c.ackThenRetx {
			ackedFirst++
		}
	}
	sev := common.SeverityInfo
	if share(n, m) >= retxWarnShare {
		sev = common.SeverityWarning
	}
	srv := serverName(env, g.key.server)
	f := common.PCAPFinding{
		Kind: "synack-retransmitted", Severity: sev, Peer: peerOf(env, g),
		Counts: map[string]int64{"connections": int64(n), "answered": int64(m)},
		Flows:  flowIDs(g.attempts, func(c *attempt) bool { return c.synackRetx > 0 }),
	}
	switch g.key.client {
	case analyze.LocalityLocal:
		f.Summary = fmt.Sprintf("%s sent its SYN-ACK more than once on %d %s: this host's handshake ACK did not reach it",
			srv, n, plural(n, "connection", "connections"))
		if ackedFirst > 0 {
			f.Evidence = append(f.Evidence, prefixOf(ackedFirst, n)+
				fmt.Sprintf("this host acknowledged the first SYN-ACK: the ACK was lost on the way to %s, or %s dropped it because its accept queue was full", srv, srv))
		}
		if rest := n - ackedFirst; rest > 0 {
			f.Evidence = append(f.Evidence, prefixOf(rest, n)+
				"this host had not acknowledged the first SYN-ACK when the next arrived: it dropped it (a local firewall, or a bad checksum)")
		}
	case analyze.LocalityRemote:
		f.Summary = fmt.Sprintf("This host sent its SYN-ACK more than once on %d %s to port %d: the client's handshake ACK did not reach it (or the first SYN-ACK was lost)",
			n, plural(n, "connection", "connections"), g.key.server.Port())
		if ackedFirst > 0 {
			f.Evidence = append(f.Evidence, prefixOf(ackedFirst, n)+
				"the client's ACK reached this host before it resent the SYN-ACK: the accept queue was full (the application does not accept() fast enough; TcpExtListenOverflows in nstat -az counts it)")
			f.FixHint = "raise the listen backlog (and net.core.somaxconn), or accept connections faster"
		}
		if rest := n - ackedFirst; rest > 0 {
			f.Evidence = append(f.Evidence, prefixOf(rest, n)+
				"no ACK arrived before the resend: the first SYN-ACK or the client's ACK was lost on the path")
		}
	default:
		f.Summary = fmt.Sprintf("%s sent its SYN-ACK more than once on %d %s: the client's handshake ACK did not reach it (or the first SYN-ACK was lost)",
			srv, n, plural(n, "connection", "connections"))
		f.Evidence = append(f.Evidence, unknownSide)
	}
	return []common.PCAPFinding{f}
}

func unanswered(env *analyze.Env, g *group) []common.PCAPFinding {
	n := g.unanswered
	if n == 0 {
		return nil
	}
	sev := common.SeverityWarning
	if g.completed+g.refused+g.noACK == 0 {
		sev = common.SeverityCritical
	}
	port := g.key.server.Port()
	f := common.PCAPFinding{
		Kind: "syn-unanswered", Severity: sev, Peer: peerOf(env, g),
		Counts: map[string]int64{"connections": int64(n), "syns": int64(g.unansweredSYNs), "attempts": int64(len(g.attempts))},
		Flows:  flowIDs(g.attempts, func(c *attempt) bool { return c.outcome(env) == outcomeUnanswered }),
	}
	attempts := plural(n, "connection attempt", "connection attempts")
	switch g.key.client {
	case analyze.LocalityRemote:
		f.Summary = fmt.Sprintf("%d %s to this host's port %d got no answer (%d SYNs) though the SYNs reached it: a local firewall drops them, or the listen queue is full",
			n, attempts, port, g.unansweredSYNs)
		f.FixHint = fmt.Sprintf("check the firewall rules for port %d and the TcpExtListenDrops counter (nstat -az)", port)
	default:
		srv := g.key.server.String()
		f.Summary = fmt.Sprintf("%d %s to %s got no answer at all (%d SYNs): a firewall drops them or nothing listens on port %d",
			n, attempts, srv, g.unansweredSYNs, port)
		switch {
		case g.key.client == analyze.LocalityLocal:
			f.Evidence = append(f.Evidence, fmt.Sprintf("neither a SYN-ACK nor a reset came back to this host; a capture at %s shows whether the SYNs arrive", srv))

		default:
			f.Evidence = append(f.Evidence, unknownSide)
		}
		f.FixHint = fmt.Sprintf("check that %s listens on port %d and that no firewall on the way drops it", g.key.server.Addr(), port)
	}
	if sev == common.SeverityCritical {
		f.Evidence = append(f.Evidence, fmt.Sprintf("none of the %d attempts to it got an answer", len(g.attempts)))
	}
	return []common.PCAPFinding{f}
}

func refused(env *analyze.Env, g *group) []common.PCAPFinding {
	n := g.refused
	if n == 0 {
		return nil
	}
	port := g.key.server.Port()
	f := common.PCAPFinding{
		Kind: "syn-refused", Severity: common.SeverityWarning, Peer: peerOf(env, g),
		Counts: map[string]int64{"connections": int64(n), "attempts": int64(len(g.attempts))},
		Flows:  flowIDs(g.attempts, func(c *attempt) bool { return c.outcome(env) == outcomeRefused }),
	}
	conns := plural(n, "connection", "connections")
	switch {
	case g.key.client == analyze.LocalityRemote:
		f.Summary = fmt.Sprintf("This host refused %d %s to port %d with a reset: nothing listens there, or a local firewall rejects them", n, conns, port)

	default:
		f.Summary = fmt.Sprintf("%s refused %d %s with a reset: nothing listens on port %d, or a firewall rejects them", g.key.server, n, conns, port)
		if g.key.client == analyze.LocalityUnknown {
			f.Evidence = append(f.Evidence, unknownSide)
		}
	}
	return []common.PCAPFinding{f}
}

func synDataLost(env *analyze.Env, g *group) []common.PCAPFinding {
	if g.key.client == analyze.LocalityRemote {
		return nil
	}
	a, b, c, d := g.dataRetx, g.dataSYNs, g.plainRetx, g.plainSYNs
	if a < synDataLossMin || share(a, b) < 2*share(c, d)+synDataLossMargin {
		return nil
	}
	srv := g.key.server.String()
	f := common.PCAPFinding{
		Kind: "syn-data-lost", Severity: common.SeverityWarning, Peer: srv,
		Summary: fmt.Sprintf("SYNs carrying data (TCP Fast Open) to %s went unanswered %d of %d times against %d of %d for plain SYNs: a box on the path drops SYN data",
			srv, a, b, c, d),
		Counts:  map[string]int64{"data_syn_retransmitted": int64(a), "data_syns": int64(b), "plain_syn_retransmitted": int64(c), "plain_syns": int64(d)},
		Flows:   flowIDs(g.attempts, func(x *attempt) bool { return x.synData > 0 && x.syns > 1 }),
		FixHint: "run netsplain --investigate to locate it (tfo-path), or turn TFO off for this path",
	}
	if g.key.client == analyze.LocalityUnknown {
		f.Evidence = append(f.Evidence, unknownSide)
	}
	return []common.PCAPFinding{f}
}

func synDataNotAcked(env *analyze.Env, g *group) []common.PCAPFinding {
	none, partial := g.dataNone, g.dataPartial
	if none+partial == 0 {
		return nil
	}
	m := g.dataFull + g.dataPartial + g.dataNone
	conns := plural(m, "connection", "connections")
	f := common.PCAPFinding{
		Kind: "syn-data-not-acked", Severity: common.SeverityWarning, Peer: peerOf(env, g),
		Counts: map[string]int64{"not_acked": int64(none), "partial": int64(partial), "judged": int64(m)},
		Flows: flowIDs(g.attempts, func(c *attempt) bool {
			return c.dataJudged() && c.acked < max(c.answeredData, c.maxSynData)
		}),
	}
	partialText := fmt.Sprintf("only %d of %d bytes", g.partialAcked, g.partialSent)
	switch {
	case g.key.client == analyze.LocalityRemote:
		port := g.key.server.Port()
		switch {
		case none > 0:
			f.Summary = fmt.Sprintf("This host acknowledged none of the SYN data on %d of %d TCP Fast Open %s to port %d, though the data reached it: it refused the cookie (its key changed, or another server issued it) or the listener has TFO off",
				none, m, conns, port)

		default:
			f.Summary = fmt.Sprintf("This host acknowledged %s of SYN data on %d of %d TCP Fast Open %s to port %d, though all of it reached it",
				partialText, partial, m, conns, port)
		}
		f.FixHint = "enable server-side TFO: net.ipv4.tcp_fastopen with bit 2 set (3 for both sides) and TCP_FASTOPEN on the listening socket"

	default:
		srv := g.key.server.String()
		switch {
		case none > 0:
			f.Summary = fmt.Sprintf("%s acknowledged none of the SYN data on %d of %d TCP Fast Open %s (the data then had to follow the handshake): the server refused the cookie, or the data was removed on the way",
				srv, none, m, conns)

		default:
			f.Summary = fmt.Sprintf("%s acknowledged %s of SYN data on %d of %d TCP Fast Open %s (the rest had to follow the handshake): the server accepted part of it, or the data was cut on the way",
				srv, partialText, partial, m, conns)
		}
		f.Evidence = append(f.Evidence, fmt.Sprintf("a capture at %s (--analyze-pcap-peer) shows whether the data arrived", srv))
		if g.key.client == analyze.LocalityUnknown {
			f.Evidence = append(f.Evidence, unknownSide)
		}
	}
	if none > 0 && partial > 0 {
		f.Evidence = append(f.Evidence, fmt.Sprintf("on %d more it acknowledged %s", partial, partialText))
	}
	return []common.PCAPFinding{f}
}

func cookieNotGranted(env *analyze.Env, g *group) []common.PCAPFinding {
	n := g.cookieNotGranted
	if n == 0 {
		return nil
	}
	f := common.PCAPFinding{
		Kind: "tfo-cookie-not-granted", Severity: common.SeverityInfo, Peer: peerOf(env, g),
		Counts: map[string]int64{"requests": int64(g.cookieRequests), "not_granted": int64(n), "granted": int64(g.cookiesGranted)},
		Flows: flowIDs(g.attempts, func(c *attempt) bool {
			return c.synOpts.FastOpen && c.synOpts.FastOpenCookieLen == 0 && c.synackSeen &&
				!(c.synackOpts.FastOpen && c.synackOpts.FastOpenCookieLen > 0)
		}),
	}
	switch {
	case g.key.client == analyze.LocalityRemote:
		f.Summary = fmt.Sprintf("%d %s asked this host's port %d for a TCP Fast Open cookie and its SYN-ACKs carried none: server-side TFO is off",
			n, plural(n, "SYN", "SYNs"), g.key.server.Port())
		f.FixHint = "enable server-side TFO: net.ipv4.tcp_fastopen with bit 2 set (3 for both sides) and TCP_FASTOPEN on the listening socket"

	default:
		srv := g.key.server.String()
		f.Summary = fmt.Sprintf("%d %s asked %s for a TCP Fast Open cookie and no SYN-ACK carried one: TFO is off on the server, or a box on the path strips TCP option 34",
			n, plural(n, "SYN", "SYNs"), srv)
		f.Evidence = append(f.Evidence, fmt.Sprintf("a capture at %s shows whether the cookie request arrives", srv))
		if g.key.client == analyze.LocalityUnknown {
			f.Evidence = append(f.Evidence, unknownSide)
		}
	}
	if g.cookiesGranted > 0 {
		f.Evidence = append(f.Evidence, fmt.Sprintf("%d other SYN-ACKs did carry a cookie", g.cookiesGranted))
	}
	return []common.PCAPFinding{f}
}

// optionNotAnswered describes one option whose absence from SYN-ACKs is
// reported.
type optionNotAnswered struct {
	name, text  string
	sev         common.Severity
	consequence func(g *group) string
}

var notAnswered = []optionNotAnswered{
	{name: optWScale, text: "window scale", sev: common.SeverityWarning, consequence: func(g *group) string {
		if g.rtt.N() == 0 {
			return "each connection is limited to 64 KB in flight"
		}
		rtt := g.rtt.Quantile(0.5)
		mbps := 65535 * 8 / (rtt / 1000) / 1e6
		return fmt.Sprintf("each connection is limited to 64 KB in flight, %.1f Mbit/s at the measured %s ms RTT", mbps, millis(rtt))
	}},
	{name: optSACK, text: "SACK-permitted", sev: common.SeverityWarning, consequence: func(*group) string {
		return "without SACK, several losses in one window take extra round trips to repair"
	}},
	{name: optTimestamps, text: "TCP timestamps", sev: common.SeverityInfo, consequence: func(*group) string {
		return "RTT sampling and PAWS are off on these connections"
	}},
}

func optionsNotAnswered(env *analyze.Env, g *group) []common.PCAPFinding {
	if g.key.client == analyze.LocalityRemote {
		return nil
	}
	var out []common.PCAPFinding
	srv := g.key.server.String()
	whose := "this host's"
	if g.key.client != analyze.LocalityLocal {
		whose = "the client's"
	}
	for _, o := range notAnswered {
		oc := g.opts[o.name]
		m := oc.answeredOf
		n := m - oc.Answered
		if m == 0 || share(n, m) < optionMissingShare {
			continue
		}
		f := common.PCAPFinding{
			Kind: "option-not-answered", Severity: o.sev, Peer: srv,
			Summary: fmt.Sprintf("%s did not answer %s %s option on %d of %d %s: %s",
				srv, whose, o.text, n, m, plural(m, "connection", "connections"), o.consequence(g)),
			Evidence: []string{fmt.Sprintf("either %s has it disabled or a box on the path strips it; a capture at %s tells which", srv, srv)},
			Counts:   map[string]int64{"not_answered": int64(n), "answered_syns": int64(m)},
			Flows: flowIDs(g.attempts, func(c *attempt) bool {
				return offers(c.synOpts, o.name) && c.synackSeen && !offers(c.synackOpts, o.name)
			}),
		}
		if g.key.client != analyze.LocalityLocal {
			f.Evidence = append(f.Evidence, unknownSide)
		}
		out = append(out, f)
	}
	return out
}

// optionsNotOffered reports, at the server's capture, clients whose SYNs
// arrive without window scaling, SACK or timestamps; clients missing the
// same options share a finding.
func optionsNotOffered(env *analyze.Env, attempts []*attempt) []common.PCAPFinding {
	type clientCount struct {
		syns    int
		lacking map[string]int
		flows   []string
	}
	clients := map[netip.Addr]*clientCount{}
	var order []netip.Addr
	for _, c := range attempts {
		if env.SenderLocality(c.flow, true) != analyze.LocalityRemote || env.Locality(c.flow.Server.Addr()) != analyze.LocalityLocal {
			continue
		}
		a := c.flow.Client.Addr()
		cc := clients[a]
		if cc == nil {
			cc = &clientCount{lacking: map[string]int{}}
			clients[a] = cc
			order = append(order, a)
		}
		cc.syns++
		missing := false
		for _, o := range notAnswered {
			if !offers(c.synOpts, o.name) {
				cc.lacking[o.name]++
				missing = true
			}
		}
		if missing {
			cc.flows = append(cc.flows, c.flow.ID)
		}
	}
	type missingSet struct {
		opts    []string
		clients []string
		flows   []string
		syns    int
	}
	sets := map[string]*missingSet{}
	var setOrder []string
	for _, a := range order {
		cc := clients[a]
		var opts []string
		for _, o := range notAnswered {
			if share(cc.lacking[o.name], cc.syns) >= optionMissingShare {
				opts = append(opts, o.name)
			}
		}
		if len(opts) == 0 {
			continue
		}
		key := strings.Join(opts, ",")
		s := sets[key]
		if s == nil {
			s = &missingSet{opts: opts}
			sets[key] = s
			setOrder = append(setOrder, key)
		}
		s.clients = append(s.clients, a.String())
		s.flows = append(s.flows, cc.flows...)
		s.syns += cc.syns
	}
	var out []common.PCAPFinding
	for _, key := range setOrder {
		s := sets[key]
		var texts []string
		for _, o := range notAnswered {
			if slices.Contains(s.opts, o.name) {
				texts = append(texts, o.text)
			}
		}
		what := joinAnd(texts)
		it := plural(len(texts), "it", "them")
		f := common.PCAPFinding{
			Kind: "option-not-offered", Severity: common.SeverityInfo,
			Counts: map[string]int64{"clients": int64(len(s.clients)), "syns": int64(s.syns)},
			Flows:  s.flows,
		}
		switch {
		case len(s.clients) == 1:
			f.Peer = s.clients[0]
			f.Summary = fmt.Sprintf("SYNs from %s arrive without %s: the client has %s off or a box on the path strips %s", s.clients[0], what, it, it)

		default:
			f.Summary = fmt.Sprintf("SYNs from %d clients (%s) arrive without %s: the clients have %s off or a box on their path strips %s",
				len(s.clients), named(s.clients), what, it, it)
		}
		if slices.Contains(s.opts, optWScale) {
			f.Evidence = append(f.Evidence, "without window scaling each of these connections is limited to 64 KB in flight")
		}
		f.Evidence = append(f.Evidence, "a capture at the client tells whether its SYNs leave with the options")
		out = append(out, f)
	}
	return out
}

func joinAnd(s []string) string {
	switch len(s) {
	case 0:
		return ""
	case 1:
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// mssBelowLocalMTU reports MSS values this host announced below what its
// interface MTU allows: something on this host lowers them. On Linux the
// advertised MSS follows the route's MTU, and that includes a path MTU the
// kernel cached for the destination from an ICMP Fragmentation Needed or
// Packet Too Big (netsplain's own MTU test can teach it one), so a lower
// MSS is not necessarily a clamp.
func mssBelowLocalMTU(env *analyze.Env, attempts []*attempt) []common.PCAPFinding {
	type key struct {
		local netip.Addr
		mss   int
	}
	type clamp struct {
		mtu, expected int
		peers         []string
		peerAddrs     []netip.Addr
		flows         []string
	}
	clamps := map[key]*clamp{}
	var order []key
	note := func(c *attempt, local, peerAddr netip.Addr, peer string, mss int) {
		mtu := env.LocalMTU(local)
		if mtu <= 0 || mss <= 0 {
			return
		}
		expected := mtu - hdr4
		if !local.Is4() {
			expected = mtu - hdr6
		}
		if mss >= expected {
			return
		}
		k := key{local, mss}
		cl := clamps[k]
		if cl == nil {
			cl = &clamp{mtu: mtu, expected: expected}
			clamps[k] = cl
			order = append(order, k)
		}
		if !slices.Contains(cl.peers, peer) {
			cl.peers = append(cl.peers, peer)
		}
		if !slices.Contains(cl.peerAddrs, peerAddr) {
			cl.peerAddrs = append(cl.peerAddrs, peerAddr)
		}
		cl.flows = append(cl.flows, c.flow.ID)
	}
	for _, c := range attempts {
		f := c.flow
		if env.SenderLocality(f, true) == analyze.LocalityLocal {
			note(c, f.Client.Addr(), f.Server.Addr(), f.Server.String(), c.synOpts.MSS)
		}
		if c.synackSeen && env.SenderLocality(f, false) == analyze.LocalityLocal {
			note(c, f.Server.Addr(), f.Client.Addr(), f.Client.Addr().String(), c.synackOpts.MSS)
		}
	}
	var out []common.PCAPFinding
	for _, k := range order {
		cl := clamps[k]
		to := cl.peers[0]
		peer := cl.peers[0]
		if len(cl.peers) > 1 {
			to = fmt.Sprintf("%d peers (%s)", len(cl.peers), named(cl.peers))
			peer = ""
		}
		out = append(out, common.PCAPFinding{
			Kind: "mss-below-local-mtu", Severity: common.SeverityInfo, Peer: peer,
			Summary: fmt.Sprintf("This host announces MSS %d to %s though its interface MTU %d allows %d: something on this host lowers it, such as an MSS clamp (iptables TCPMSS), a route's advmss or mtu, or a path MTU the kernel cached for this destination",
				k.mss, to, cl.mtu, cl.expected),
			Evidence: []string{
				fmt.Sprintf("the interface holding %s has MTU %d", k.local, cl.mtu),
				"one capture cannot tell these apart; a route through another interface or a TCP_MAXSEG socket option lowers it too",
			},
			Counts:  map[string]int64{"mss": int64(k.mss), "mtu": int64(cl.mtu), "connections": int64(len(cl.flows))},
			Flows:   cl.flows,
			FixHint: fmt.Sprintf("run ip route get %s: a cached path MTU shows as \"cache expires ... mtu N\", a route's own as mtu or advmss; then check iptables -t mangle for TCPMSS rules", cl.peerAddrs[0]),
		})
	}
	return out
}

// peerMSSReduced reports remote endpoints announcing an MSS below what a
// 1500-byte path gives, with the usual causes of the value.
func peerMSSReduced(env *analyze.Env, attempts []*attempt) []common.PCAPFinding {
	type key struct {
		server netip.AddrPort // the server, or zero for clients
		v4     bool
		mss    int
	}
	type reduced struct {
		peers []string
		flows []string
	}
	all := map[key]*reduced{}
	var order []key
	unknown := false
	note := func(c *attempt, k key, peer string) {
		std := stdMSS4
		if !k.v4 {
			std = stdMSS6
		}
		if k.mss <= 0 || k.mss >= std {
			return
		}
		r := all[k]
		if r == nil {
			r = &reduced{}
			all[k] = r
			order = append(order, k)
		}
		if !slices.Contains(r.peers, peer) {
			r.peers = append(r.peers, peer)
		}
		r.flows = append(r.flows, c.flow.ID)
	}
	for _, c := range attempts {
		f := c.flow
		v4 := f.Server.Addr().Is4()
		cl, sl := env.SenderLocality(f, true), env.SenderLocality(f, false)
		if cl == analyze.LocalityUnknown && sl == analyze.LocalityUnknown {
			unknown = true
		}
		if cl != analyze.LocalityLocal {
			note(c, key{v4: v4, mss: c.synOpts.MSS}, f.Client.Addr().String())
		}
		if c.synackSeen && sl != analyze.LocalityLocal {
			note(c, key{server: f.Server, v4: v4, mss: c.synackOpts.MSS}, f.Server.String())
		}
	}
	var out []common.PCAPFinding
	for _, k := range order {
		r := all[k]
		std, hdr := stdMSS4, hdr4
		if !k.v4 {
			std, hdr = stdMSS6, hdr6
		}
		f := common.PCAPFinding{
			Kind: "peer-mss-reduced", Severity: common.SeverityInfo,
			Counts: map[string]int64{"mss": int64(k.mss), "connections": int64(len(r.flows))},
			Flows:  r.flows,
		}
		who := r.peers[0]
		switch {
		case len(r.peers) == 1:
			f.Peer = who
			f.Summary = fmt.Sprintf("%s announces MSS %d where a 1500-byte path gives %d: packets to it stay at or below %d bytes", who, k.mss, std, k.mss+hdr)

		default:
			who = fmt.Sprintf("%d clients", len(r.peers))
			f.Summary = fmt.Sprintf("%d clients (%s) announce MSS %d where a 1500-byte path gives %d: packets to them stay at or below %d bytes",
				len(r.peers), named(r.peers), k.mss, std, k.mss+hdr)
		}
		f.Evidence = append(f.Evidence, mssCause(k.mss, k.v4, who),
			fmt.Sprintf("one capture cannot tell %s's own MTU from a clamp on the path; compare with a capture at the other end", who))
		if unknown {
			f.Evidence = append(f.Evidence, unknownSide)
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Counts["connections"] > out[j].Counts["connections"] })
	return out
}

// mssCause names the typical cause of an MSS value; typical, not certain.
func mssCause(mss int, v4 bool, who string) string {
	mtu := mss + hdr4
	if !v4 {
		mtu = mss + hdr6
	}
	switch {
	case mtu == 1492:
		return fmt.Sprintf("MSS %d is typical of PPPoE (MTU 1492)", mss)
	case v4 && mss == 1380:
		return "MSS 1380 is typical of the Cisco ASA default MSS clamp or a 1420-byte WireGuard MTU"
	case !v4 && mtu == 1420:
		return fmt.Sprintf("MSS %d is typical of a 1420-byte WireGuard MTU", mss)
	case v4 && (mss == 1400 || mss == 1360 || mss == 1412 || mss == 1436):
		return fmt.Sprintf("MSS %d is typical of a tunnel (GRE, IPsec) or an MSS clamp", mss)
	case !v4 && mtu == 1280:
		return fmt.Sprintf("MSS %d is the IPv6 minimum MTU (1280), typical of a tunnel or a cautious clamp", mss)
	}
	return fmt.Sprintf("a lower MTU at %s or an MSS clamp on the path", who)
}

func summary(env *analyze.Env, groups map[groupKey]*group, order []groupKey, det detail) string {
	var attempts, completed, retx, unans, refusedN, dataSYNs, dataFull int
	servers := map[netip.AddrPort]bool{}
	var rtt analyze.Samples
	for _, k := range order {
		g := groups[k]
		servers[k.server] = true
		attempts += len(g.attempts)
		completed += g.completed
		retx += g.synRetx
		unans += g.unanswered
		refusedN += g.refused
		dataSYNs += g.dataSYNs
		dataFull += g.dataFull
		for _, c := range g.attempts {
			if c.rttOK {
				rtt.Add(float64(c.rtt) / float64(time.Millisecond))
			}
		}
	}
	var parts []string
	switch {
	case attempts == 0:
		parts = append(parts, "no connection attempts (no client SYN in the capture)")

	default:
		s := fmt.Sprintf("%d connection %s to %d %s: %d completed, %d with a SYN retransmission, %d unanswered",
			attempts, plural(attempts, "attempt", "attempts"), len(servers), plural(len(servers), "server", "servers"), completed, retx, unans)
		if refusedN > 0 {
			s += fmt.Sprintf(", %d refused", refusedN)
		}
		parts = append(parts, s)
		if dataSYNs > 0 {
			parts = append(parts, fmt.Sprintf("TFO: %d data %s, %d fully acknowledged", dataSYNs, plural(dataSYNs, "SYN", "SYNs"), dataFull))
		}
		if rtt.N() > 0 {
			parts = append(parts, fmt.Sprintf("handshake RTT %s ms median", millis(rtt.Quantile(0.5))))
		}
	}
	excluded := 0
	for _, n := range det.Excluded {
		excluded += n
	}
	if excluded > 0 {
		parts = append(parts, fmt.Sprintf("%d investigation %s in the detail only", excluded, plural(excluded, "connection", "connections")))
	}
	if det.Probes > 0 {
		parts = append(parts, fmt.Sprintf("%d TTL-limited %s left out", det.Probes, plural(det.Probes, "probe", "probes")))
	}
	return strings.Join(parts, "; ")
}

package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// fastOpenProbeRetryAfter is how long a probe that could not reach the
// server stays cached: long enough that one CLI address pass does not pay
// a second dial timeout per test, short enough that a transient failure
// does not disable the probe for a long-lived (API) client.
const fastOpenProbeRetryAfter = 15 * time.Second

// fastOpenProbeReplyLimit bounds the probe reply line (a ServerInfo with
// the probe's saved SYN is well under 4 KB).
const fastOpenProbeReplyLimit = 64 * 1024

// fastOpenProbeCache holds one probe result per server host:port. pending
// lets concurrent callers for the same address wait for one probe instead
// of each opening their own pair of connections.
type fastOpenProbeCache struct {
	mu      sync.Mutex
	byAddr  map[string]*common.FastOpenProbe
	pending map[string]chan struct{}
}

// cachedFastOpenProbe returns the cached probe for a host:port key, or nil.
func (c *Client) cachedFastOpenProbe(key string) *common.FastOpenProbe {
	c.foProbes.mu.Lock()
	defer c.foProbes.mu.Unlock()
	return c.foProbes.byAddr[key]
}

// probeFastOpen runs the startup TCP Fast Open probe against host:port,
// caches and returns it. It never returns nil: an unreachable server comes
// back with Reachable false and Error set.
func (c *Client) probeFastOpen(ctx context.Context, host string, port int) *common.FastOpenProbe {
	key := joinHostPort(host, port)
	for {
		c.foProbes.mu.Lock()
		if p := c.foProbes.byAddr[key]; p != nil && (p.Reachable || time.Since(p.Time) < fastOpenProbeRetryAfter) {
			c.foProbes.mu.Unlock()
			return p
		}
		wait, busy := c.foProbes.pending[key]
		if !busy {
			if c.foProbes.pending == nil {
				c.foProbes.pending = make(map[string]chan struct{})
			}
			c.foProbes.pending[key] = make(chan struct{})
			c.foProbes.mu.Unlock()
			break
		}
		c.foProbes.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return &common.FastOpenProbe{Address: key, Time: time.Now(), Error: ctx.Err().Error()}
		}
	}

	p := c.runFastOpenProbe(ctx, key)

	c.foProbes.mu.Lock()
	if c.foProbes.byAddr == nil {
		c.foProbes.byAddr = make(map[string]*common.FastOpenProbe)
	}
	c.foProbes.byAddr[key] = p
	close(c.foProbes.pending[key])
	delete(c.foProbes.pending, key)
	c.foProbes.mu.Unlock()
	return p
}

// runFastOpenProbe performs the two probe connections to addr.
func (c *Client) runFastOpenProbe(ctx context.Context, addr string) *common.FastOpenProbe {
	p := &common.FastOpenProbe{
		Address:    addr,
		Time:       time.Now(),
		ClientHost: common.ReadFastOpenHostInfo(),
		Counters:   common.ReadHostCounters(),
	}
	legacy := false
	for attempt := 0; attempt < 2; attempt++ {
		pc, reply, err := fastOpenProbeConn(ctx, addr)
		p.Connections = append(p.Connections, pc)
		if err != nil {
			p.Error = err.Error()
			break
		}
		p.Reachable = true
		switch {
		case reply.ServerInfo != nil:
			p.Server = reply.ServerInfo

		default:
			legacy = true
		}
	}

	p.LegacyServer = p.Reachable && p.Server == nil && legacy

	if len(p.Connections) == 2 && p.Connections[1].Error == "" {
		switch syn := p.Connections[1].SYNData; {
		case syn != nil:
			p.Usable = *syn

		default:
			p.Usable = true
		}
	}
	return p
}

// fastOpenProbeConn opens one Fast Open connection to addr, sends the probe
// request, reads the one-line reply and asks the kernel whether the SYN
// carried data. A connection that could not be completed returns an error
// (also recorded in the returned FastOpenProbeConn).
func fastOpenProbeConn(ctx context.Context, addr string) (common.FastOpenProbeConn, *common.ProbeReply, error) {
	var pc common.FastOpenProbeConn
	fail := func(err error) (common.FastOpenProbeConn, *common.ProbeReply, error) {
		pc.Error = err.Error()
		return pc, nil, err
	}

	start := time.Now()
	dialer := setupTCPFastOpenDialer(&net.Dialer{Timeout: dialTimeout})
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	if la := conn.LocalAddr(); la != nil {
		pc.LocalAddr = la.String()
	}

	deadline := start.Add(dialTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	req, err := json.Marshal(common.ProbeRequest{Type: common.ProbeTest, WantInfo: true})
	if err != nil {
		return fail(err)
	}

	if _, err := conn.Write(append(req, '\n')); err != nil {
		return fail(fmt.Errorf("sending probe: %w", err))
	}

	line, err := bufio.NewReader(io.LimitReader(conn, fastOpenProbeReplyLimit)).ReadBytes('\n')
	pc.ReplyMs = float64(time.Since(start)) / float64(time.Millisecond)
	if ks, ok := common.ReadTCPKernelStats(conn); ok && !ks.NoSYNData {
		syn := ks.SYNData
		pc.SYNData = &syn
		pc.FastOpenClientFail = ks.FastOpenClientFail
	}
	if len(bytes.TrimSpace(line)) == 0 {
		if err == nil || errors.Is(err, io.EOF) {
			err = errors.New("server closed the probe without replying")
		}
		if isConnectFailure(err) {
			return fail(fmt.Errorf("connecting: %w", err))
		}
		return fail(fmt.Errorf("reading probe reply: %w", err))
	}
	var reply common.ProbeReply
	if jerr := json.Unmarshal(bytes.TrimSpace(line), &reply); jerr != nil {
		return fail(fmt.Errorf("unexpected probe reply %q: %w", truncateForError(line), jerr))
	}
	if reply.Status != "ready" {
		return fail(fmt.Errorf("server not ready: %q", reply.Status))
	}
	return pc, &reply, nil
}

// truncateForError keeps an unexpected reply short in an error message.
func truncateForError(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// FastOpenProbeFor returns the cached probe for host (as dialled, on the
// client's TCP port), or nil when none has run.
func (c *Client) FastOpenProbeFor(host string) *common.FastOpenProbe {
	return c.cachedFastOpenProbe(joinHostPort(host, c.serverTCPPort))
}

// Errors FastOpenReadiness reports without probing.
const (
	fastOpenReadinessDisabled    = "disabled by configuration"
	fastOpenReadinessUnsupported = "unsupported on this platform"
)

// FastOpenReadiness returns the cached probe for host, running it first
// when none is cached. With TFO disabled by configuration or unsupported
// on this platform it runs nothing and returns a probe with Usable false
// and Error saying why, so callers can print the readiness line uniformly.
func (c *Client) FastOpenReadiness(ctx context.Context, host string) *common.FastOpenProbe {
	notRun := func(reason string) *common.FastOpenProbe {
		return &common.FastOpenProbe{
			Address:    joinHostPort(host, c.serverTCPPort),
			Time:       time.Now(),
			Error:      reason,
			ClientHost: common.FastOpenHostInfo{Platform: runtime.GOOS, Sysctl: -1, BlackholeTimeoutSec: -1},
		}
	}
	if c.fastOpenDisabledByConfig() {
		return notRun(fastOpenReadinessDisabled)
	}
	if !isTCPFastOpenSupported() {
		return notRun(fastOpenReadinessUnsupported)
	}
	return c.probeFastOpen(ctx, host, c.serverTCPPort)
}

// DescribeFastOpenReadiness renders a probe as the one-line readiness
// summary the CLI and TUI print per address ("client on (sysctl 3); server
// ready (...); cookie granted; SYN data accepted") plus host-configuration
// warnings, each with its fix.
func DescribeFastOpenReadiness(p *common.FastOpenProbe) (summary string, warnings []string) {
	if p == nil {
		return "not probed", nil
	}
	switch p.Error {
	case fastOpenReadinessDisabled:
		return "disabled (--use-tcp-fast-open=false)", nil
	case fastOpenReadinessUnsupported:
		return fmt.Sprintf("unsupported on this platform (%s); TCP and TLS tests run without it", p.ClientHost.Platform), nil
	}

	var parts []string
	h := p.ClientHost
	switch {
	case h.ClientEnabled != nil && !*h.ClientEnabled:
		parts = append(parts, fmt.Sprintf("client OFF (sysctl %d)", h.Sysctl))
		warnings = append(warnings, "this host's kernel will not send TCP Fast Open; fix: "+h.ClientFixHint())
	case h.Sysctl >= 0:
		parts = append(parts, fmt.Sprintf("client on (sysctl %d)", h.Sysctl))
	default:
		parts = append(parts, "client on")
	}

	if !p.Reachable {
		parts = append(parts, "server probe failed: "+p.Error)
		return strings.Join(parts, "; "), warnings
	}

	switch {
	case p.Server != nil:
		parts = append(parts, describeServerReadiness(p.Server))
		switch hint := p.Server.FastOpen.ServerFixHint(); {
		case hint != "":
			warnings = append(warnings, "the server's kernel will not accept TCP Fast Open; fix: "+hint)

		case !p.Server.FastOpenTCPListener:
			warnings = append(warnings, "the server could not enable TCP Fast Open on its TCP listener; check its log and net.ipv4.tcp_fastopen")
		}
	case p.LegacyServer:
		parts = append(parts, "older netsplain server (no readiness info)")
	}

	parts = append(parts, describeProbeConnections(p.Connections)...)
	return strings.Join(parts, "; "), warnings
}

// describeServerReadiness summarizes ServerInfo readiness capabilities.
func describeServerReadiness(s *common.ServerInfo) string {
	state := "ready"
	if s.FastOpen.ServerEnabled != nil && !*s.FastOpen.ServerEnabled {
		state = "NOT accepting TFO"
	}
	var details []string
	details = append(details, fmt.Sprintf("protocol %d", s.ProtocolVersion))
	if s.FastOpen.Sysctl >= 0 {
		details = append(details, fmt.Sprintf("sysctl %d", s.FastOpen.Sysctl))
	}
	switch {
	case s.FastOpenTCPListener && s.FastOpenTLSListener:
		details = append(details, "TFO on TCP+TLS listeners")
	case s.FastOpenTCPListener:
		details = append(details, "TFO on TCP listener")
	default:
		details = append(details, "TFO not enabled on its listeners")
	}
	if s.TLSPort == 0 {
		details = append(details, "no TLS listener")
	}
	return fmt.Sprintf("server %s (%s)", state, strings.Join(details, ", "))
}

// describeProbeConnections turns the probe connections' kernel verdicts
// into the cookie and SYN-data parts of the readiness line.
func describeProbeConnections(conns []common.FastOpenProbeConn) []string {
	var cookie, synData bool
	var known bool
	var fails []common.FastOpenClientFail
	for _, pc := range conns {
		if pc.Error != "" || pc.SYNData == nil {
			continue
		}
		known = true
		if *pc.SYNData {
			cookie, synData = true, true
		}
		if pc.FastOpenClientFail != common.FastOpenFailNone {
			fails = append(fails, pc.FastOpenClientFail)
		}
	}
	if !known {
		return []string{"SYN data verdict unavailable on this platform"}
	}
	var out []string
	for _, f := range fails {
		switch f {
		case common.FastOpenFailDataNotAcked:
			return append(out, "cookie granted", "SYN data NOT acknowledged (dropped on the path?)")
		case common.FastOpenFailSYNRetransmitted:
			return append(out, "SYN with data had to be retransmitted (dropped on the path?)")
		}
	}
	if !cookie {
		last := common.FastOpenFailNone
		if len(fails) > 0 {
			last = fails[len(fails)-1]
		}
		if last == common.FastOpenFailCookieUnavailable {
			return []string{"no cookie granted", "SYN data not used"}
		}
		return []string{"SYN data not used"}
	}
	out = append(out, "cookie granted")
	if synData {
		out = append(out, "SYN data accepted")
	}
	return out
}

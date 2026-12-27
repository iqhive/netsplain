package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/iqhive/iqlog"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/mpquic"
)

// mpquicHandshakeTimeout bounds the MP-QUIC handshake (a variable so tests
// of the no-reply case need not wait the full 5 s).
var mpquicHandshakeTimeout = mpquic.HandshakeTimeout

// MP-QUIC notes (MPQUICInfo.Note), joined with "; ".
const (
	mpquicNoteOneAddr    = "one local address: single path (give --mp-quic-local-addrs two or more addresses of the server's family for multipath)"
	mpquicNoteNotNego    = "server did not negotiate multipath: ran single-path"
	mpquicNoteLowLatency = "low-latency scheduler stays on the lowest-RTT path"
	mpquicNoteWindows    = "Windows: one local address only"
	mpquicNoteFreeBSD    = "FreeBSD: one local address only for IPv4 (several IPv6 addresses work)"
)

// RunMPQUICTest runs the MP-QUIC test with the client's configuration
// (common.MPQUICConfig) and the QUIC test's parameters.
func (c *Client) RunMPQUICTest(params common.QUICTestParams) (*common.TestResult, error) {
	return c.RunMPQUICTestWithProgress(params, nil)
}

// RunMPQUICTestWithProgress is RunMPQUICTest with live progress reports
// (TestType common.MPQUICTest, Direction set on the download leg).
func (c *Client) RunMPQUICTestWithProgress(params common.QUICTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithMPQUICParams(params)
	return c.runMPQUICTestWithRequest(testReq, progressCallback)
}

// RunMPQUICTestWithRequest runs the MP-QUIC test described by testReq
// (TestRequest.MPQUIC holds its settings; zero fields mean the defaults).
func (c *Client) RunMPQUICTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	return c.runMPQUICTestWithRequest(testReq, progressCallback)
}

// runMPQUICTestWithRequest runs the test against every resolved address
// and keeps the best upload, like the QUIC test. A run that can only use
// one path still produces a result, with MPQUICInfo.Note saying why; an
// error means no MP-QUIC connection could be made, and its message names
// the cause (invalid options, no MP-QUIC listener, standard QUIC on that
// port, no reply, server without diagnostic capabilities, platform limit, a local address that
// cannot be used).
func (c *Client) runMPQUICTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (result *common.TestResult, err error) {
	defer func() { c.noteCapturePressure(result, err) }()

	check := testReq.MPQUIC.WithDefaults(true)
	check.LocalAddrs = nil
	if err := common.ValidateMPQUICOptions(check, runtime.GOOS); err != nil {
		return nil, err
	}
	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var best *common.TestResult
	var lastErr error
	for _, addr := range addresses {
		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		result, err := c.runMPQUICTestSingleAddress(&addrTestReq, progressCallback)
		if err != nil {
			if c.baseContext().Err() != nil {
				return nil, fmt.Errorf("%v: %w", err, context.Cause(c.baseContext()))
			}
			lastErr = err
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error testing MP-QUIC on address %s: %v", addr, err)
			}
			continue
		}

		if best == nil || result.MeanThroughput > best.MeanThroughput {
			best = result
		}
	}
	if best == nil {
		return nil, fmt.Errorf("failed to run MP-QUIC test on any resolved address: %w", lastErr)
	}
	return best, nil
}

// mpquicError is a failure whose message already names the cause; the
// library error stays reachable for errors.Is/As.
type mpquicError struct {
	msg string
	err error
}

func (e *mpquicError) Error() string { return e.msg }
func (e *mpquicError) Unwrap() error { return e.err }

// mpquicPlan is what one address's run uses: the server's MP-QUIC address
// and the local addresses of its family, with the notes the choice implies.
type mpquicPlan struct {
	server     netip.AddrPort
	locals     []netip.Addr
	notes      []string
	advertised int // MP-QUIC port the server's probe advertised, when different
}

// planMPQUIC resolves the server's MP-QUIC address for addr and picks the
// configured local addresses of its family (primary first). An address
// usable rejects (mpquic.CheckLocalAddr: not one of this host's; nil skips
// the check) is left out with a note, so one bad address of several still
// runs on the others; if none is left the run fails naming them. Several
// addresses on a platform that cannot choose the source per packet keep
// the primary only, with a note naming the limit.
func planMPQUIC(addr string, opts common.MPQUICOptions, goos string, usable func(netip.Addr) error) (mpquicPlan, error) {
	var plan mpquicPlan
	raddr, err := net.ResolveUDPAddr("udp", joinHostPort(addr, opts.Port))
	if err != nil {
		return plan, fmt.Errorf("failed to resolve MP-QUIC server %s: %w", addr, err)
	}
	ap := raddr.AddrPort()
	plan.server = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	v4 := plan.server.Addr().Is4()

	all, err := common.ParseMPQUICLocalAddrs(strings.Join(opts.LocalAddrs, ","))
	if err != nil {
		return plan, fmt.Errorf("mp-quic-local-addrs: %w", err)
	}
	var skipped []error
	for _, a := range all {
		if a.Is4() != v4 {
			continue
		}
		if usable != nil {
			if err := usable(a); err != nil {
				skipped = append(skipped, err)
				plan.notes = append(plan.notes, mpquicSkipNote(a, err))
				continue
			}
		}
		plan.locals = append(plan.locals, a)
	}
	if len(plan.locals) == 0 && len(skipped) > 0 {
		reasons := make([]string, len(skipped))
		for i, err := range skipped {
			reasons[i] = err.Error()
		}
		return plan, &mpquicError{msg: "mp-quic-local-addrs: " + strings.Join(reasons, "; "), err: skipped[0]}
	}
	if opts.MaxPaths > 0 && len(plan.locals) > opts.MaxPaths {
		plan.locals = plan.locals[:opts.MaxPaths]
	}
	oneOnly := common.MPQUICMultiAddrSupported(goos, v4) != nil
	if oneOnly && len(plan.locals) > 1 {
		plan.locals = plan.locals[:1]
	}
	switch {
	case goos == "windows":
		plan.notes = append(plan.notes, mpquicNoteWindows)
	case oneOnly:
		plan.notes = append(plan.notes, mpquicNoteFreeBSD)
	case len(plan.locals) < 2 && len(skipped) == 0:

		plan.notes = append(plan.notes, mpquicNoteOneAddr)
	}
	if opts.Scheduler == common.MPQUICSchedulerLowLatency && len(plan.locals) > 1 {
		plan.notes = append(plan.notes, mpquicNoteLowLatency)
	}
	return plan, nil
}

// mpquicSkipNote is the note for a configured local address left out of
// the run.
func mpquicSkipNote(a netip.Addr, err error) string {
	var le *mpquic.LocalAddrError
	if errors.As(err, &le) {
		return fmt.Sprintf("path %s skipped: %s", a, le.Reason())
	}
	return fmt.Sprintf("path %s skipped: %v", a, err)
}

func (c *Client) mpquicProbeCheck(addr string, tcpPort, port int) (int, error) {
	p := c.cachedFastOpenProbe(joinHostPort(addr, tcpPort))
	if p == nil || !p.Reachable {
		return 0, nil
	}
	switch {
	case p.LegacyServer:
		return 0, fmt.Errorf("server does not advertise MP-QUIC support; start a compatible server with --mp-quic")
	case p.Server == nil:
		return 0, nil
	case p.Server.MPQUICPort == 0:
		return 0, fmt.Errorf("server has no MP-QUIC listener (start it with --mp-quic)")
	case p.Server.MPQUICPort != port:
		return p.Server.MPQUICPort, nil
	}
	return 0, nil
}

func mpquicDialError(err error, server netip.AddrPort, advertised int, timeout time.Duration) error {
	port := int(server.Port())
	var msg string
	switch mpquic.Classify(err) {
	case mpquic.ErrProtocolMismatch:
		msg = fmt.Sprintf("UDP port %d did not negotiate MP-QUIC ALPN %s (check the server's --mp-quic-port, default %d)", port, common.MPQUICALPN, common.DefaultMPQUICPort)
	case mpquic.ErrNoReply:
		if advertised != 0 {
			return &mpquicError{msg: fmt.Sprintf("no MP-QUIC reply on UDP port %d within %s: the server advertises its MP-QUIC listener on UDP port %d, so set --mp-quic-port %d (if %d forwards to it, the forward or a firewall drops UDP)", port, timeout, advertised, advertised, port), err: err}
		}
		msg = fmt.Sprintf("no MP-QUIC reply on UDP port %d within %s: the server was not started with --mp-quic, uses an incompatible protocol, or UDP is blocked", port, timeout)
	case mpquic.ErrPlatform:
		msg = err.Error()
	case mpquic.ErrLocalAddr:
		msg = mpquicLocalAddrMessage(err)
	default:
		msg = fmt.Sprintf("failed to establish MP-QUIC session to %s (check that the server runs with --mp-quic and UDP port %d is allowed through the firewall): %v", server, port, err)
	}
	if advertised != 0 {
		msg += fmt.Sprintf(" (the server advertises MP-QUIC on UDP port %d)", advertised)
	}
	return &mpquicError{msg: msg, err: err}
}

// mpquicLocalAddrMessage names the local address an error chain blames
// (an *mpquic.LocalAddrError) and what to check.
func mpquicLocalAddrMessage(err error) string {
	var le *mpquic.LocalAddrError
	if !errors.As(err, &le) {
		return err.Error()
	}
	return fmt.Sprintf("MP-QUIC path from local address %s failed: %s (check --mp-quic-local-addrs and that address's route to the server)", le.Addr, le.Reason())
}

// mpquicRunError names the local address whose path took the connection
// down after the handshake (sending from it failed: the fork closes the
// whole connection on a send error); other errors pass through.
func mpquicRunError(err error) error {
	if err == nil || mpquic.Classify(err) != mpquic.ErrLocalAddr {
		return err
	}
	return &mpquicError{msg: mpquicLocalAddrMessage(err), err: err}
}

func (c *Client) runMPQUICTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	opts := testReq.MPQUIC.WithDefaults(true)
	if testReq.Size == "" {
		testReq.Size = common.LargeTest
	}
	data, err := quicTestPayload(testReq)
	if err != nil {
		return nil, err
	}
	advertised, err := c.mpquicProbeCheck(testReq.ServerAddr, testReq.ServerTCPPort, opts.Port)
	if err != nil {
		return nil, err
	}
	plan, err := planMPQUIC(testReq.ServerAddr, opts, runtime.GOOS, mpquic.CheckLocalAddr)
	if err != nil {
		return nil, err
	}
	plan.advertised = advertised

	conn, err := mpquic.Dial(c.baseContext(), mpquic.DialConfig{
		Server:     plan.server,
		LocalAddrs: plan.locals,
		Scheduler:  opts.Scheduler,
		MaxPaths:   opts.MaxPaths,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: !c.tlsVerifyCert, //nolint:gosec // configurable; self-signed test servers are the default workflow
			ServerName:         stripBrackets(testReq.ServerAddr),
		},
		HandshakeTimeout: mpquicHandshakeTimeout,
	})
	if err != nil {
		if c.baseContext().Err() != nil {
			return nil, err
		}
		return nil, mpquicDialError(err, plan.server, plan.advertised, mpquicHandshakeTimeout)
	}
	defer func() { _ = conn.Close() }()

	stopCancellation := context.AfterFunc(c.baseContext(), func() { conn.Abort("test cancelled") })
	defer stopCancellation()

	legs := conn.Legs()
	iqlog.Debugf("MP-QUIC: connected to %s from %v (multipath negotiated: %v)", plan.server, conn.LocalAddrs(), conn.Negotiated())

	stream, err := conn.OpenStream(c.baseContext())
	if err != nil {
		return nil, mpquicRunError(fmt.Errorf("failed to open MP-QUIC stream: %w", err))
	}
	defer stream.Close()

	if missing := conn.WaitPaths(c.baseContext()); len(missing) > 0 {
		iqlog.Debugf("MP-QUIC: paths from %v had not carried traffic both ways before the test", missing)
	}

	locals := make([]string, 0, len(conn.LocalAddrs()))
	for _, a := range conn.LocalAddrs() {
		locals = append(locals, a.String())
	}
	var upInfo *common.MPQUICInfo
	run := quicRun{
		testType: common.MPQUICTest,
		module:   common.MPQUICGoModule,

		pathTag: conn.PathTag(),

		legEnding: func(common.Direction) { legs.Mark() },
		legDone: func(dir common.Direction, r *common.TestResult) {
			var serverFlows []common.MPQUICFlow
			if r.MPQUIC != nil {
				serverFlows = r.MPQUIC.ServerFlows
			}
			info := &common.MPQUICInfo{
				Negotiated:  conn.Negotiated(),
				Scheduler:   opts.Scheduler,
				MaxPaths:    opts.MaxPaths,
				LocalAddrs:  locals,
				Paths:       legs.Leg(dir, serverFlows, r.Duration),
				ServerFlows: serverFlows,
			}
			info.Note = mpquicNote(plan, info, conn.LocalAddrs(), conn.PathErrors())
			r.MPQUIC = info
			switch {
			case dir == common.DirectionUpload:
				upInfo = info

			case upInfo != nil:

				legs.Align(upInfo.Paths, info.Paths)
			}
		},
	}
	result, err := c.runQUICThroughput(stream, data, testReq, progressCallback, run)
	if err != nil {
		return nil, mpquicRunError(err)
	}
	return result, nil
}

// mpquicNote reports the plan, negotiation status and unused source paths.
// Failed paths report their reason while other paths keep carrying traffic.
func mpquicNote(plan mpquicPlan, info *common.MPQUICInfo, locals []netip.Addr, pathErrs map[netip.Addr]error) string {
	notes := append([]string(nil), plan.notes...)
	if !info.Negotiated {
		notes = append(notes, mpquicNoteNotNego)
	}
	if len(locals) > 1 {
		for _, a := range locals {
			if mpquicPathCarried(info.Paths, a) {
				continue
			}
			if err := pathErrs[a]; err != nil {
				notes = append(notes, fmt.Sprintf("path %s failed: %s", a, mpquicPathErrorReason(err)))
				continue
			}
			notes = append(notes, fmt.Sprintf("path %s carried no traffic", a))
		}
	}
	return strings.Join(notes, "; ")
}

// mpquicPathErrorReason words why a path failed to open, without its
// address (the note names it).
func mpquicPathErrorReason(err error) string {
	var le *mpquic.LocalAddrError
	if errors.As(err, &le) {
		return le.Reason()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "not validated in time (the server's PATH_RESPONSE never arrived)"
	}
	return err.Error()
}

// mpquicPathCarried reports whether the path from local address a moved
// the client's side of the leg: a rate above zero (the client's own bytes).
func mpquicPathCarried(paths []common.MPQUICPath, a netip.Addr) bool {
	for _, p := range paths {
		ap, err := netip.ParseAddrPort(p.Local)
		if err == nil && ap.Addr().Unmap() == a && p.Mbps > 0 {
			return true
		}
	}
	return false
}

//go:build linux

package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

// tcpStateSYNSent is Linux's TCP_SYN_SENT (tcpi_state). A socket dialled
// with TCP_FASTOPEN_CONNECT and a cached cookie sits in it until the first
// write sends the SYN with the data; without a cookie the dial itself ran
// the (cookie-request) handshake and the socket is already established.
const tcpStateSYNSent = 2

// trialsSupported reports whether this build can run investigation trials.
func trialsSupported() bool { return true }

// trialConn is a trial's socket with the raw access the trial needs.
type trialConn struct {
	tc  *net.TCPConn
	raw syscall.RawConn
	v6  bool
}

// stats reads the kernel's TCP_INFO (nil on error).
func (t *trialConn) stats() *common.TCPKernelStats {
	var st *common.TCPKernelStats
	if t.raw == nil {
		return nil
	}
	_ = t.raw.Control(func(fd uintptr) {
		st, _ = common.TCPKernelStatsFromFD(int(fd))
	})
	return st
}

func (t *trialConn) ttlOption() (level, opt int) {
	if t.v6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

// ttl returns the socket's current outgoing TTL / hop limit (64 when it
// cannot be read).
func (t *trialConn) ttl() int {
	level, opt := t.ttlOption()
	v := 64
	_ = t.raw.Control(func(fd uintptr) {
		if got, err := unix.GetsockoptInt(int(fd), level, opt); err == nil && got > 0 {
			v = got
		}
	})
	return v
}

func (t *trialConn) setTTL(ttl int) error {
	level, opt := t.ttlOption()
	var serr error
	if err := t.raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), level, opt, ttl)
	}); err != nil {
		return err
	}
	return serr
}

// sackedSegments reads tcpi_sacked (segments the peer SACKed above the
// cumulative ACK), which the shared TCPKernelStats does not carry.
func (t *trialConn) sackedSegments() uint32 {
	var n uint32
	_ = t.raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			n = info.Sacked
		}
	})
	return n
}

// abort closes with SO_LINGER 0: a RST, no TIME_WAIT, and the unsent
// upload of a stalled flow is discarded instead of retransmitted on.
func (t *trialConn) abort() {
	_ = t.tc.SetLinger(0)
	_ = t.tc.Close()
}

// firstWriteConn records the size of the first write: the bytes a TLS
// trial's ClientHello put in the SYN.
type firstWriteConn struct {
	net.Conn
	first int
	wrote bool
}

func (f *firstWriteConn) Write(p []byte) (int, error) {
	if !f.wrote {
		f.wrote = true
		f.first = len(p)
	}
	return f.Conn.Write(p)
}

// ackTTLDelay is how long after the SYN-carrying write the TTL is lowered:
// a quarter of the minimum RTT, so the SYN has left and the SYN-ACK (and
// with it the handshake ACK) is still most of a round trip away.
func ackTTLDelay(minRTT time.Duration) time.Duration {
	d := minRTT / 4
	if minRTT <= 0 {
		d = time.Millisecond
	}
	return min(max(d, 100*time.Microsecond), 2*time.Millisecond)
}

// waitPrecise waits d without time.Sleep so sub-millisecond delays do not
// inherit timer-poller rounding. The ACK TTL test needs the TTL change to
// precede the SYN-ACK; its wait is bounded by ackTTLDelay.
func waitPrecise(d time.Duration) {
	if d >= 5*time.Millisecond {
		time.Sleep(d)
		return
	}
	for end := time.Now().Add(d); time.Now().Before(end); {
		runtime.Gosched()
	}
}

// runTFOTrial runs one trial connection (see trialSpec) and classifies it:
// healthy, stalled (early-verdict rule or the end rule at the verdict
// cap), syn-data-not-acked / cookie-unavailable (from the kernel's TFO
// verdict), connect-failed, or error.
func runTFOTrial(ctx context.Context, sp trialSpec) trialRun {
	tr := trialRun{InvestigationTrial: common.InvestigationTrial{
		Seq: sp.Seq, Arm: sp.Arm, Port: sp.Port, Pinned: sp.LocalPort > 0, AckTTL: sp.AckTTL,
	}}
	start := time.Now()
	fail := func(outcome, phase string, err error) trialRun {
		tr.Outcome, tr.Phase = outcome, phase
		if err != nil {
			tr.Error = err.Error()
		}
		if ctx.Err() != nil {
			tr.Outcome, tr.Phase = common.TrialError, ""
		}
		tr.DurationMs = millis(time.Since(start))
		return tr
	}
	ip := net.ParseIP(sp.Addr)
	if ip == nil {
		return fail(common.TrialError, "", fmt.Errorf("%q is not an IP address", sp.Addr))
	}

	dctx, cancel := context.WithTimeout(ctx, tfoTrialConnectTimeout)
	defer cancel()
	var conn *net.TCPConn
	var err error
	switch {
	case sp.CookieOnly:
		conn, err = dialTrialCookieOnly(dctx, ip, sp)

	default:
		conn, err = dialTrial(dctx, ip, sp)
	}
	if err != nil {
		if isLocalDialError(err) {
			return fail(common.TrialError, "", err)
		}
		return fail(common.TrialConnectFailed, common.PhaseHandshake, err)
	}
	t := &trialConn{tc: conn, v6: ip.To4() == nil}
	t.raw, _ = conn.SyscallConn()
	closed := false
	defer func() {
		if !closed {
			t.abort()
		}
	}()
	if la, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		tr.LocalPort = la.Port
	}
	_ = conn.SetDeadline(start.Add(tfoTrialConnectTimeout))

	req := trialRequest(sp.TFO || sp.CookieOnly || sp.NoCookie)
	var stream net.Conn = conn
	var tlsConn *tls.Conn
	synBytes := 0
	origTTL, lowered, ttlApplied := 0, false, false
	restoreTTL := func() {
		if lowered {
			_ = t.setTTL(origTTL)
			lowered = false
		}
	}
	defer restoreTTL()

	switch {
	case sp.TLS:
		fw := &firstWriteConn{Conn: conn}

		tlsConn = tls.Client(fw, &tls.Config{InsecureSkipVerify: true, ServerName: sp.Addr})
		if err := tlsConn.HandshakeContext(dctx); err != nil {
			return fail(common.TrialConnectFailed, common.PhaseHandshake, fmt.Errorf("tls handshake: %w", err))
		}
		synBytes = fw.first
		if _, err := tlsConn.Write(req); err != nil {
			return fail(common.TrialConnectFailed, common.PhaseHandshake, fmt.Errorf("sending request: %w", err))
		}
		stream = tlsConn

	default:

		pre := t.stats()
		deferred := pre != nil && pre.State == tcpStateSYNSent
		first := req
		if sp.SplitBytes > 0 && sp.SplitBytes < len(req) {
			first = req[:sp.SplitBytes]
		}
		if _, err := conn.Write(first); err != nil {
			return fail(common.TrialConnectFailed, common.PhaseHandshake, fmt.Errorf("sending request: %w", err))
		}
		if deferred {
			synBytes = len(first)
		}
		if sp.AckTTL > 0 {
			switch {
			case !deferred:
				tr.Error = "handshake completed before the TTL could be lowered (no TFO cookie cached)"

			default:

				waitPrecise(ackTTLDelay(sp.MinRTT))
				origTTL = t.ttl()
				switch err := t.setTTL(sp.AckTTL); {
				case err != nil:
					tr.Error = "lowering the TTL: " + err.Error()

				default:
					lowered = true

					switch now := t.stats(); {
					case now != nil && now.State == tcpStateSYNSent:
						ttlApplied = true

					default:
						tr.Error = "the SYN-ACK arrived before the TTL could be lowered"
					}
				}
			}
		}
		if len(first) < len(req) {
			if _, err := conn.Write(req[len(first):]); err != nil {
				return fail(common.TrialConnectFailed, common.PhaseHandshake, fmt.Errorf("sending request: %w", err))
			}
		}
	}

	br := bufio.NewReaderSize(stream, 4096)
	line, err := br.ReadBytes('\n')
	readyAt := time.Now()
	restoreTTL()
	if err != nil {
		return fail(common.TrialConnectFailed, common.PhaseHandshake, fmt.Errorf("waiting for the ready ack: %w", err))
	}
	var ack map[string]string
	if jerr := json.Unmarshal(line, &ack); jerr != nil || ack["status"] != "ready" {
		return fail(common.TrialError, common.PhaseHandshake, fmt.Errorf("unexpected ready ack %q", trimForError(line)))
	}
	tr.ReadyMs = millis(readyAt.Sub(start))

	st := t.stats()
	var baseAcked uint64
	if st != nil {
		syn := st.SYNData
		tr.SYNData = &syn
		tr.FastOpenClientFail = st.FastOpenClientFail
		tr.InitialSndWnd = st.SndWnd
		tr.RcvWScale = st.RcvWScale
		tr.MSS = st.SndMSS
		tr.MinRTT = time.Duration(st.MinRTTUs) * time.Microsecond
		baseAcked = st.BytesAcked
		if !syn {
			synBytes = 0
		}
	}
	tr.SYNBytes = synBytes

	_ = conn.SetDeadline(time.Time{})
	capAt := readyAt.Add(trialVerdictCap(tr.MinRTT))
	_ = stream.SetWriteDeadline(capAt.Add(2 * time.Second))
	upload := trialPayload(tfoTrialUploadBytes)
	writeDone := make(chan error, 1)
	go func() {
		var werr error
		for off := 0; off < len(upload) && werr == nil; {
			end := min(off+32<<10, len(upload))
			var n int
			n, werr = stream.Write(upload[off:end])
			off += n
		}
		writeDone <- werr
	}()
	wch := writeDone
	var writerErr error
	waitWriter := func() {
		if wch != nil {
			writerErr = <-wch
			wch = nil
		}
	}

	stallAfter := max(tfoTrialStallFloor, 10*tr.MinRTT)
	stallLimit := uint64(synBytes) + 1 + 2*uint64(tr.InitialSndWnd)
	lastAcked, lastProgress := baseAcked, readyAt
	last := st
	writerFinished := false
	verdict := ""
	var endAt time.Time
	timer := time.NewTimer(tfoTrialSampleEvery)
	defer timer.Stop()
	for verdict == "" {
		select {
		case <-ctx.Done():
			verdict = "cancelled"
			continue
		case writerErr = <-wch:
			wch = nil
			writerFinished = true
		case <-timer.C:
		}

		next := tfoTrialSampleEvery
		if writerFinished {
			next = min(next, 500*time.Microsecond)
		}
		timer.Reset(next)
		now := time.Now()
		s := t.stats()
		if s == nil {
			verdict = "error"
			writerErr = errors.New("TCP_INFO unavailable")
			continue
		}
		last = s
		if s.BytesAcked > lastAcked {
			lastAcked, lastProgress = s.BytesAcked, now
		}
		switch {
		case writerFinished && writerErr != nil:
			verdict = "error"
		case writerFinished && s.Unacked == 0 && s.NotsentBytes == 0:
			verdict, endAt = common.TrialHealthy, now
		case now.Sub(lastProgress) >= stallAfter && s.Unacked >= 2 && (tr.InitialSndWnd == 0 || s.BytesAcked < stallLimit):

			verdict, endAt = common.TrialStalled, now
		case now.After(capAt):
			endAt = now

			collapsed := s.TotalRTO >= 2
			if s.NoRTOCounts {
				collapsed = s.SndSSThresh > 0 && s.SndSSThresh <= 4
			}
			switch {
			case collapsed && s.RetransRatio() >= 0.10 && s.SndCwnd <= 4:
				verdict = common.TrialStalled

			default:
				verdict = common.TrialHealthy
			}
		}
	}
	if endAt.IsZero() {
		endAt = time.Now()
	}
	if last != nil {
		tr.BytesAcked = last.BytesAcked

		tr.Delivered = last.BytesAcked + uint64(t.sackedSegments())*uint64(max(last.SndMSS, 1))
		if el := endAt.Sub(readyAt).Seconds(); el > 0 && last.BytesAcked >= baseAcked {
			tr.Mbps = float64(last.BytesAcked-baseAcked) * 8 / el / 1e6
		}
	}
	tr.DurationMs = millis(endAt.Sub(start))

	if sp.AckTTL > 0 && !ttlApplied && verdict != "cancelled" {
		verdict = "ttl"
	}
	switch verdict {
	case "ttl":
		msg := tr.Error
		tr.Error = ""
		if fin := t.stats(); fin != nil {
			recordFinal(&tr, fin)
		}
		return fail(common.TrialError, "", errors.New(msg))
	case "cancelled":
		return fail(common.TrialError, "", ctx.Err())
	case "error":
		tr.Error = ""
		if fin := t.stats(); fin != nil {
			recordFinal(&tr, fin)
		}
		return fail(common.TrialError, "", fmt.Errorf("upload: %v", writerErr))
	case common.TrialStalled:
		tr.Outcome = common.TrialStalled
		tr.Phase = common.PhaseLater
		mss := uint64(tr.MSS)
		if mss == 0 {
			mss = 1448
		}
		if tr.BytesAcked < uint64(synBytes)+1+uint64(tr.InitialSndWnd)+4*mss {
			tr.Phase = common.PhaseFirstWindow
		}
		if sp.WaitResultOnStall {
			res := readTrialResult(br, stream, readyAt.Add(time.Second+tfoTrialResultWait))
			attachServerView(&tr, res, t)
		}
	default:
		tr.Outcome = common.TrialHealthy
		tfoArm := sp.TFO || sp.CookieOnly || sp.NoCookie
		switch {
		case tfoArm && (tr.FastOpenClientFail == common.FastOpenFailDataNotAcked || tr.FastOpenClientFail == common.FastOpenFailSYNRetransmitted):
			tr.Outcome, tr.Phase = common.TrialSYNDataNotAcked, common.PhaseSYNData
		case tfoArm && !sp.CookieOnly && tr.FastOpenClientFail == common.FastOpenFailCookieUnavailable && (tr.SYNData == nil || !*tr.SYNData):
			tr.Outcome = common.TrialCookieUnavailable
		}
		if !writerFinished {
			break
		}

		if tlsConn != nil {
			_ = tlsConn.CloseWrite()
		}
		_ = conn.CloseWrite()
		if !sp.SkipResult {
			tr.ResultChecked = true
			res := readTrialResult(br, stream, time.Now().Add(tfoTrialResultWait))
			if res != nil {
				tr.ResultOnEOF = time.Since(readyAt) < 900*time.Millisecond
				attachServerView(&tr, res, t)

				_ = stream.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				if _, err := io.Copy(io.Discard, io.LimitReader(br, 1<<20)); err == nil {
					waitWriter()
					if fin := t.stats(); fin != nil {
						recordFinal(&tr, fin)
					}
					_ = conn.Close()
					closed = true
					return tr
				}
			}
		}
	}
	if fin := t.stats(); fin != nil {
		recordFinal(&tr, fin)
	}
	t.abort()
	closed = true
	waitWriter()
	return tr
}

// recordFinal copies the end-of-trial kernel counters into the trial.
func recordFinal(tr *trialRun, fin *common.TCPKernelStats) {
	tr.Final = fin
	tr.RetransPct = fin.RetransRatio() * 100
	tr.TotalRTO = int(fin.TotalRTO)
	tr.Traffic = int64(fin.BytesSent + fin.BytesReceived)
	if tr.Server != nil && tr.ClientDataSegsOut == 0 {
		tr.ClientDataSegsOut = int(fin.DataSegsOut)
	}
}

// attachServerView records optional server connection diagnostics and
// the client's data-segment count at receipt for one-way loss comparison.
func attachServerView(tr *trialRun, res *common.TestResult, t *trialConn) {
	if res == nil || res.ServerConn == nil {
		return
	}
	tr.Server = res.ServerConn
	if res.ServerConn.TCP.SegmentCounts() {
		tr.ServerDataSegsIn = int(res.ServerConn.TCP.DataSegsIn)
		if s := t.stats(); s != nil {
			tr.ClientDataSegsOut = int(s.DataSegsOut)
		}
	}
}

// readTrialResult reads the server's one-line per-connection result.
func readTrialResult(br *bufio.Reader, conn net.Conn, deadline time.Time) *common.TestResult {
	_ = conn.SetReadDeadline(deadline)
	line, err := br.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil
	}
	var res common.TestResult
	if json.Unmarshal(line, &res) != nil {
		return nil
	}
	return &res
}

// dialTrial dials a trial connection with the arm's socket options set
// before connect.
func dialTrial(ctx context.Context, ip net.IP, sp trialSpec) (*net.TCPConn, error) {
	d := net.Dialer{
		Control: func(network, address string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				set := func(level, opt, v int, what string) {
					if serr == nil {
						if err := unix.SetsockoptInt(int(fd), level, opt, v); err != nil {
							serr = fmt.Errorf("%s: %w", what, err)
						}
					}
				}

				set(unix.SOL_SOCKET, unix.SO_REUSEADDR, 1, "SO_REUSEADDR")
				if sp.TFO || sp.NoCookie {
					set(unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1, "TCP_FASTOPEN_CONNECT")
				}
				if sp.NoCookie {
					set(unix.IPPROTO_TCP, unix.TCP_FASTOPEN_NO_COOKIE, 1, "TCP_FASTOPEN_NO_COOKIE")
				}
				if sp.DelayedAck {
					set(unix.IPPROTO_TCP, unix.TCP_QUICKACK, 0, "TCP_QUICKACK")
				}
			}); err != nil {
				return err
			}
			return serr
		},
	}

	laddr := &net.TCPAddr{Port: sp.LocalPort}
	if ip.To4() == nil {
		laddr.IP = net.IPv6unspecified
	}
	d.LocalAddr = laddr
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(sp.Addr, strconv.Itoa(sp.Port)))
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("unexpected connection type %T", c)
	}
	return tc, nil
}

// dialTrialCookieOnly opens a connection with a zero-length MSG_FASTOPEN:
// the SYN carries the cached cookie but no data, so the server accepts the
// connection at SYN time yet has nothing to answer until the request
// follows the handshake.
func dialTrialCookieOnly(ctx context.Context, ip net.IP, sp trialSpec) (*net.TCPConn, error) {
	family := unix.AF_INET
	var sa unix.Sockaddr
	switch ip4 := ip.To4(); {
	case ip4 != nil:
		s := &unix.SockaddrInet4{Port: sp.Port}
		copy(s.Addr[:], ip4)
		sa = s

	default:
		family = unix.AF_INET6
		s := &unix.SockaddrInet6{Port: sp.Port}
		copy(s.Addr[:], ip.To16())
		sa = s
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	owned := false
	defer func() {
		if !owned {
			_ = unix.Close(fd)
		}
	}()

	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return nil, fmt.Errorf("SO_REUSEADDR: %w", err)
	}
	var lsa unix.Sockaddr = &unix.SockaddrInet4{Port: sp.LocalPort}
	if family == unix.AF_INET6 {
		lsa = &unix.SockaddrInet6{Port: sp.LocalPort}
	}
	if err := unix.Bind(fd, lsa); err != nil {
		return nil, fmt.Errorf("bind %d: %w", sp.LocalPort, err)
	}
	if err := unix.Sendto(fd, nil, unix.MSG_FASTOPEN, sa); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		return nil, fmt.Errorf("sendto MSG_FASTOPEN: %w", err)
	}
	if err := waitConnected(ctx, fd); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "tfo-trial")
	owned = true
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("unexpected connection type %T", c)
	}
	return tc, nil
}

// isLocalDialError reports whether a dial failed on this host before any
// packet left (binding the pinned port, setting a socket option).
func isLocalDialError(err error) bool {
	if errors.Is(err, unix.EADDRINUSE) || errors.Is(err, unix.EADDRNOTAVAIL) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) && (op.Op == "bind" || op.Op == "socket") {
		return true
	}
	msg := err.Error()
	for _, s := range []string{"SO_REUSEADDR", "TCP_FASTOPEN", "TCP_QUICKACK", "bind "} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// portBindable reports whether a pinned trial could bind port now (once
// a trial leaves nothing on its port, as an aborted one does, another
// program's socket may take it).
func portBindable(port int, v6 bool) bool {
	family := unix.AF_INET
	var sa unix.Sockaddr = &unix.SockaddrInet4{Port: port}
	if v6 {
		family, sa = unix.AF_INET6, &unix.SockaddrInet6{Port: port}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	return unix.Bind(fd, sa) == nil
}

// trimForError keeps unexpected peer data short in an error message.
func trimForError(b []byte) string {
	if len(b) > 80 {
		return string(b[:80]) + "..."
	}
	return string(b)
}

// waitConnected polls a nonblocking socket until its connect completes,
// fails or ctx ends.
func waitConnected(ctx context.Context, fd int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(pfd, 50)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("poll: %w", err)
		}
		if n == 0 || pfd[0].Revents == 0 {
			continue
		}
		soerr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			return fmt.Errorf("SO_ERROR: %w", err)
		}
		if soerr != 0 {
			return fmt.Errorf("connect: %w", unix.Errno(soerr))
		}
		return nil
	}
}

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// tcpDialInfo records how one TCP/TLS test stream was dialled, for
// captureTCPStreamDiag. dialTCPTestConn fills the dial fields; the caller
// stamps Ready (and InitialSndWnd) once the server's ready ack arrived and
// SYNBytes with the bytes it wrote before the handshake could complete.
type tcpDialInfo struct {
	Start     time.Time
	Connected time.Time
	Ready     time.Time
	// FastOpen: dialled with TCP_FASTOPEN_CONNECT.
	FastOpen bool
	TLS      bool
	// SYNBytes is the request (or ClientHello) written before the
	// handshake completed: the SYN payload when the kernel used TFO.
	SYNBytes      int
	InitialSndWnd uint32
}

// fastOpenDialEnabled reports whether the plain TCP/TLS test path should
// dial this request's streams with TCP Fast Open: !testReq.NoFastOpen,
// not disabled by --use-tcp-fast-open=false, supported on this platform,
// and the cached probe for the address did not see SYN data dropped
// (FastOpenFailDataNotAcked / FastOpenFailSYNRetransmitted), which would
// cost every stream a SYN retransmission timeout.
//
// A probe that only saw cookie-unavailable does not turn TFO off: a cookie
// request is an ordinary SYN with an empty option, costs nothing, and every
// stream that carries one adds evidence (option stripped on the path, or a
// server that never grants cookies) for the detector.
func (c *Client) fastOpenDialEnabled(testReq *common.TestRequest) bool {
	if testReq == nil || testReq.NoFastOpen || c.fastOpenDisabledByConfig() || !isTCPFastOpenSupported() {
		return false
	}
	if p := c.cachedFastOpenProbe(joinHostPort(testReq.ServerAddr, testReq.ServerTCPPort)); p != nil && probeSawSYNDataDropped(p) {
		return false
	}
	return true
}

// probeSawSYNDataDropped reports whether any probe connection's SYN data
// was not acknowledged or had to be retransmitted.
func probeSawSYNDataDropped(p *common.FastOpenProbe) bool {
	for _, pc := range p.Connections {
		switch pc.FastOpenClientFail {
		case common.FastOpenFailDataNotAcked, common.FastOpenFailSYNRetransmitted:
			return true
		}
	}
	return false
}

// dialTCPTestConn dials one test stream to testReq.ServerAddr: the TLS port
// over TLS when useTLS, else the TCP port; with TCP_FASTOPEN_CONNECT when
// tfo (the first write - the JSON request, or the TLS ClientHello - then
// rides in the SYN). ctx bounds the dial as dialTimeout does today.
func (c *Client) dialTCPTestConn(ctx context.Context, testReq *common.TestRequest, useTLS, tfo bool) (net.Conn, tcpDialInfo, error) {
	var tlsConfig *tls.Config
	if useTLS {
		tlsConfig = &tls.Config{
			InsecureSkipVerify: !testReq.TLSVerifyCert, //nolint:gosec // configurable; self-signed test servers are the default workflow
			ServerName:         stripBrackets(testReq.ServerAddr),
		}
	}
	return c.dialTCPTestConnWith(ctx, testReq, tlsConfig, tfo)
}

// dialTCPTestConnWith is dialTCPTestConn with the caller's TLS
// configuration (nil dials plain TCP): the TLS Fast Open test keeps its
// TLS 1.3-only, session-cache configuration for its resumption check.
//
// The TCP connect and the TLS handshake are timed separately: Connected is
// when connect() returned, which with TCP_FASTOPEN_CONNECT and a cached
// cookie is before any packet left (the SYN goes out with the first write,
// the ClientHello here), so ConnectMs near zero is itself a sign the kernel
// meant to use Fast Open.
func (c *Client) dialTCPTestConnWith(ctx context.Context, testReq *common.TestRequest, tlsConfig *tls.Config, tfo bool) (net.Conn, tcpDialInfo, error) {
	useTLS := tlsConfig != nil
	port := testReq.ServerTCPPort
	if useTLS {
		if testReq.ServerTLSPort > 0 {
			port = testReq.ServerTLSPort
		}
	}
	serverAddr := joinHostPort(testReq.ServerAddr, port)

	dialer := &net.Dialer{Timeout: dialTimeout}
	if tfo {
		setupTCPFastOpenDialer(dialer)
	}

	info := tcpDialInfo{Start: time.Now(), FastOpen: tfo, TLS: useTLS}
	raw, err := dialer.DialContext(ctx, "tcp", serverAddr)
	info.Connected = time.Now()
	if err != nil {
		return nil, info, err
	}
	if !useTLS {
		return raw, info, nil
	}

	hsCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn := tls.Client(raw, tlsConfig)
	if err := conn.HandshakeContext(hsCtx); err != nil {
		_ = raw.Close()
		if tfo && errors.Is(err, syscall.ECONNREFUSED) {
			return nil, info, fmt.Errorf("%s refused the connection (no TLS listener on port %d? older servers and --tls-listener=false have none): %w", serverAddr, port, err)
		}
		return nil, info, fmt.Errorf("TLS handshake with %s: %w", serverAddr, err)
	}
	return conn, info, nil
}

// closeOnCancel closes conn as soon as ctx, the context of whoever asked
// for the test, is done. That ends any read or write the stream waits in,
// which a deadline would not: the next step of the test sets its own, and
// the one for the result is as long as the test.
func closeOnCancel(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() { _ = conn.Close() })
}

// isConnectFailure reports the errors a connection attempt that never
// established gets from the kernel: refused (a RST answering the SYN),
// reset, or unreachable.
func isConnectFailure(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}

// ackReadError wraps the failure to read a plain TCP stream's ready ack.
// On a TFO dial connect() returned before any packet left and, with a
// cached cookie, the request write only queued the SYN, so a server that
// is down or unreachable surfaces on this first read: it is reported as
// the connect failure it would have been without TFO, not as a server
// that accepted the connection and then failed to answer.
func ackReadError(dial tcpDialInfo, err error) error {
	if dial.FastOpen && !dial.TLS && isConnectFailure(err) {
		return fmt.Errorf("failed to connect to server: %w", err)
	}
	return fmt.Errorf("failed to receive server acknowledgment: %w", err)
}

// writeTestRequest writes a stream's encoded JSON request. On a TFO dial
// connect() returned before any packet left, so this write is the connect:
// it carries the SYN (and the request in it, given a cookie) and, without a
// cookie, blocks until the handshake completes. It is therefore bounded
// like the dial (dialTimeout, and ctx so a sibling's failure aborts it),
// where an unbounded write would wait out the kernel's SYN retries
// (~2 minutes) on a black-holed server, and its failure reads as the
// connect failure it is.
func writeTestRequest(ctx context.Context, conn net.Conn, dial tcpDialInfo, req []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(dialTimeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetWriteDeadline(time.Unix(1, 0)) })
	_, err := conn.Write(req)
	stop()
	_ = conn.SetWriteDeadline(time.Time{})
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
	}
	if dial.FastOpen && !dial.TLS {
		return fmt.Errorf("failed to connect to server: %w", err)
	}
	return fmt.Errorf("failed to send test parameters: %w", err)
}

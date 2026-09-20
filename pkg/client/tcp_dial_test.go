package client

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// fastOpenDialEnabled: TFO stays on unless the request, the configuration
// or the platform turns it off, or the cached probe saw SYN data dropped.
// A probe that only lacked a cookie does not turn it off.
func TestFastOpenDialEnabled(t *testing.T) {
	req := &common.TestRequest{ServerAddr: "192.0.2.1", ServerTCPPort: 5201}
	key := joinHostPort(req.ServerAddr, req.ServerTCPPort)
	withProbe := func(fail common.FastOpenClientFail) *Client {
		c := NewClient(req.ServerAddr, req.ServerTCPPort, 0, 0, 0, 53, "", false, false, false, false, true, nil)
		c.foProbes.byAddr = map[string]*common.FastOpenProbe{key: {
			Address: key, Time: time.Now(), Reachable: true,
			Connections: []common.FastOpenProbeConn{{}, {FastOpenClientFail: fail}},
		}}
		return c
	}
	supported := isTCPFastOpenSupported()

	if got := NewClient("192.0.2.1", 5201, 0, 0, 0, 53, "", false, false, false, false, true, nil).fastOpenDialEnabled(req); got != supported {
		t.Fatalf("no probe: got %v, want %v (platform support)", got, supported)
	}
	noTFO := *req
	noTFO.NoFastOpen = true
	if NewClient("192.0.2.1", 5201, 0, 0, 0, 53, "", false, false, false, false, true, nil).fastOpenDialEnabled(&noTFO) {
		t.Fatalf("NoFastOpen request dials TFO")
	}
	if NewClient("192.0.2.1", 5201, 0, 0, 0, 53, "", false, false, false, false, true, cfgUseTFOFalse{}).fastOpenDialEnabled(req) {
		t.Fatalf("--use-tcp-fast-open=false dials TFO")
	}
	if got := withProbe(common.FastOpenFailCookieUnavailable).fastOpenDialEnabled(req); got != supported {
		t.Fatalf("cookie-unavailable probe: got %v, want %v", got, supported)
	}
	for _, fail := range []common.FastOpenClientFail{common.FastOpenFailDataNotAcked, common.FastOpenFailSYNRetransmitted} {
		if withProbe(fail).fastOpenDialEnabled(req) {
			t.Fatalf("probe with %s still dials TFO", fail)
		}
	}
}

// dialTCPTestConn reaches the TCP port, or the TLS port with a completed
// handshake, and records how it dialled.
func TestDialTCPTestConn(t *testing.T) {
	s, c := startLocalServer(t, "127.0.0.1", true)
	req := common.ConfigToTestRequest("127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), 0, 0, 53, "", false, false, false, false, true, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, tfo := range []bool{false, true} {
		conn, info, err := c.dialTCPTestConn(ctx, req, false, tfo)
		if err != nil {
			t.Fatalf("plain dial (tfo=%v): %v", tfo, err)
		}
		if info.FastOpen != tfo || info.TLS || info.Start.IsZero() || info.Connected.Before(info.Start) {
			t.Fatalf("plain dial info %+v", info)
		}
		if got := conn.RemoteAddr().(*net.TCPAddr).Port; got != s.GetTCPPort() {
			t.Fatalf("plain dial reached port %d, want the TCP port %d", got, s.GetTCPPort())
		}
		_ = conn.Close()

		conn, info, err = c.dialTCPTestConn(ctx, req, true, tfo)
		if err != nil {
			t.Fatalf("TLS dial (tfo=%v): %v", tfo, err)
		}
		tc, ok := conn.(*tls.Conn)
		if !ok || !tc.ConnectionState().HandshakeComplete {
			t.Fatalf("TLS dial returned %T without a completed handshake", conn)
		}
		if info.FastOpen != tfo || !info.TLS {
			t.Fatalf("TLS dial info %+v", info)
		}
		if got := tc.NetConn().RemoteAddr().(*net.TCPAddr).Port; got != s.GetTLSPort() {
			t.Fatalf("TLS dial reached port %d, want the TLS port %d", got, s.GetTLSPort())
		}
		_ = conn.Close()
	}
}

// CheckTLSReachability: a listening TLS port passes, a refused one fails.
func TestCheckTLSReachability(t *testing.T) {
	s, c := startLocalServer(t, "127.0.0.1", true)
	if err := c.CheckTLSReachability(); err != nil {
		t.Fatalf("listening TLS port reported unreachable: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	closed := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	refused := NewClient("127.0.0.1", s.GetTCPPort(), closed, 0, 0, 53, "", false, false, false, false, true, nil)
	start := time.Now()
	if err := refused.CheckTLSReachability(); err == nil {
		t.Fatalf("refused TLS port reported reachable")
	}
	if time.Since(start) > tlsReachabilityTimeout+time.Second {
		t.Fatalf("refused check took %v", time.Since(start))
	}
}

// CheckTLSReachability trusts the advertised TLS listener state over a bare
// connect: a server running without its TLS listener, while another
// service holds the TLS port, must not have the implicit TLS test run
// against that service.
func TestCheckTLSReachabilityUsesProbe(t *testing.T) {
	requireLoopbackFastOpen(t)
	s, _ := startLocalServer(t, "127.0.0.1", false)
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer other.Close()
	go func() {
		for {
			conn, err := other.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	otherPort := other.Addr().(*net.TCPAddr).Port
	c := NewClient("127.0.0.1", s.GetTCPPort(), otherPort, 0, 0, 53, "", false, false, false, false, true, nil)

	if err := c.CheckTLSReachability(); err != nil {
		t.Fatalf("unprobed address: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if p := c.FastOpenReadiness(ctx, "127.0.0.1"); p.Server == nil || p.Server.TLSPort != 0 {
		t.Fatalf("probe of a server without TLS: %+v", p)
	}
	err = c.CheckTLSReachability()
	if err == nil || !strings.Contains(err.Error(), "reports no TLS listener") {
		t.Fatalf("server without a TLS listener: err %v, want the probe's verdict", err)
	}

	tlsSrv, tc := startLocalServer(t, "127.0.0.1", true)
	if p := tc.FastOpenReadiness(ctx, "127.0.0.1"); p.Server == nil || p.Server.TLSPort != tlsSrv.GetTLSPort() {
		t.Fatalf("probe of a TLS server: %+v", p)
	}
	if err := tc.CheckTLSReachability(); err != nil {
		t.Fatalf("TLS server: %v", err)
	}
}

// With TCP Fast Open the connect is deferred to the first write and, with
// a cached cookie, the write only queues the SYN: a server that is down is
// refused on the first read. That must still read as the connect failure
// it is, as it did before TFO was the default, and a TLS port without a
// listener must say so.
func TestTFODialRefusedReportsConnectFailure(t *testing.T) {
	requireLoopbackFastOpen(t)
	s, live := startLocalServer(t, "127.0.0.1", false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if p := live.FastOpenReadiness(ctx, "127.0.0.1"); !p.Reachable {
		t.Fatalf("probe of the live server: %+v", p)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	closed := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	down := NewClient("127.0.0.1", closed, closed, 0, 0, 53, "", false, false, false, false, true, nil)
	_, err = down.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 1024, Parallel: 1, Duration: 1, OneWay: true})
	t.Logf("closed TCP port: %v", err)
	if err == nil || !strings.Contains(err.Error(), "failed to connect to server") || strings.Contains(err.Error(), "acknowledgment") {
		t.Fatalf("closed TCP port: %v, want a connect failure", err)
	}

	noTLS := NewClient("127.0.0.1", s.GetTCPPort(), closed, 0, 0, 53, "", false, true, false, false, true, nil)
	_, err = noTLS.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 1024, Parallel: 1, Duration: 1, OneWay: true})
	if err == nil || !strings.Contains(err.Error(), "failed to connect to server") || !strings.Contains(err.Error(), "no TLS listener") {
		t.Fatalf("closed TLS port: %v, want a connect failure naming the missing TLS listener", err)
	}
}

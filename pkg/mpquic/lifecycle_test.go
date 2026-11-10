package mpquic

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

// Every connection gets its own controller. The fork README's listener-wide
// controller left the second client with the first one's paths ("deadline
// exceeded"); sequential and concurrent clients must all echo.
func TestListenerControllerPerConnection(t *testing.T) {
	l := startEchoListener(t, "127.0.0.1:0")
	server := listenerAddr(l, "127.0.0.1")
	for i := 0; i < 2; i++ {
		c := dialTest(t, server)
		if !c.Negotiated() {
			t.Fatalf("sequential client %d: multipath not negotiated", i)
		}
		if got := echo(t, c, "ping"); got != "ping" {
			t.Fatalf("sequential client %d: echo %q", i, got)
		}
		_ = c.Close()
	}
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := Dial(ctx, DialConfig{Server: server, TLSConfig: &tls.Config{InsecureSkipVerify: true}})
			if err != nil {
				errs <- err.Error()
				return
			}
			defer c.Close()
			s, err := c.OpenStream(ctx)
			if err != nil {
				errs <- err.Error()
				return
			}
			_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
			msg := strings.Repeat("x", 1+i)
			_, _ = s.Write([]byte(msg))
			_ = s.Close()
			buf := make([]byte, 64)
			n := 0
			for n < len(msg) {
				k, err := s.Read(buf[n:])
				n += k
				if err != nil {
					break
				}
			}
			if string(buf[:n]) != msg {
				errs <- "echo mismatch"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("concurrent client: %s", e)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	seen := map[any]bool{}
	for c := range l.conns {
		if c.ctrl == nil {
			t.Error("accepted connection without its controller")
		}
		if seen[c.ctrl] {
			t.Error("two connections share a controller")
		}
		seen[c.ctrl] = true
	}
}

// The client socket is family-specific: the fork's dual-stack DialAddr
// socket fails (sendmsg EINVAL) towards IPv4 once multipath is negotiated.
// Two paths from an IPv4 socket echo, including through a dual-stack
// wildcard listener, whose view of IPv4 tuples is unmapped in the report.
func TestTwoPathsFamilySpecificSocketAndDualStackListener(t *testing.T) {
	needLoopbackAlias(t)
	if err := common.MPQUICMultiAddrSupported(runtime.GOOS, true); err != nil {
		t.Skip(err)
	}
	for _, tc := range []struct{ network, addr string }{
		{"udp4", "127.0.0.1:0"},
		{"udp", "[::]:0"},
	} {
		t.Run(tc.network+" "+tc.addr, func(t *testing.T) {
			l, err := Listen(ListenConfig{Network: tc.network, Addr: tc.addr, Certificate: selfSigned(t)})
			if err != nil {
				t.Skipf("listen %s %s: %v", tc.network, tc.addr, err)
			}
			defer l.Close()
			accepted := make(chan *ServerConn, 1)
			go func() {
				c, err := l.Accept(context.Background())
				if err != nil {
					return
				}
				accepted <- c
				s, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				buf := make([]byte, 64<<10)
				for {
					n, err := s.Read(buf)
					if n > 0 {
						_, _ = s.Write(buf[:n])
					}
					if err != nil {
						_ = s.Close()
						return
					}
				}
			}()
			c := dialTest(t, listenerAddr(l, "127.0.0.1"), "127.0.0.1", "127.0.0.2")
			if !c.sock.bound.Is4() {
				t.Fatalf("client socket bound %v, want IPv4", c.sock.bound)
			}
			if !c.Negotiated() {
				t.Fatal("multipath not negotiated")
			}
			if missing := c.WaitPaths(context.Background()); len(missing) > 0 {
				t.Fatalf("paths from %v never came up", missing)
			}
			msg := strings.Repeat("multipath ", 2000)
			if got := echo(t, c, msg); got != msg {
				t.Fatalf("echo of %d bytes came back as %d", len(msg), len(got))
			}
			sc := <-accepted
			sc.mu.Lock()
			fresh := len(sc.last.flows) == 0 && len(sc.last.paths) == 0
			sc.mu.Unlock()
			if !fresh {
				t.Error("a fresh connection's counters must start from its first packet (zero baseline)")
			}
			flows := sc.LegFlows()
			remotes := map[string]bool{}
			for _, f := range flows {
				if !strings.HasPrefix(f.Local, "127.0.0.1:") {
					t.Errorf("server flow local %q, want the unmapped server address", f.Local)
				}
				if f.PathID == nil {
					t.Errorf("server flow %s has no path", f.Remote)
				}
				remotes[f.Remote[:strings.LastIndex(f.Remote, ":")]] = true
			}
			if !remotes["127.0.0.1"] || !remotes["127.0.0.2"] {
				t.Errorf("server flows %+v, want both client addresses", flows)
			}

			for _, p := range c.tuples(c.Snapshot()) {
				for _, f := range flows {
					if f.Remote == p.local.String() && (f.PathID == nil || *f.PathID != p.id) {
						t.Errorf("client path %d (%s) is server path %v", p.id, p.local, f.PathID)
					}
				}
			}
		})
	}
}

// A client accepts packets only from the server addresses of its paths.
// A wildcard listener must answer path validation from the dialled address.
func TestTwoPathsToNonPrimaryServerAddress(t *testing.T) {
	needTwoPaths(t)
	for _, tc := range []struct{ network, addr string }{
		{"udp4", "0.0.0.0:0"},
		{"udp", "[::]:0"},
	} {
		t.Run(tc.network+" "+tc.addr, func(t *testing.T) {
			l, err := Listen(ListenConfig{Network: tc.network, Addr: tc.addr, Certificate: selfSigned(t)})
			if err != nil {
				t.Skipf("listen %s %s: %v", tc.network, tc.addr, err)
			}
			defer l.Close()
			accepted := make(chan *ServerConn, 1)
			go func() {
				c, err := l.Accept(context.Background())
				if err != nil {
					return
				}
				accepted <- c
				s, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				buf := make([]byte, 64<<10)
				for {
					n, err := s.Read(buf)
					if n > 0 {
						_, _ = s.Write(buf[:n])
					}
					if err != nil {
						_ = s.Close()
						return
					}
				}
			}()
			const serverIP = "127.0.0.3"
			c := dialTest(t, listenerAddr(l, serverIP), "127.0.0.1", "127.0.0.2")
			if !c.Negotiated() {
				t.Fatal("multipath not negotiated")
			}
			if missing := c.WaitPaths(context.Background()); len(missing) > 0 {
				t.Fatalf("paths from %v never came up", missing)
			}
			msg := strings.Repeat("multipath ", 20000)
			if got := echo(t, c, msg); got != msg {
				t.Fatalf("echo of %d bytes came back as %d", len(msg), len(got))
			}
			for k, f := range c.sock.snapshot(nil) {
				if k.remote.Addr() != c.server.Addr() && f.rxPackets > 0 {
					t.Errorf("client received %d packets on %v from %v, want only the dialled %v", f.rxPackets, k.local, k.remote, c.server)
				}
			}
			sc := <-accepted

			if c.conn.MultipathController() != c.ctrl {
				t.Error("the client connection does not use its own controller")
			}
			if sc.ctrl == nil || sc.conn.MultipathController() != sc.ctrl {
				t.Error("the server connection does not use a statsController from the factory")
			}
			remotes := map[string]bool{}
			for _, f := range sc.LegFlows() {
				if !strings.HasPrefix(f.Local, serverIP+":") {
					t.Errorf("server flow %s <- %s, want it on the dialled %s", f.Local, f.Remote, serverIP)
				}
				if f.TxPackets == 0 || f.RxPackets == 0 {
					t.Errorf("server flow %s <- %s carried %d/%d packets, want both ways", f.Local, f.Remote, f.TxPackets, f.RxPackets)
				}
				remotes[f.Remote[:strings.LastIndex(f.Remote, ":")]] = true
			}
			if !remotes["127.0.0.1"] || !remotes["127.0.0.2"] {
				t.Errorf("server flows cover %v, want both client addresses", remotes)
			}
		})
	}
}

// Closing the listener mid-transfer tells the client at once (the fork's
// Transport.Close alone sends nothing), frees the port immediately and
// leaves no goroutine behind.
func TestListenerCloseMidTransfer(t *testing.T) {
	needLoopbackAlias(t)
	if err := common.MPQUICMultiAddrSupported(runtime.GOOS, true); err != nil {
		t.Skip(err)
	}
	base := runtime.NumGoroutine()
	l, err := Listen(ListenConfig{Network: "udp4", Addr: "127.0.0.1:0", Certificate: selfSigned(t)})
	if err != nil {
		t.Fatal(err)
	}
	port := l.Port()
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				defer c.Release()
				s, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				buf := make([]byte, 64<<10)
				for {
					if _, err := s.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{
		Server:     netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)),
		LocalAddrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")},
		TLSConfig:  &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := s.Write(buf); err != nil {
				writeErr <- err
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)

	t0 := time.Now()
	if err := l.Close(); err != nil {
		t.Logf("listener close: %v", err)
	}
	select {
	case err := <-writeErr:
		t.Logf("client write ended %v after the close: %v", time.Since(t0).Round(time.Millisecond), err)
	case <-time.After(5 * time.Second):
		t.Fatal("the client was not told the server closed")
	}
	if _, err := l.Accept(context.Background()); err == nil {
		t.Fatal("Accept after Close succeeded")
	}
	again, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("port %d not released: %v", port, err)
	}
	_ = again.Close()
	_ = c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base+2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base+2 {
		b := make([]byte, 1<<16)
		t.Fatalf("goroutines %d > baseline %d:\n%s", n, base, b[:runtime.Stack(b, true)])
	}
}

func TestDialErrorClassification(t *testing.T) {
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"netsplain-quic"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			if _, err := ln.Accept(context.Background()); err != nil {
				return
			}
		}
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	start := time.Now()
	_, err = Dial(context.Background(), DialConfig{Server: ap, TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if k := Classify(err); k != ErrProtocolMismatch {
		t.Fatalf("standard QUIC port: kind %d, err %v", k, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("ALPN refusal took %v", d)
	}

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	closed := unmapAP(pc.LocalAddr().(*net.UDPAddr).AddrPort())
	_ = pc.Close()
	start = time.Now()
	_, err = Dial(context.Background(), DialConfig{Server: closed, TLSConfig: &tls.Config{InsecureSkipVerify: true}, HandshakeTimeout: 300 * time.Millisecond})
	if k := Classify(err); k != ErrNoReply {
		t.Fatalf("closed port: kind %d, err %v", k, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("handshake timeout of 300ms took %v", d)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Dial(ctx, DialConfig{Server: closed, TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if k := Classify(err); k != ErrOther {
		t.Fatalf("cancelled dial: kind %d, err %v", k, err)
	}
	if Classify(nil) != ErrOther {
		t.Fatal("nil error classified")
	}
}

// The listener rejects an unknown scheduler up front, and the defaults
// apply when the options leave them out.
func TestListenConfigDefaults(t *testing.T) {
	if _, err := Listen(ListenConfig{Network: "udp4", Addr: "127.0.0.1:0", Certificate: selfSigned(t), Scheduler: "fastest"}); err == nil {
		t.Fatal("unknown scheduler accepted")
	}
	l, err := Listen(ListenConfig{Network: "udp4", Addr: "127.0.0.1:0", Certificate: selfSigned(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.scheduler != common.DefaultMPQUICScheduler || l.maxPaths != common.DefaultMPQUICMaxPaths || l.Port() == 0 {
		t.Fatalf("defaults: scheduler %q max paths %d port %d", l.scheduler, l.maxPaths, l.Port())
	}
	for _, s := range common.MPQUICSchedulers {
		if _, err := newController(s); err != nil {
			t.Errorf("scheduler %q: %v", s, err)
		}
	}
}

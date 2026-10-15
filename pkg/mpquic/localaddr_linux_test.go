package mpquic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// unassigned is a TEST-NET-1 address: never one of a host's own.
var unassigned = netip.MustParseAddr("192.0.2.77")

func needUnassigned(t *testing.T) {
	t.Helper()
	if CheckLocalAddr(unassigned) == nil {
		t.Skipf("%s is assigned to this host", unassigned)
	}
}

// CheckLocalAddr accepts the host's addresses and names any other, and
// Dial refuses a client socket with such an address before the handshake
// instead of failing at its path's first send.
func TestCheckLocalAddr(t *testing.T) {
	needUnassigned(t)
	if err := CheckLocalAddr(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("127.0.0.1: %v", err)
	}
	err := CheckLocalAddr(unassigned)
	var le *LocalAddrError
	if !errors.As(err, &le) || le.Addr != unassigned || le.Op != "bind" || Classify(err) != ErrLocalAddr {
		t.Fatalf("err = %#v", err)
	}
	if want := "local address 192.0.2.77: not usable on this host (bind: "; !strings.HasPrefix(err.Error(), want) {
		t.Errorf("message %q, want prefix %q", err, want)
	}

	server := netip.MustParseAddr("127.0.0.1")
	for _, locals := range [][]netip.Addr{{server, unassigned}, {unassigned, server}, {unassigned}} {
		s, err := openClientSocket(server, locals)
		if err == nil {
			_ = s.Close()
			t.Errorf("%v: socket opened with an address of another host", locals)
			continue
		}
		if !errors.As(err, &le) || le.Addr != unassigned {
			t.Errorf("%v: err = %v, want it to name %s", locals, err, unassigned)
		}
	}
}

// A send from a source the kernel refuses names that source; the system
// call error stays reachable for the fork's own checks (GSO fallback,
// datagram too large).
func TestClientSocketSendErrorNamesSource(t *testing.T) {
	needLoopbackAlias(t)
	needUnassigned(t)
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	to := dst.LocalAddr().(*net.UDPAddr)
	s, err := bindClientSocket(netip.MustParseAddr("127.0.0.1"), []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	_, _, err = s.WriteMsgUDP([]byte("x"), appendSource(nil, unassigned), to)
	var le *LocalAddrError
	if !errors.As(err, &le) || le.Addr != unassigned || le.Op != "send" {
		t.Fatalf("err = %v, want a send error naming %s", err, unassigned)
	}
	var serr *os.SyscallError
	if !errors.As(err, &serr) {
		t.Errorf("the system call error is not reachable through %v", err)
	}
	if !strings.Contains(err.Error(), "cannot reach the server from it (sendmsg: ") {
		t.Errorf("message %q", err)
	}

	for _, src := range []string{"127.0.0.1", "127.0.0.2"} {
		if _, _, err := s.WriteMsgUDP([]byte("x"), appendSource(nil, netip.MustParseAddr(src)), to); err != nil {
			t.Errorf("send from %s: %v", src, err)
		}
	}
}

// A failed extra path is abandoned without closing the primary path.
// WaitPaths and PathErrors must identify the failed source address.
func TestSendFailureAfterHandshakeNamesAddress(t *testing.T) {
	needUnassigned(t)
	l := startEchoListener(t, "127.0.0.1:0")
	server := listenerAddr(l, "127.0.0.1")
	sock, err := bindClientSocket(server.Addr(), []netip.Addr{netip.MustParseAddr("127.0.0.1"), unassigned})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dialOn(ctx, DialConfig{Server: server, TLSConfig: &tls.Config{InsecureSkipVerify: true}}, server, sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if missing := c.WaitPaths(ctx); len(missing) != 1 || missing[0] != unassigned {
		t.Errorf("WaitPaths reported %v down, want only %s", missing, unassigned)
	}
	msg := strings.Repeat("survives ", 20000)
	if got := echo(t, c, msg); got != msg {
		t.Fatalf("echo of %d bytes came back as %d", len(msg), len(got))
	}
	err = c.PathErrors()[unassigned]
	t.Logf("path error: %v", err)
	if Classify(err) != ErrLocalAddr || !strings.Contains(err.Error(), "local address "+unassigned.String()) {
		t.Fatalf("path error = %v, want it to name local address %s", err, unassigned)
	}
	if len(c.PathErrors()) != 1 {
		t.Errorf("path errors %v, want only %s", c.PathErrors(), unassigned)
	}
}

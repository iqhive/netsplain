//go:build linux

package server

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
	"golang.org/x/sys/unix"
)

// hostDefaultCC is the namespace's default algorithm (the sysctl).
func hostDefaultCC(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		t.Skipf("sysctl not readable: %v", err)
	}
	return strings.TrimSpace(string(b))
}

// otherAllowedCC picks an algorithm an unprivileged process may select
// that differs from the host default ("" when there is none).
func otherAllowedCC(t *testing.T, def string) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_allowed_congestion_control")
	if err != nil {
		return ""
	}
	for _, a := range strings.Fields(string(b)) {
		if a != def {
			return a
		}
	}
	return ""
}

// setListenerCC applies TCP_CONGESTION to a listening socket; accepted
// sockets inherit it.
func setListenerCC(t *testing.T, ln net.Listener, algo string) {
	t.Helper()
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		t.Fatalf("listener is %T", ln)
	}
	raw, err := tl.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, algo)
	}); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Skipf("cannot select %s on the listener: %v", algo, serr)
	}
}

// On Linux the download leg reports exactly the host default (no override
// here), read from the socket.
func TestTCPBidirDownloadCongestionLinux(t *testing.T) {
	def := hostDefaultCC(t)
	s := startTestServer(t)
	_, up, down := runTCPBidirLeg(t, s)
	want := common.CongestionControl{Algorithm: def, Side: common.CCSideServer, Source: common.CCSourceSocket}
	if cc := down.CongestionControl; cc == nil || cc.Algorithm != want.Algorithm || cc.Side != want.Side ||
		cc.Source != want.Source || cc.Detail != "" || cc.Streams != nil {
		t.Fatalf("download CongestionControl = %+v, want %+v", down.CongestionControl, want)
	}
	if up.ServerConn == nil || up.ServerConn.CongestionControl != def {
		t.Errorf("upload ServerConn = %+v, want congestion %q", up.ServerConn, def)
	}
}

// Per-side reporting: with the server's listener switched to another
// algorithm, the download leg (sent by the server) reports it while this
// test's own client socket keeps the host default.
func TestTCPBidirDownloadCongestionFollowsServerSocket(t *testing.T) {
	def := hostDefaultCC(t)
	other := otherAllowedCC(t, def)
	if other == "" {
		t.Skipf("no allowed algorithm other than %q", def)
	}
	s := startTestServer(t)
	setListenerCC(t, s.tcpListener, other)

	conn, up, down := runTCPBidirLeg(t, s)
	if cc := down.CongestionControl; cc == nil || cc.Algorithm != other || cc.Source != common.CCSourceSocket || cc.Side != common.CCSideServer {
		t.Fatalf("download CongestionControl = %+v, want %s from the server socket", cc, other)
	}
	if up.ServerConn == nil || up.ServerConn.CongestionControl != other {
		t.Errorf("upload ServerConn = %+v, want congestion %q", up.ServerConn, other)
	}
	if mine, ok := common.TCPSocketCongestion(conn); !ok || mine != def {
		t.Errorf("client socket %q (ok=%v), want the host default %q", mine, ok, def)
	}
}

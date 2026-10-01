//go:build linux

package client

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"golang.org/x/sys/unix"
)

// hostDefaultCongestion is the namespace's default algorithm (the sysctl
// every new socket starts with unless overridden).
func hostDefaultCongestion(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		t.Skipf("sysctl not readable: %v", err)
	}
	return strings.TrimSpace(string(b))
}

// setInProcessListenerCongestion selects algo on the in-process server's
// TCP listener for port (accepted sockets inherit it), found among this
// process's descriptors because the server package does not expose its
// listener. An unprivileged process may pick any allowed algorithm.
func setInProcessListenerCongestion(t *testing.T, port int, algo string) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot list descriptors: %v", err)
	}
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if acc, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err != nil || acc != 1 {
			continue
		}
		if typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || typ != unix.SOCK_STREAM {
			continue
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		var p int
		switch a := sa.(type) {
		case *unix.SockaddrInet4:
			p = a.Port
		case *unix.SockaddrInet6:
			p = a.Port
		}
		if p != port {
			continue
		}
		if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, algo); err != nil {
			t.Skipf("cannot select %s on the listener: %v", algo, err)
		}
		return
	}
	t.Fatalf("no listening socket on port %d in this process", port)
}

// On Linux every leg is a socket read and equals the host default here.
func TestTCPBidirCongestionIsHostDefaultLinux(t *testing.T) {
	def := hostDefaultCongestion(t)
	_, c := startLocalServer(t, "127.0.0.1", false)
	var r *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() { r, err = c.RunTCPTest(shortBidirTCP()) })
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	checkTCPCongestion(t, r)
	if got := r.CongestionControl.Cell(); got != def+" (client)" {
		t.Errorf("upload cell %q, want %q", got, def+" (client)")
	}
	if got := r.Download.CongestionControl.Cell(); got != def+" (server)" {
		t.Errorf("download cell %q, want %q", got, def+" (server)")
	}
}

// Per-side reporting end to end: the server's listener switched to another
// allowed algorithm changes the download leg (the server sends it) and
// nothing on the upload leg (this client sends it), over TCP and TLS.
func TestTCPCongestionFollowsServerListener(t *testing.T) {
	def := hostDefaultCongestion(t)
	other := ""
	if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_allowed_congestion_control"); err == nil {
		for _, a := range strings.Fields(string(b)) {
			if a != def {
				other = a
				break
			}
		}
	}
	if other == "" {
		t.Skipf("no allowed algorithm other than %q", def)
	}
	for _, useTLS := range []bool{false, true} {
		name := "tcp"
		if useTLS {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			s, c := startLocalServer(t, "127.0.0.1", useTLS)
			port := s.GetTCPPort()
			if useTLS {
				port = s.GetTLSPort()
			}
			setInProcessListenerCongestion(t, port, other)

			p := shortBidirTCP()
			p.UseTLS = useTLS
			var r *common.TestResult
			var err error
			runWithTimeout(t, 30*time.Second, func() { r, err = c.RunTCPTest(p) })
			if err != nil {
				t.Fatalf("RunTCPTest: %v", err)
			}
			checkTCPCongestion(t, r)
			if got := r.CongestionControl.Cell(); got != def+" (client)" {
				t.Errorf("upload cell %q, want %q", got, def+" (client)")
			}
			if got := r.Download.CongestionControl.Cell(); got != other+" (server)" {
				t.Errorf("download cell %q, want %q", got, other+" (server)")
			}
			for i, d := range r.TCPStreams {
				if d.CongestionControl != def || d.Server == nil || d.Server.CongestionControl != other {
					t.Errorf("stream %d: client %q server %+v, want %q / %q", i, d.CongestionControl, d.Server, def, other)
				}
			}
		})
	}
}

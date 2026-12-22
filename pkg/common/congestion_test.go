package common

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestMergeCongestion(t *testing.T) {
	c := func(a string) *CongestionControl {
		return &CongestionControl{Algorithm: a, Side: CCSideClient, Source: CCSourceSocket}
	}
	if got := MergeCongestion([]*CongestionControl{c("cubic"), nil, c("cubic")}); got.Algorithm != "cubic" || got.Streams != nil {
		t.Fatalf("agreeing streams: %+v", got)
	}
	got := MergeCongestion([]*CongestionControl{c("cubic"), c("reno"), c("cubic")})
	if got.Algorithm != "mixed" || got.Detail != "cubic 2, reno 1" || got.Cell() != "mixed (client)" {
		t.Fatalf("mixed: %+v cell %q", got, got.Cell())
	}
	if MergeCongestion(nil) != nil {
		t.Fatal("no streams must give nil")
	}
}

func TestCongestionCell(t *testing.T) {
	for _, tc := range []struct {
		cc   *CongestionControl
		want string
	}{
		{nil, "-"},
		{&CongestionControl{Algorithm: "bbr", Side: CCSideServer, Source: CCSourceSocket}, "bbr (server)"},
		{&CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceInferred}, "cubic? (client)"},
		{&CongestionControl{Algorithm: "highspeed", Side: CCSideServer, Source: CCSourceSystemDefault}, "highspeed? (server)"},
		{&CongestionControl{Side: CCSideServer, Source: CCSourceUnknown, Detail: DetailOlderServer}, "unknown (old server)"},
		{&CongestionControl{Algorithm: "newreno", Side: CCSideClient, Source: CCSourceLibrary}, "newreno (client)"},
	} {
		got := tc.cc.Cell()
		if got != tc.want {
			t.Errorf("%+v: got %q want %q", tc.cc, got, tc.want)
		}
		if n := len([]rune(got)); n > CongestionCellMaxRunes {
			t.Errorf("%q is %d runes, wider than a size header", got, n)
		}
	}
}

// The socket read must agree on both ends of a loopback connection, for a
// plain socket and through a TLS-style NetConn wrapper.
func TestLocalTCPCongestionLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acc := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); acc <- c }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-acc
	if s == nil {
		t.Fatal("accept failed")
	}
	defer s.Close()
	cc := LocalTCPCongestion(c, CCSideClient)
	sc := LocalTCPCongestion(netConnWrapper{s}, CCSideServer)
	t.Logf("client %+v server %+v host %+v", cc, sc, ReadCongestionHostInfo())
	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" {
		if cc.Source != CCSourceSocket || sc.Source != CCSourceSocket || cc.Algorithm == "" || cc.Algorithm != sc.Algorithm {
			t.Fatalf("socket read failed: %+v / %+v", cc, sc)
		}
	}
}

type netConnWrapper struct{ net.Conn }

func (w netConnWrapper) NetConn() net.Conn { return w.Conn }

// TestQUICCongestionTableCoversGoMod fails when go.mod requires a QUIC
// library version nobody has checked: re-read that version's
// internal/ackhandler/sent_packet_handler.go (the NewCubicSender reno
// argument or NewRenoSender, or a new controller) and add it to quicCongestionReviewed.
func TestQUICCongestionTableCoversGoMod(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Skipf("go.mod not found: %v", err)
	}
	defer f.Close()
	tracked := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "require "))
		if len(fields) < 2 {
			continue
		}
		mod, ver := fields[0], fields[1]
		table, ok := quicCongestionReviewed[mod]
		if !ok {
			continue
		}
		tracked++
		if _, ok := table[ver]; !ok {
			t.Errorf("go.mod requires %s %s, which quicCongestionReviewed has not reviewed", mod, ver)
		}
	}
	if tracked == 0 {
		t.Errorf("go.mod requires none of the QUIC modules in quicCongestionReviewed; update the table's module paths")
	}
}

// TestQUICCongestionSourceStillReno re-checks the reviewed claim against
// the module source when the module cache holds it (skipped otherwise).
func TestQUICCongestionSourceStillReno(t *testing.T) {
	cache := os.Getenv("GOMODCACHE")
	if cache == "" {
		gopath := os.Getenv("GOPATH")
		if gopath == "" {
			home, _ := os.UserHomeDir()
			gopath = filepath.Join(home, "go")
		}
		cache = filepath.Join(gopath, "pkg", "mod")
	}
	checked := 0
	for mod, versions := range quicCongestionReviewed {
		for ver := range versions {
			path := filepath.Join(cache, mod+"@"+ver, "internal", "ackhandler", "sent_packet_handler.go")
			src, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			checked++
			s := string(src)
			if !buildsRenoSender(s) {
				t.Errorf("%s@%s no longer builds a Reno sender; re-review", mod, ver)
			}

			if quicCongestionDetail[mod][ver] == mpquicPerPath &&
				(!strings.Contains(s, "func (h *sentPacketHandler) newPathCongestionController(") ||
					!strings.Contains(s, "if !r.congestion.CanSend(r.bytesInFlight) {")) {
				t.Errorf("%s@%s no longer gates each path by its own controller; re-review", mod, ver)
			}
		}
	}
	if checked == 0 {
		t.Skip("no reviewed QUIC module source in the module cache")
	}
}

// buildsRenoSender reports whether a sent_packet_handler.go builds a Reno
// controller, through either constructor the reviewed versions use.
func buildsRenoSender(src string) bool {
	if strings.Contains(src, "congestion.NewRenoSender(") {
		return true
	}
	return strings.Contains(src, "congestion.NewCubicSender(") && strings.Contains(src, "true, // use Reno")
}

func TestQUICCongestionFromInjectedDeps(t *testing.T) {
	saved := quicBuildDeps
	defer func() { quicBuildDeps = saved }()
	quicBuildDeps = func() map[string]*debug.Module {
		return map[string]*debug.Module{
			QUICGoModule:   {Path: QUICGoModule, Version: "v0.67.0"},
			MPQUICGoModule: {Path: MPQUICGoModule, Version: "v9.9.9"},
		}
	}
	q := QUICCongestion(QUICGoModule, CCSideServer)
	if q.Algorithm != "newreno" || q.Source != CCSourceLibrary || q.Detail != "quic-go v0.67.0" || q.Cell() != "newreno (server)" {
		t.Fatalf("reviewed quic-go: %+v", q)
	}
	mp := QUICCongestion(MPQUICGoModule, CCSideClient)
	if mp.Algorithm != "newreno" || mp.Source != CCSourceInferred || mp.Cell() != "newreno? (client)" {
		t.Fatalf("unreviewed mp-quic-go: %+v", mp)
	}
	if u := QUICCongestion("example.com/none", CCSideClient); u.Algorithm != "" || u.Source != CCSourceUnknown {
		t.Fatalf("unlinked module: %+v", u)
	}
}

// The pinned transport reports its per-path congestion-controller design.
func TestQUICCongestionDetailPerVersion(t *testing.T) {
	saved := quicBuildDeps
	defer func() { quicBuildDeps = saved }()
	for ver, want := range map[string]string{
		"v0.3.1": "mp-quic-go v0.3.1, one uncoupled controller per path",
	} {
		quicBuildDeps = func() map[string]*debug.Module {
			return map[string]*debug.Module{MPQUICGoModule: {Path: MPQUICGoModule, Version: ver}}
		}
		if got := QUICCongestion(MPQUICGoModule, CCSideServer); got.Source != CCSourceLibrary || got.Detail != want {
			t.Errorf("%s: %+v, want detail %q", ver, got, want)
		}
	}
	for ver := range quicCongestionReviewed[MPQUICGoModule] {
		if quicCongestionDetail[MPQUICGoModule][ver] == "" {
			t.Errorf("mp-quic-go %s has no multipath design detail", ver)
		}
	}
}

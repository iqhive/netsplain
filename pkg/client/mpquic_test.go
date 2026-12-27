package client

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/mpquic"
	"github.com/iqhive/netsplain/pkg/server"
)

// startMPQUICServer starts a loopback server, with an MP-QUIC listener on
// an ephemeral port when mp is set, and a client pointed at it.
func startMPQUICServer(t *testing.T, mp bool) (*server.Server, *Client) {
	t.Helper()
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if mp {
		s.SetMPQUIC(&common.MPQUICOptions{Port: 0})
	}
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	if mp && s.GetMPQUICPort() == 0 {
		t.Fatal("MP-QUIC listener did not start")
	}
	c := NewClient("127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), 53, "", false, false, false, false, true, nil)
	return s, c
}

// mpquicRequest is an MP-QUIC test request for c with opts on port.
func mpquicRequest(c *Client, port, duration int, oneWay bool, opts common.MPQUICOptions) *common.TestRequest {
	req := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, false, false, false, false, true, nil,
	).WithMPQUICParams(common.QUICTestParams{Size: common.LargeTest, Duration: duration, OneWay: oneWay})
	opts.Port = port
	req.MPQUIC = opts
	return req
}

func needLoopbackAlias(t *testing.T) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skip("127.0.0.2 cannot be bound on this host")
	}
	_ = c.Close()
}

// Two loopback source addresses, round-robin, both legs: two paths that
// each carry traffic in both legs, matched with the server's counters,
// shares adding up, progress labelled mp_quic, and the fork's congestion
// control once it is reported.
func TestMPQUICTwoPathsEndToEnd(t *testing.T) {
	needLoopbackAlias(t)
	if err := common.MPQUICMultiAddrSupported(runtime.GOOS, true); err != nil {
		t.Skip(err)
	}
	s, c := startMPQUICServer(t, true)

	var mu sync.Mutex
	legs := map[common.Direction]int{}
	var wrongType []common.TestType
	progress := func(p common.TestProgress) {
		mu.Lock()
		defer mu.Unlock()
		if p.TestType != common.MPQUICTest {
			wrongType = append(wrongType, p.TestType)
		}
		switch {
		case p.Direction == "":
			legs[common.DirectionUpload]++

		default:
			legs[p.Direction]++
		}
	}
	req := mpquicRequest(c, s.GetMPQUICPort(), 2, false, common.MPQUICOptions{
		LocalAddrs: []string{"127.0.0.1", "127.0.0.2"},
		Scheduler:  common.MPQUICSchedulerRoundRobin,
	})
	res, err := c.RunMPQUICTestWithRequest(req, progress)
	if err != nil {
		t.Fatalf("MP-QUIC test: %v", err)
	}
	if b, err := json.MarshalIndent(struct {
		Up, Down *common.MPQUICInfo
		UpCC     *common.CongestionControl
	}{res.MPQUIC, downOf(res).MPQUIC, res.CongestionControl}, "", "  "); err == nil {
		t.Logf("result: up %.0f Mbps, down %.0f Mbps\n%s", res.MeanThroughput, downOf(res).MeanThroughput, b)
	}

	if res.Type != common.MPQUICTest {
		t.Errorf("Type = %q, want %q", res.Type, common.MPQUICTest)
	}
	if res.Download == nil {
		t.Fatalf("no download leg: %s", res.DownloadError)
	}
	if res.Download.Type != common.MPQUICTest {
		t.Errorf("Download.Type = %q", res.Download.Type)
	}
	for _, leg := range []struct {
		name string
		dir  common.Direction
		r    *common.TestResult
	}{{"upload", common.DirectionUpload, res}, {"download", common.DirectionDownload, res.Download}} {
		info := leg.r.MPQUIC
		if info == nil {
			t.Fatalf("%s: no MPQUIC report", leg.name)
		}
		if !info.Negotiated {
			t.Errorf("%s: multipath not negotiated", leg.name)
		}
		if info.Scheduler != common.MPQUICSchedulerRoundRobin || info.MaxPaths != common.DefaultMPQUICMaxPaths {
			t.Errorf("%s: scheduler %q max paths %d", leg.name, info.Scheduler, info.MaxPaths)
		}
		if len(info.LocalAddrs) != 2 {
			t.Errorf("%s: LocalAddrs = %v", leg.name, info.LocalAddrs)
		}
		if info.Note != "" {
			t.Errorf("%s: unexpected note %q", leg.name, info.Note)
		}
		if len(info.ServerFlows) < 2 {
			t.Errorf("%s: %d server flows, want 2", leg.name, len(info.ServerFlows))
		}
		if len(info.Paths) != 2 {
			t.Fatalf("%s: %d paths, want 2: %+v", leg.name, len(info.Paths), info.Paths)
		}
		var share float64
		for i, p := range info.Paths {
			if p.ID != uint32(i) {
				t.Errorf("%s: path %d has ID %d (want path-ID order)", leg.name, i, p.ID)
			}
			if !p.PeerMatched {
				t.Errorf("%s: path %d (%s) not matched with the server's counters", leg.name, p.ID, p.Local)
			}
			if p.BytesSent == 0 || p.BytesReceived == 0 || p.Mbps <= 0 {
				t.Errorf("%s: path %d carried nothing: %+v", leg.name, p.ID, p)
			}
			if p.UpMs <= 0 {
				t.Errorf("%s: path %d has no bring-up time", leg.name, p.ID)
			}
			if !strings.HasPrefix(p.Remote, "127.0.0.1:") {
				t.Errorf("%s: path %d remote %q", leg.name, p.ID, p.Remote)
			}
			share += p.SharePct
		}
		if math.Abs(share-100) > 0.5 {
			t.Errorf("%s: shares sum to %.2f%%", leg.name, share)
		}
		if !strings.HasPrefix(info.Paths[0].Local, "127.0.0.1:") || !strings.HasPrefix(info.Paths[1].Local, "127.0.0.2:") {
			t.Errorf("%s: path locals %q, %q", leg.name, info.Paths[0].Local, info.Paths[1].Local)
		}

		wantSide := common.CCSideClient
		if leg.dir == common.DirectionDownload {
			wantSide = common.CCSideServer
		}
		checkQUICLibraryCC(t, leg.name+": congestion control", leg.r.CongestionControl, common.MPQUICGoModule, wantSide, "one uncoupled controller per path")

		for _, p := range info.Paths {
			if p.RealLost != 0 || p.PacketsReceived > p.PacketsSent {
				t.Errorf("%s: path %d sent %d received %d real loss %d on loopback", leg.name, p.ID, p.PacketsSent, p.PacketsReceived, p.RealLost)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(wrongType) > 0 {
		t.Errorf("progress reported test types %v", wrongType)
	}
	if legs[common.DirectionUpload] == 0 || legs[common.DirectionDownload] == 0 {
		t.Errorf("progress per leg = %v, want both", legs)
	}
}

func downOf(r *common.TestResult) *common.TestResult {
	if r.Download != nil {
		return r.Download
	}
	return &common.TestResult{}
}

// A one-way run has only the upload's boundary: the client's
// acknowledgement of the server's result frame, sent after the server cut
// its counters, is not loss.
func TestMPQUICOneWayBoundary(t *testing.T) {
	needLoopbackAlias(t)
	if err := common.MPQUICMultiAddrSupported(runtime.GOOS, true); err != nil {
		t.Skip(err)
	}
	s, c := startMPQUICServer(t, true)
	req := mpquicRequest(c, s.GetMPQUICPort(), 1, true, common.MPQUICOptions{LocalAddrs: []string{"127.0.0.1", "127.0.0.2"}})
	for run := 0; run < 2; run++ {
		res, err := c.RunMPQUICTestWithRequest(req, nil)
		if err != nil {
			t.Fatalf("MP-QUIC test: %v", err)
		}
		if res.MPQUIC == nil || len(res.MPQUIC.Paths) != 2 {
			t.Fatalf("MPQUIC = %+v", res.MPQUIC)
		}
		for _, p := range res.MPQUIC.Paths {
			if !p.PeerMatched || p.RealLost != 0 || p.PacketsReceived > p.PacketsSent {
				t.Errorf("run %d path %d: sent %d received %d real loss %d", run, p.ID, p.PacketsSent, p.PacketsReceived, p.RealLost)
			}
		}
	}
}

// A configured local address that is not one of this host's is left out
// with a note naming it, and the run goes on from the others; when none
// is left, the error names the address and blames neither the server nor
// a firewall.
func TestMPQUICUnusableLocalAddress(t *testing.T) {
	s, c := startMPQUICServer(t, true)
	const bad = "192.0.2.55"
	if mpquic.CheckLocalAddr(netip.MustParseAddr(bad)) == nil {
		t.Skipf("%s is assigned to this host", bad)
	}
	for _, locals := range [][]string{{"127.0.0.1", bad}, {bad, "127.0.0.1"}} {
		res, err := c.RunMPQUICTestWithRequest(mpquicRequest(c, s.GetMPQUICPort(), 1, true, common.MPQUICOptions{LocalAddrs: locals}), nil)
		if err != nil {
			t.Fatalf("%v: %v", locals, err)
		}
		info := res.MPQUIC
		if info == nil || len(info.Paths) != 1 || !strings.HasPrefix(info.Paths[0].Local, "127.0.0.1:") || info.Paths[0].BytesSent == 0 {
			t.Fatalf("%v: MPQUIC = %+v, want one path from 127.0.0.1", locals, info)
		}
		want := "path " + bad + " skipped: not usable on this host (bind: "
		if !strings.Contains(info.Note, want) || strings.Contains(info.Note, "give --mp-quic-local-addrs two or more") {
			t.Errorf("%v: Note = %q, want %q and no single-address hint", locals, info.Note, want)
		}
	}
	_, err := c.RunMPQUICTestWithRequest(mpquicRequest(c, s.GetMPQUICPort(), 1, true, common.MPQUICOptions{LocalAddrs: []string{bad}}), nil)
	want := "mp-quic-local-addrs: local address " + bad + ": not usable on this host (bind: "
	if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "firewall") {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if mpquic.Classify(err) != mpquic.ErrLocalAddr {
		t.Errorf("the local-address error is not reachable through %v", err)
	}
}

// Library callers get an error, not a panic, for options the CLI and the
// API would have rejected.
func TestMPQUICInvalidOptions(t *testing.T) {
	c := NewClient("127.0.0.1", 1, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	for _, tc := range []struct {
		opts common.MPQUICOptions
		want string
	}{
		{common.MPQUICOptions{Port: 36203, MaxPaths: -1}, "mp-quic-max-paths must be between 1 and 16"},
		{common.MPQUICOptions{Port: 36203, MaxPaths: 17}, "mp-quic-max-paths must be between 1 and 16"},
		{common.MPQUICOptions{Port: 36203, Scheduler: "fastest"}, "mp-quic-scheduler must be one of"},
		{common.MPQUICOptions{Port: 70000}, "mp-quic-port must be between 1 and 65535"},
	} {
		req := mpquicRequest(c, tc.opts.Port, 1, true, tc.opts)
		_, err := c.RunMPQUICTestWithRequest(req, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc.opts, err, tc.want)
		}
	}

	if _, err := planMPQUIC("127.0.0.1", common.MPQUICOptions{Port: 36203, MaxPaths: -1}, "linux", nil); err != nil {
		t.Errorf("planMPQUIC with MaxPaths -1: %v", err)
	}
}

// One usable local address still runs, single-path, and says why.
func TestMPQUICSingleLocalAddressNote(t *testing.T) {
	s, c := startMPQUICServer(t, true)
	req := mpquicRequest(c, s.GetMPQUICPort(), 1, true, common.MPQUICOptions{LocalAddrs: []string{"127.0.0.1", "::1"}})
	res, err := c.RunMPQUICTestWithRequest(req, nil)
	if err != nil {
		t.Fatalf("MP-QUIC test: %v", err)
	}
	info := res.MPQUIC
	if info == nil || len(info.Paths) != 1 {
		t.Fatalf("MPQUIC = %+v, want one path", info)
	}

	wantNote := "one local address: single path"
	if common.MPQUICMultiAddrSupported(runtime.GOOS, true) != nil {
		wantNote = "one local address only"
	}
	if !strings.Contains(info.Note, wantNote) {
		t.Errorf("Note = %q, want it to contain %q", info.Note, wantNote)
	}
	if p := info.Paths[0]; !p.PeerMatched || p.BytesSent == 0 || p.SharePct != 100 {
		t.Errorf("path = %+v", p)
	}
	if res.Download != nil {
		t.Error("one-way run has a download leg")
	}
}

// Without configured addresses the routing table's source is the one path.
func TestMPQUICNoLocalAddresses(t *testing.T) {
	s, c := startMPQUICServer(t, true)
	req := mpquicRequest(c, s.GetMPQUICPort(), 1, true, common.MPQUICOptions{})
	res, err := c.RunMPQUICTestWithRequest(req, nil)
	if err != nil {
		t.Fatalf("MP-QUIC test: %v", err)
	}
	if res.MPQUIC == nil || len(res.MPQUIC.Paths) != 1 || !res.MPQUIC.Paths[0].PeerMatched {
		t.Fatalf("MPQUIC = %+v", res.MPQUIC)
	}
	if got := res.MPQUIC.LocalAddrs; len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("LocalAddrs = %v, want the route source 127.0.0.1", got)
	}
}

// A server known (from the startup probe) to run without --mp-quic fails
// fast with the reason.
func TestMPQUICServerWithoutListenerCachedProbe(t *testing.T) {
	s, c := startMPQUICServer(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if p := c.probeFastOpen(ctx, "127.0.0.1", s.GetTCPPort()); p.Server == nil {
		t.Fatalf("probe = %+v, want server info", p)
	}
	start := time.Now()
	_, err := c.RunMPQUICTestWithRequest(mpquicRequest(c, common.DefaultMPQUICPort, 1, true, common.MPQUICOptions{}), nil)
	if err == nil || !strings.Contains(err.Error(), "server has no MP-QUIC listener (start it with --mp-quic)") {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v: the cached probe should fail it at once", d)
	}
}

func TestMPQUICProbeWithoutCapabilities(t *testing.T) {
	c := NewClient("127.0.0.1", 1, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	c.foProbes.byAddr = map[string]*common.FastOpenProbe{
		joinHostPort("127.0.0.1", 1): {Reachable: true, LegacyServer: true},
	}
	_, err := c.RunMPQUICTestWithRequest(mpquicRequest(c, common.DefaultMPQUICPort, 1, true, common.MPQUICOptions{}), nil)
	if err == nil || !strings.Contains(err.Error(), "server does not advertise MP-QUIC support; start a compatible server with --mp-quic") {
		t.Fatalf("err = %v", err)
	}
}

func TestMPQUICStandardQUICPort(t *testing.T) {
	s, c := startMPQUICServer(t, false)
	start := time.Now()
	_, err := c.RunMPQUICTestWithRequest(mpquicRequest(c, s.GetQUICPort(), 1, true, common.MPQUICOptions{}), nil)
	if err == nil {
		t.Fatal("MP-QUIC against the standard QUIC port succeeded")
	}
	want := "did not negotiate MP-QUIC ALPN netsplain-mpquic-v1 (check the server's --mp-quic-port, default 5203)"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v, want about one round trip", d)
	}
	if mpquic.Classify(err) != mpquic.ErrProtocolMismatch {
		t.Errorf("the library error is not reachable through %v", err)
	}
}

func TestMPQUICNoReply(t *testing.T) {
	old := mpquicHandshakeTimeout
	mpquicHandshakeTimeout = 400 * time.Millisecond
	t.Cleanup(func() { mpquicHandshakeTimeout = old })

	s, c := startMPQUICServer(t, true)
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	closed := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	_, err = c.RunMPQUICTestWithRequest(mpquicRequest(c, closed, 1, true, common.MPQUICOptions{}), nil)
	want := "no MP-QUIC reply on UDP port " + fmtPort(closed) + " within 400ms"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if strings.Contains(err.Error(), "advertises") {
		t.Errorf("no probe ran, yet the error names an advertised port: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if p := c.probeFastOpen(ctx, "127.0.0.1", s.GetTCPPort()); p.Server == nil || p.Server.MPQUICPort != s.GetMPQUICPort() {
		t.Fatalf("probe = %+v, want the MP-QUIC port advertised", p.Server)
	}

	_, err = c.RunMPQUICTestWithRequest(mpquicRequest(c, closed, 1, true, common.MPQUICOptions{}), nil)
	mp := fmtPort(s.GetMPQUICPort())
	adv := "the server advertises its MP-QUIC listener on UDP port " + mp + ", so set --mp-quic-port " + mp
	if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), adv) {
		t.Fatalf("err = %v, want %q and %q", err, want, adv)
	}
	if strings.Contains(err.Error(), "not started with --mp-quic") || strings.Contains(err.Error(), "uses an incompatible protocol") {
		t.Errorf("the error names causes the probe ruled out: %v", err)
	}

	_, err = c.RunMPQUICTestWithRequest(mpquicRequest(c, s.GetQUICPort(), 1, true, common.MPQUICOptions{}), nil)
	if err == nil || !strings.Contains(err.Error(), "did not negotiate MP-QUIC ALPN") || !strings.Contains(err.Error(), "(the server advertises MP-QUIC on UDP port "+mp+")") {
		t.Fatalf("err = %v, want the standard-QUIC message with the advertised port", err)
	}
}

func fmtPort(p int) string { return strconv.Itoa(p) }

// Cancelling the client's context mid-test ends the run promptly.
func TestMPQUICCancellation(t *testing.T) {
	s, c := startMPQUICServer(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	c.SetContext(ctx)
	time.AfterFunc(700*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.RunMPQUICTestWithRequest(mpquicRequest(c, s.GetMPQUICPort(), 10, false, common.MPQUICOptions{}), nil)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("cancelled run took %v", d)
	}
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
}

func TestPlanMPQUIC(t *testing.T) {
	opts := common.MPQUICOptions{LocalAddrs: []string{"10.0.0.1", "10.0.0.2", "2001:db8::1"}, MaxPaths: 4, Scheduler: common.MPQUICSchedulerRoundRobin, Port: 5203}
	cases := []struct {
		goos, server string
		locals       int
		note         string
	}{
		{"linux", "192.0.2.1", 2, ""},
		{"linux", "2001:db8::2", 1, "one local address: single path"},
		{"windows", "192.0.2.1", 1, "Windows: one local address only"},
		{"freebsd", "192.0.2.1", 1, "FreeBSD: one local address only for IPv4"},
		{"freebsd", "2001:db8::2", 1, "one local address: single path"},
	}
	for _, tc := range cases {
		plan, err := planMPQUIC(tc.server, opts, tc.goos, nil)
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.goos, tc.server, err)
		}
		note := strings.Join(plan.notes, "; ")
		if len(plan.locals) != tc.locals || (tc.note == "") != (note == "") || !strings.Contains(note, tc.note) {
			t.Errorf("%s/%s: locals %v note %q, want %d and %q", tc.goos, tc.server, plan.locals, note, tc.locals, tc.note)
		}
		if plan.server.Port() != 5203 {
			t.Errorf("%s/%s: server %v", tc.goos, tc.server, plan.server)
		}
	}

	// More addresses are no advice where the platform refuses them.
	one := opts
	one.LocalAddrs = []string{"10.0.0.1"}
	for _, goos := range []string{"windows", "freebsd"} {
		plan, err := planMPQUIC("192.0.2.1", one, goos, nil)
		if note := strings.Join(plan.notes, "; "); err != nil || !strings.Contains(note, "one local address only") || strings.Contains(note, "two or more") {
			t.Errorf("%s with one address: note %q, %v", goos, note, err)
		}
	}

	ll := opts
	ll.Scheduler = common.MPQUICSchedulerLowLatency
	if plan, _ := planMPQUIC("192.0.2.1", ll, "linux", nil); !strings.Contains(strings.Join(plan.notes, "; "), "low-latency scheduler stays on the lowest-RTT path") {
		t.Errorf("low-latency notes %v", plan.notes)
	}
	capped := opts
	capped.MaxPaths = 1
	if plan, _ := planMPQUIC("192.0.2.1", capped, "linux", nil); len(plan.locals) != 1 {
		t.Errorf("max paths 1 kept %v", plan.locals)
	}

	bad := func(bad ...string) func(netip.Addr) error {
		return func(a netip.Addr) error {
			for _, b := range bad {
				if a.String() == b {
					return &mpquic.LocalAddrError{Addr: a, Op: "bind", Err: errors.New("bind: cannot assign requested address")}
				}
			}
			return nil
		}
	}
	three := opts
	three.LocalAddrs = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	three.MaxPaths = 2
	plan, err := planMPQUIC("192.0.2.1", three, "linux", bad("10.0.0.1"))
	if err != nil || len(plan.locals) != 2 || plan.locals[0].String() != "10.0.0.2" {
		t.Errorf("one bad of three: locals %v err %v", plan.locals, err)
	}
	if note := strings.Join(plan.notes, "; "); note != "path 10.0.0.1 skipped: not usable on this host (bind: cannot assign requested address)" {
		t.Errorf("one bad of three: note %q", note)
	}
	_, err = planMPQUIC("192.0.2.1", three, "linux", bad("10.0.0.1", "10.0.0.2", "10.0.0.3"))
	if err == nil || !strings.HasPrefix(err.Error(), "mp-quic-local-addrs: local address 10.0.0.1: not usable") || !strings.Contains(err.Error(), "10.0.0.3") {
		t.Errorf("all bad: %v", err)
	}
}

func TestMPQUICNote(t *testing.T) {
	a1, a2 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	info := &common.MPQUICInfo{Negotiated: false, Paths: []common.MPQUICPath{{Local: "127.0.0.1:5000", Mbps: 10}, {Local: "127.0.0.2:5000"}}}
	got := mpquicNote(mpquicPlan{notes: []string{"x"}}, info, []netip.Addr{a1, a2}, nil)
	want := "x; server did not negotiate multipath: ran single-path; path 127.0.0.2 carried no traffic"
	if got != want {
		t.Errorf("note = %q, want %q", got, want)
	}

	info.Negotiated = true
	sendErr := &mpquic.LocalAddrError{Addr: a2, Op: "send", Err: errors.New("sendmsg: network is unreachable")}
	got = mpquicNote(mpquicPlan{}, info, []netip.Addr{a1, a2}, map[netip.Addr]error{a2: sendErr})
	want = "path 127.0.0.2 failed: cannot reach the server from it (sendmsg: network is unreachable)"
	if got != want {
		t.Errorf("note = %q, want %q", got, want)
	}
	got = mpquicNote(mpquicPlan{}, info, []netip.Addr{a1, a2}, map[netip.Addr]error{a2: context.DeadlineExceeded})
	if want := "path 127.0.0.2 failed: not validated in time (the server's PATH_RESPONSE never arrived)"; got != want {
		t.Errorf("note = %q, want %q", got, want)
	}
}

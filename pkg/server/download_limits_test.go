package server

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func setDownloadCaps(t *testing.T, global, perIP int) {
	t.Helper()
	oldGlobal, oldPerIP := maxConcurrentDownloads, maxDownloadsPerIP
	maxConcurrentDownloads, maxDownloadsPerIP = global, perIP
	t.Cleanup(func() { maxConcurrentDownloads, maxDownloadsPerIP = oldGlobal, oldPerIP })
}

func TestAcquireDownloadSlotPerIPCap(t *testing.T) {
	setDownloadCaps(t, 10, 2)
	s := &Server{}
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")

	rel1, ok := s.acquireDownloadSlot(a)
	if !ok {
		t.Fatal("first slot for a refused")
	}
	rel2, ok := s.acquireDownloadSlot(a)
	if !ok {
		t.Fatal("second slot for a refused")
	}
	if _, ok := s.acquireDownloadSlot(a); ok {
		t.Fatal("third slot for a admitted past the per-IP cap")
	}
	relB, ok := s.acquireDownloadSlot(b)
	if !ok {
		t.Fatal("slot for b refused although only a is at its cap")
	}

	rel1()
	rel1()
	if s.dlGlobal != 2 || s.dlPerIP[a] != 1 {
		t.Fatalf("after one release: global=%d perIP[a]=%d, want 2 and 1", s.dlGlobal, s.dlPerIP[a])
	}
	rel3, ok := s.acquireDownloadSlot(a)
	if !ok {
		t.Fatal("slot for a refused after a release")
	}
	if _, ok := s.acquireDownloadSlot(a); ok {
		t.Fatal("a admitted past the per-IP cap after refilling")
	}

	rel2()
	rel3()
	relB()
	if s.dlGlobal != 0 || len(s.dlPerIP) != 0 {
		t.Fatalf("after releasing everything: global=%d perIP=%v, want 0 and empty", s.dlGlobal, s.dlPerIP)
	}
}

func TestAcquireDownloadSlotGlobalCap(t *testing.T) {
	setDownloadCaps(t, 2, 32)
	s := &Server{}

	rel1, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.1"))
	if !ok {
		t.Fatal("first slot refused")
	}
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.2")); !ok {
		t.Fatal("second slot refused")
	}
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.3")); ok {
		t.Fatal("third slot admitted past the global cap")
	}
	rel1()
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.3")); !ok {
		t.Fatal("slot refused after a release freed one")
	}
}

func TestAcquireDownloadSlotZeroCapRefusesAll(t *testing.T) {
	setDownloadCaps(t, 0, 32)
	s := &Server{}
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("slot admitted with the global cap at 0")
	}
}

func TestAcquireDownloadSlotMappedIPv4SharesBucket(t *testing.T) {
	setDownloadCaps(t, 10, 1)
	s := &Server{}
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("::ffff:192.0.2.1")); !ok {
		t.Fatal("mapped address refused")
	}
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("plain IPv4 admitted although its mapped form holds the only per-IP slot")
	}
}

func TestAcquireDownloadSlotRefusedAfterStop(t *testing.T) {
	setDownloadCaps(t, 10, 10)
	s := &Server{}
	s.dlCtx, s.dlCancel = context.WithCancel(context.Background())
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.1")); !ok {
		t.Fatal("slot refused on a running server")
	}
	s.dlCancel()
	if _, ok := s.acquireDownloadSlot(netip.MustParseAddr("192.0.2.2")); ok {
		t.Fatal("slot admitted after the download context was cancelled")
	}
}

func TestStartCreatesDownloadContextAndStopCancelsIt(t *testing.T) {
	s := startTestServer(t)
	if s.dlCtx == nil || s.dlCtx.Err() != nil {
		t.Fatalf("Start must arm a live download context, got %v", s.dlCtx)
	}
	ctx := s.dlCtx
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("Stop must cancel the download context")
	}

	if err := s.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if s.dlCtx == ctx || s.dlCtx.Err() != nil {
		t.Fatal("Start after Stop must create a fresh, live download context")
	}
}

type fakeRemote struct{ addr net.Addr }

func (f fakeRemote) RemoteAddr() net.Addr { return f.addr }

func TestRemoteIP(t *testing.T) {
	cases := []struct {
		name string
		addr net.Addr
		want netip.Addr
	}{
		{"tcp v4", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}, netip.MustParseAddr("192.0.2.1")},
		{"tcp v6", &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 5000}, netip.MustParseAddr("2001:db8::1")},
		{"udp mapped v4", &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 5000}, netip.MustParseAddr("192.0.2.1")},
		{"nil", nil, netip.Addr{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := remoteIP(fakeRemote{tc.addr}); got != tc.want {
				t.Fatalf("remoteIP = %v, want %v", got, tc.want)
			}
		})
	}
}

func heldDownloadSlots(s *Server) int {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	return s.dlGlobal
}

func startTestServer(t *testing.T) *Server {
	t.Helper()
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

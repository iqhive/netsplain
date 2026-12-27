package mpquic

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/iqhive/netsplain/pkg/common"
)

// recvFrom reads one datagram on a plain socket and returns its source.
func recvFrom(t *testing.T, c *net.UDPConn) netip.AddrPort {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	_, addr, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return unmapAP(addr)
}

// readBatch reads at least n datagrams through the socket's batch reader.
func readBatch(t *testing.T, s *socket, n int) {
	t.Helper()
	ms := make([]ipv4.Message, 4)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 1500)}
		ms[i].OOB = make([]byte, 128)
	}
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	for got := 0; got < n; {
		k, err := s.ReadBatch(ms, 0)
		if err != nil {
			t.Fatalf("read batch: %v", err)
		}
		got += k
	}
}

// A client with two addresses sends the handshake (no packet info) from
// the primary and a path's packets from the address the packet info
// names, and counts replies per local address on its one socket.
func TestClientSocketSelectsSourcePerPacket(t *testing.T) {
	needLoopbackAlias(t)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dst := peer.LocalAddr().(*net.UDPAddr)

	a1, a2 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	s, err := openClientSocket(a1, []netip.Addr{a1, a2})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.primary.IsValid() {
		t.Fatal("two addresses must select the source per packet")
	}
	if got := s.LocalAddr().(*net.UDPAddr).AddrPort().Addr(); got != a1 {
		t.Fatalf("LocalAddr = %v, want the primary %v", got, a1)
	}
	if !s.bound.IsUnspecified() || !s.bound.Is4() {
		t.Fatalf("bound %v, want the IPv4 wildcard (family-specific socket)", s.bound)
	}
	port := s.port

	if _, _, err := s.WriteMsgUDP([]byte("x"), nil, dst); err != nil {
		t.Fatal(err)
	}
	if got := recvFrom(t, peer); got != netip.AddrPortFrom(a1, port) {
		t.Fatalf("no-info packet came from %v, want %v:%d", got, a1, port)
	}
	if _, _, err := s.WriteMsgUDP([]byte("y"), appendSource(nil, a2), dst); err != nil {
		t.Fatal(err)
	}
	if got := recvFrom(t, peer); got != netip.AddrPortFrom(a2, port) {
		t.Fatalf("path packet came from %v, want %v:%d", got, a2, port)
	}

	for _, local := range []netip.Addr{a1, a2} {
		if _, err := peer.WriteToUDPAddrPort([]byte("reply"), netip.AddrPortFrom(local, port)); err != nil {
			t.Fatal(err)
		}
	}
	readBatch(t, s, 2)
	remote := unmapAP(dst.AddrPort())
	flows := s.snapshot(nil)
	for _, local := range []netip.Addr{a1, a2} {
		f := flows[flowKey{local: local, remote: remote}]
		if f.txPackets != 1 || f.rxPackets != 1 || f.txBytes != 1 || f.rxBytes != 5 {
			t.Errorf("%v: counters %+v, want one packet each way", local, f)
		}
		if f.firstTx == 0 || f.firstRx == 0 {
			t.Errorf("%v: first-packet times not recorded", local)
		}
	}
	if s.localString(a2) != netip.AddrPortFrom(a2, port).String() {
		t.Errorf("localString = %q", s.localString(a2))
	}
}

// A wildcard listener must send unlabelled replies from the local address
// of the matching tuple.
func TestListenerPinsUnlabelledRepliesToArrivalAddress(t *testing.T) {
	needLoopbackAlias(t)
	l, err := listenSocket("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !l.pin {
		t.Fatal("a wildcard listener must pin")
	}
	// The fork enables this itself on a wildcard socket.
	if err := enablePacketInfo(l.UDPConn, true); err != nil {
		t.Fatal(err)
	}
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	target := netip.MustParseAddr("127.0.0.2")
	if _, err := client.WriteToUDPAddrPort([]byte("hi"), netip.AddrPortFrom(target, l.port)); err != nil {
		t.Fatal(err)
	}
	readBatch(t, l, 1)
	if _, _, err := l.WriteMsgUDP([]byte("probe"), nil, client.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if got := recvFrom(t, client); got.Addr() != target {
		t.Fatalf("reply came from %v, want %v", got, target)
	}
	f := l.snapshot(nil)[flowKey{local: target, remote: unmapAP(client.LocalAddr().(*net.UDPAddr).AddrPort())}]
	if f.rxPackets != 1 || f.txPackets != 1 {
		t.Fatalf("listener counters %+v, want one each way on the arrival address", f)
	}
}

func TestOpenClientSocketChecks(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	if _, err := openClientSocket(v4, []netip.Addr{netip.MustParseAddr("::1")}); err == nil {
		t.Error("an IPv6 local address for an IPv4 server must be rejected")
	}
	if _, err := openClientSocket(v4, []netip.Addr{v4, v4}); err == nil {
		t.Error("a repeated local address must be rejected")
	}
	if _, err := openClientSocket(v4, []netip.Addr{netip.IPv4Unspecified()}); err == nil {
		t.Error("the wildcard must be rejected as a local address")
	}
	// One address binds it directly: no wildcard, no packet info.
	s, err := openClientSocket(v4, []netip.Addr{v4})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.bound != v4 || s.primary.IsValid() {
		t.Errorf("one address: bound %v primary %v", s.bound, s.primary)
	}
	// An IPv6 server gets an IPv6-only socket.
	s6, err := openClientSocket(netip.MustParseAddr("::1"), nil)
	if err != nil {
		t.Skipf("no IPv6: %v", err)
	}
	defer s6.Close()
	if !s6.bound.Is6() || s6.bound.Is4In6() {
		t.Errorf("IPv6 server: bound %v", s6.bound)
	}
}

// The platform limit is enforced when the socket is opened too (the
// config validation is the first line).
func TestMultiAddrPlatformLimitIsTheCommonOne(t *testing.T) {
	if err := common.MPQUICMultiAddrSupported("linux", true); err != nil {
		t.Fatalf("linux: %v", err)
	}
	if err := common.MPQUICMultiAddrSupported("windows", true); !errors.Is(err, common.ErrMPQUICMultiAddrUnsupported) {
		t.Fatalf("windows: %v", err)
	}
	if Classify(common.MPQUICMultiAddrSupported("freebsd", true)) != ErrPlatform {
		t.Fatal("a platform limit is not classified as such")
	}
}

// Idle tuples are swept; a full table makes room for new tuples rather
// than growing.
func TestSocketSweepAndCap(t *testing.T) {
	s, err := listenSocket("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local := netip.MustParseAddr("127.0.0.1")
	for i := 0; i < maxFlows+10; i++ {
		s.countRx(local, netip.AddrPortFrom(local, uint16(1000+i)), 10)
		if n := s.nflows.Load(); n > maxFlows {
			t.Fatalf("%d tuples tracked, over the cap %d", n, maxFlows)
		}
	}
	flows := s.snapshot(nil)
	for i := maxFlows; i < maxFlows+10; i++ {
		if f := flows[flowKey{local: local, remote: netip.AddrPortFrom(local, uint16(1000+i))}]; f.rxPackets != 1 || f.rxBytes != 10 {
			t.Fatalf("tuple %d, new to a full table, counts %+v", i, f)
		}
	}
	tracked := s.nflows.Load()
	if int(tracked) != len(flows) || tracked < maxFlows/2 {
		t.Fatalf("nflows %d with %d tuples in the table, want the same and half the table kept", tracked, len(flows))
	}
	s.sweepIdle(time.Now())
	if n := s.nflows.Load(); n != tracked {
		t.Fatalf("fresh tuples swept: %d of %d left", n, tracked)
	}
	s.sweepIdle(time.Now().Add(2 * flowIdleTimeout))
	if n := s.nflows.Load(); n != 0 || len(s.snapshot(nil)) != 0 {
		t.Fatalf("%d idle tuples left after the sweep", n)
	}
	s.countRx(local, netip.AddrPortFrom(local, 999), 10)
	if len(s.snapshot(nil)) != 1 {
		t.Fatal("a sweep must make room again")
	}
}

// Sessions ending together sweep concurrently and visit the same idle
// tuples: each is counted out once, so nflows keeps matching the map and
// maxFlows keeps bounding it.
func TestSweepIdleConcurrent(t *testing.T) {
	s, err := listenSocket("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local := netip.MustParseAddr("127.0.0.1")
	later := time.Now().Add(2 * flowIdleTimeout)
	for round := 0; round < 50; round++ {
		for i := 0; i < 200; i++ {
			s.countRx(local, netip.AddrPortFrom(local, uint16(1000+i)), 10)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.sweepIdle(later)
			}()
		}
		wg.Wait()
		if n, left := s.nflows.Load(), len(s.snapshot(nil)); n != 0 || left != 0 {
			t.Fatalf("round %d: nflows %d with %d tuples left, want 0 and 0", round, n, left)
		}
	}
}

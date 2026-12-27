package mpquic

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// floodSource is the i-th of the made-up sources of a flood.
func floodSource(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 16), byte(i >> 8)}), uint16(1024+i&0xff))
}

// flood sends datagrams from more loopback tuples than the listener keeps
// counters for, each made by send.
func flood(t *testing.T, l *Listener, send func(i int) []byte) {
	t.Helper()
	to := net.UDPAddrFromAddrPort(listenerAddr(l, "127.0.0.1"))
	// One socket per source address, moved from port to port.
	const tuples = maxFlows + maxFlows/2
	for i := range tuples {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 1, byte(i>>8), byte(i))})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.WriteTo(send(i), to)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
		if i%64 == 63 {
			// The listener's receive buffer must not overflow.
			waitRead(t, l, to)
		}
	}
}

// waitRead waits until the listener has read everything sent to it so far.
func waitRead(t *testing.T, l *Listener, to *net.UDPAddr) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WriteTo([]byte{0}, to); err != nil {
		t.Fatal(err)
	}
	last := flowKey{local: netip.MustParseAddr("127.0.0.1"), remote: unmapAP(c.LocalAddr().(*net.UDPAddr).AddrPort())}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Microsecond) {
		if _, ok := l.sock.flows.Load(last); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the listener did not count the last datagram sent to it")
		}
	}
}

// received is what the server counted from the client on the connection's
// only tuple.
func received(t *testing.T, sc *ServerConn) common.MPQUICFlow {
	t.Helper()
	flows := sc.LegFlows()
	if len(flows) != 1 {
		t.Fatalf("the server reports %d flows for a connection with one path: %+v", len(flows), flows)
	}
	return flows[0]
}

// Datagrams from thousands of sources, which anyone can send, must not end
// the counting for real clients: neither for the one that was connected
// before nor for those that connect afterwards, whose results would lack
// the server's half of every path.
func TestFloodLeavesClientsCounted(t *testing.T) {
	// The wildcard address also pins the source of unlabelled replies.
	l, conns := startTagListener(t, ListenConfig{Addr: "0.0.0.0:0"})
	server := listenerAddr(l, "127.0.0.1")

	before := dialTest(t, server)
	sb := acceptedConn(t, conns)
	sb.SetPathTag(before.PathTag())
	echoOnce(t, before, "hello")
	// What the client has sent by now is counted by the end of the flood,
	// so the leg that ends there holds nothing else.
	sent := func(c *ClientConn) (n uint64) {
		for _, f := range c.sock.snapshot(nil) {
			n += f.txPackets
		}
		return n
	}
	sentBefore := sent(before)

	flood(t, l, func(int) []byte { return []byte{0} })
	if n := l.sock.nflows.Load(); n > maxFlows {
		t.Errorf("%d tuples tracked, over the cap %d", n, maxFlows)
	}
	if got := received(t, sb).RxPackets; got < sentBefore {
		t.Errorf("the server counts %d packets from the client connected before the flood, which had sent %d", got, sentBefore)
	}

	after := dialTest(t, server)
	sa := acceptedConn(t, conns)
	echoOnce(t, after, "hello")
	if got := received(t, sa); got.RxPackets == 0 || got.TxPackets == 0 {
		t.Errorf("a client that connected after the flood is counted as %+v", got)
	}
	for _, c := range []*ClientConn{before, after} {
		r := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.sock.port)
		if local, ok := l.sock.lastLocal.Load(r); !ok || local != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("replies to %v are pinned to %v", r, local)
		}
	}
	pins := 0
	l.sock.lastLocal.Range(func(any, any) bool { pins++; return true })
	if pins > maxFlows {
		t.Errorf("%d pinned sources, over the cap %d", pins, maxFlows)
	}
}

// Nor must made-up path tags displace those of real clients.
func TestTagFloodLeavesClientsTagged(t *testing.T) {
	l, conns := startTagListener(t, ListenConfig{Addr: "127.0.0.1:0"})
	server := listenerAddr(l, "127.0.0.1")
	tagged := func(when string, sc *ServerConn) {
		t.Helper()
		var got string
		for deadline := time.Now().Add(3 * time.Second); got == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			flows := sc.LegFlows()
			if len(flows) > 0 {
				got = flows[0].ClientLocal
			}
		}
		if want := sc.RemoteAddr().String(); got != want {
			t.Errorf("the client that connected %s the flood is tagged %q, want %q", when, got, want)
		}
	}

	before := dialTest(t, server)
	sb := acceptedConn(t, conns)
	sb.SetPathTag(before.PathTag())
	echoOnce(t, before, "hello")
	tagged("before", sb)

	flood(t, l, func(i int) []byte { return marshalPathTag(newPathToken(), floodSource(i)) })
	if n := l.sock.ntags.Load(); n > maxFlows || n < maxFlows/4 {
		t.Errorf("%d tags kept, want most of the newest and at most %d", n, maxFlows)
	}
	tagged("before", sb)

	after := dialTest(t, server)
	sa := acceptedConn(t, conns)
	sa.SetPathTag(after.PathTag())
	echoOnce(t, after, "hello")
	tagged("after", sa)
}

// Accepted connections keep their counters whatever the flood sends, up to
// the point where they fill most of the table themselves.
func TestMakeRoomKeepsClients(t *testing.T) {
	s, err := listenSocket("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local := netip.MustParseAddr("127.0.0.1")
	client := func(i int) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(1+i)) }
	kept := func(n int) int {
		flows, found := s.snapshot(nil), 0
		for i := range n {
			if _, ok := flows[flowKey{local: local, remote: client(i)}]; ok {
				found++
			}
		}
		return found
	}

	const some, most = 1000, maxFlows - maxFlows/8
	clients := some
	s.clients = func() []tagKey {
		out := make([]tagKey, clients)
		for i := range out {
			out[i].remote = client(i)
		}
		return out
	}
	for i := range some {
		s.countRx(local, client(i), 10)
	}
	for i := range 10 * maxFlows {
		s.countRx(local, floodSource(i), 10)
	}
	if got := kept(some); got != some {
		t.Errorf("%d of %d clients still counted after the flood", got, some)
	}

	// With clients in nearly the whole table, the older ones go.
	clients = most
	for i := range most {
		s.countRx(local, client(i), 10)
	}
	for i := range maxFlows {
		s.countRx(local, floodSource(i), 10)
	}
	if n := s.nflows.Load(); n > maxFlows || int(n) != len(s.snapshot(nil)) {
		t.Errorf("nflows %d with %d tuples in the table, cap %d", n, len(s.snapshot(nil)), maxFlows)
	}
	s.countRx(local, client(most), 10)
	if kept(most+1) == 0 {
		t.Error("the newest client is not counted")
	}
}

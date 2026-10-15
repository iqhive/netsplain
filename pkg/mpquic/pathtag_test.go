package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// The tag must read as non-QUIC to any QUIC stack (fixed bit and
// long-header bit clear), round-trip, and reject anything malformed.
func TestPathTagWireFormat(t *testing.T) {
	token := newPathToken()
	local := ap("192.0.2.7:40000")
	b := marshalPathTag(token, local)
	if b[0]&0x40 != 0 || b[0]&0x80 != 0 {
		t.Fatalf("first byte %#x has the QUIC fixed or long-header bit set", b[0])
	}
	if !isPathTag(b) {
		t.Fatal("isPathTag rejects a tag")
	}
	gotToken, gotLocal, ok := parsePathTag(b)
	if !ok || gotToken != token || gotLocal != local {
		t.Fatalf("parse = %v %v %v, want %v %v", gotToken, gotLocal, ok, token, local)
	}
	v6 := ap("[2001:db8::7]:5")
	if _, got, ok := parsePathTag(marshalPathTag(token, v6)); !ok || got != v6 {
		t.Fatalf("IPv6 tag parsed as %v %v", got, ok)
	}
	switch s := token.String(); {
	case len(s) != 2*tagTokenLen:
		t.Fatalf("token string %q", s)

	default:
		if back, ok := parsePathToken(s); !ok || back != token {
			t.Fatalf("token round trip %v %v", back, ok)
		}
	}
	for _, s := range []string{"", "zz", strings.Repeat("0", 2*tagTokenLen), strings.Repeat("ab", tagTokenLen+1)} {
		if _, ok := parsePathToken(s); ok {
			t.Errorf("parsePathToken(%q) accepted", s)
		}
	}

	bad := map[string][]byte{
		"truncated":     b[:len(b)-1],
		"long":          append(append([]byte(nil), b...), 'x'),
		"short":         b[:tagHeaderLen-1],
		"version":       func() []byte { c := bytes.Clone(b); c[1+len(tagMagic)] = 9; return c }(),
		"zero token":    marshalPathTag(pathToken{}, local),
		"bad address":   append(bytes.Clone(b[:tagHeaderLen-1]), 3, 'a', 'b', 'c'),
		"short header":  {0x40, 1, 2, 3},
		"long header":   append([]byte{0xc0}, b[1:]...),
		"not the magic": append([]byte{tagFirstByte}, []byte("other!")...),
	}
	for name, d := range bad {
		if _, _, ok := parsePathTag(d); ok {
			t.Errorf("%s: parsePathTag accepted %x", name, d)
		}
	}
}

// matchServerFlow prefers tagged source addresses, then shared path IDs,
// then exact tuples, and combines multiple observed tuples of one path.
func TestMatchServerFlowByPathTag(t *testing.T) {
	local, remote := ap("10.0.0.1:40000"), ap("192.0.2.10:5203")
	id0, id1 := uint32(0), uint32(1)
	natted := []common.MPQUICFlow{
		{Local: "172.16.0.10:5203", Remote: "203.0.113.9:61000", ClientLocal: "10.0.0.2:40000", TxPackets: 7, PathID: &id1},
		{Local: "172.16.0.10:5203", Remote: "203.0.113.9:62000", ClientLocal: "10.0.0.1:40000", TxPackets: 100, TxBytes: 1000, RxPackets: 50, DeclaredLost: 3, PathID: &id0, SRTTMs: 12},
		{Local: "172.16.0.10:5203", Remote: "203.0.113.9:63000", ClientLocal: "10.0.0.1:40000", TxPackets: 10, TxBytes: 100, RxPackets: 5, DeclaredLost: 3, PathID: &id0, SRTTMs: 99},
	}

	f, ok := matchServerFlow(natted, 5, local, remote)
	if !ok || f.TxPackets != 110 || f.TxBytes != 1100 || f.RxPackets != 55 || f.DeclaredLost != 3 || f.SRTTMs != 12 || *f.PathID != 0 {
		t.Fatalf("tagged match = %+v %v", f, ok)
	}
	if _, ok := matchServerFlow(natted, 5, ap("10.0.0.3:40000"), remote); ok {
		t.Error("matched a path neither a tag nor a path ID named")
	}

	plain := []common.MPQUICFlow{{Local: "192.0.2.10:5203", Remote: "10.0.0.1:40000", TxPackets: 5}}
	if f, ok := matchServerFlow(plain, 0, local, remote); !ok || f.TxPackets != 5 {
		t.Errorf("exact match = %+v %v", f, ok)
	}

	for i := range natted {
		natted[i].ClientLocal = ""
	}
	if f, ok := matchServerFlow(natted, 1, local, remote); !ok || f.TxPackets != 7 {
		t.Errorf("path ID match = %+v %v", f, ok)
	}
	if f, ok := matchServerFlow(natted, 0, local, remote); !ok || f.TxPackets != 110 || f.DeclaredLost != 3 {
		t.Errorf("path ID match of two flows = %+v %v", f, ok)
	}
	if _, ok := matchServerFlow(natted, 2, local, remote); ok {
		t.Error("untagged NAT flows of another path ID matched")
	}
}

// startTagListener runs an echo listener (see startEchoListener) whose
// accepted connections are sent on conns.
func startTagListener(t *testing.T, cfg ListenConfig) (*Listener, <-chan *ServerConn) {
	t.Helper()
	cfg.Network, cfg.Certificate = "udp4", selfSigned(t)
	l, err := Listen(cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conns := make(chan *ServerConn, 4)
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			conns <- c
			go func() {
				defer c.Release()
				for {
					s, err := c.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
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
				}
			}()
		}
	}()
	return l, conns
}

// needTwoPaths skips where a client cannot send from two addresses.
func needTwoPaths(t *testing.T) {
	t.Helper()
	needLoopbackAlias(t)
	if !sourceSelection {
		t.Skip("this platform cannot choose the source address per packet")
	}
}

func acceptedConn(t *testing.T, conns <-chan *ServerConn) *ServerConn {
	t.Helper()
	select {
	case c := <-conns:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no connection accepted")
		return nil
	}
}

// waitServerPaths waits until the server's controller has n paths with a
// known client tuple, so its flows cover every path.
func waitServerPaths(t *testing.T, sc *ServerConn, n int) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; {
		known := 0
		for _, p := range controllerPaths(sc.ctrl, sc.conn.Paths(), false) {
			if p.remote.IsValid() {
				known++
			}
		}
		if known >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server has %d paths, want %d", known, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// echoOnce writes msg on a new stream and reads it back without closing
// the stream first (the listener echoes as it reads).
func echoOnce(t *testing.T, c *ClientConn, msg string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil || string(got) != msg {
		t.Fatalf("echo %q, %v; want %q", got, err, msg)
	}
	_ = s.Close()
}

// The listener takes the client's tags out of the read path and its flows
// name the client address of each tagged tuple, for both paths; tags count
// on both ends' sockets like any datagram.
func TestPathTagsRecordedPerConnection(t *testing.T) {
	needTwoPaths(t)
	l, conns := startTagListener(t, ListenConfig{Addr: "127.0.0.1:0"})
	c := dialTest(t, listenerAddr(l, "127.0.0.1"), "127.0.0.1", "127.0.0.2")
	sc := acceptedConn(t, conns)
	if c.PathTag() == "" {
		t.Fatal("client has no path tag")
	}
	echoOnce(t, c, "hello")
	c.WaitPaths(context.Background())
	echoOnce(t, c, "again")
	waitServerPaths(t, sc, 2)
	sc.SetPathTag(c.PathTag())

	token, _ := parsePathToken(c.PathTag())
	want := map[string]bool{}
	for _, a := range c.LocalAddrs() {
		want[netip.AddrPortFrom(a, c.sock.port).String()] = true
	}

	for deadline := time.Now().Add(3 * time.Second); len(l.sock.tagged(token)) < len(want); {
		if time.Now().After(deadline) {
			t.Fatalf("tags recorded %v, want one per client address %v", l.sock.tagged(token), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
	got := 0
	for _, f := range sc.LegFlows() {
		if f.ClientLocal == "" {
			continue
		}
		if f.ClientLocal != f.Remote {
			t.Errorf("flow %s <- %s names client %s (no NAT: want the tuple itself)", f.Local, f.Remote, f.ClientLocal)
		}
		if want[f.ClientLocal] {
			got++
		}
	}
	if got != len(want) {
		t.Errorf("%d flows name a client address, want %d (%v)", got, len(want), want)
	}

	other := newPathToken()
	if m := l.sock.tagged(other); len(m) != 0 {
		t.Errorf("unrelated token sees %v", m)
	}

	_ = c.Close()
	<-sc.Context().Done()
	sc.Release()
	if m := l.sock.tagged(token); len(m) != 0 || l.sock.ntags.Load() != 0 {
		t.Errorf("after Release: tags %v, count %d", m, l.sock.ntags.Load())
	}
}

// A transport without path-tag support drops tags as non-QUIC packets.
// The connection remains usable and flow matching falls back to exact tuples.
func TestTupleMatchingWhenListenerIgnoresPathTags(t *testing.T) {
	needTwoPaths(t)
	l, conns := startTagListener(t, ListenConfig{Addr: "127.0.0.1:0", noPathTags: true})

	stray, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(listenerAddr(l, "127.0.0.1")))
	if err != nil {
		t.Fatal(err)
	}
	defer stray.Close()
	if _, err := stray.Write(marshalPathTag(newPathToken(), ap("10.9.9.9:1"))); err != nil {
		t.Fatal(err)
	}

	c := dialTest(t, listenerAddr(l, "127.0.0.1"), "127.0.0.1", "127.0.0.2")
	sc := acceptedConn(t, conns)
	echoOnce(t, c, "hello")
	c.WaitPaths(context.Background())
	echoOnce(t, c, "still alive after the tags")
	waitServerPaths(t, sc, 2)
	sc.SetPathTag(c.PathTag())
	flows := sc.LegFlows()
	for _, f := range flows {
		if f.ClientLocal != "" {
			t.Errorf("untagged flow names a client address: %+v", f)
		}
	}
	if l.sock.ntags.Load() != 0 {
		t.Errorf("listener with tag handling disabled recorded %d tags", l.sock.ntags.Load())
	}

	leg := c.Legs().Leg(common.DirectionUpload, flows, 1)
	for _, p := range leg {
		if !p.PeerMatched {
			t.Errorf("path %d (%s) not matched by tuple", p.ID, p.Local)
		}
	}
}

// A client can omit the path token and tag datagrams. Its flows then match by tuple.
func TestTupleMatchingWhenClientOmitsPathTags(t *testing.T) {
	needTwoPaths(t)
	l, conns := startTagListener(t, ListenConfig{Addr: "127.0.0.1:0"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{
		Server:     listenerAddr(l, "127.0.0.1"),
		LocalAddrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")},
		TLSConfig:  &tls.Config{InsecureSkipVerify: true},
		noPathTags: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.PathTag() != "" {
		t.Fatalf("PathTag = %q with tags off", c.PathTag())
	}
	sc := acceptedConn(t, conns)
	echoOnce(t, c, "hello")
	c.WaitPaths(context.Background())
	echoOnce(t, c, "again")
	waitServerPaths(t, sc, 2)
	sc.SetPathTag(c.PathTag())
	if l.sock.ntags.Load() != 0 {
		t.Errorf("server recorded %d tags from a client that sent none", l.sock.ntags.Load())
	}
	flows := sc.LegFlows()
	for _, f := range flows {
		if f.ClientLocal != "" {
			t.Errorf("flow names a client address: %+v", f)
		}
	}
	for _, p := range c.Legs().Leg(common.DirectionUpload, flows, 1) {
		if !p.PeerMatched {
			t.Errorf("path %d (%s) not matched by tuple", p.ID, p.Local)
		}
	}
}

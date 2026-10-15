package client

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// udpNAT is a NAT on loopback between the MP-QUIC client and server: the
// client sends to front, and every client tuple (one per path: the paths
// share the client's port) is forwarded to the server from its own
// outbound socket, so the server sees a different ip:port per path than
// the client's own, as behind a real NAT. Replies go back through front.
type udpNAT struct {
	front  *net.UDPConn
	server netip.AddrPort

	mu   sync.Mutex
	outs map[netip.AddrPort]*net.UDPConn
	wg   sync.WaitGroup
}

func startUDPNAT(t *testing.T, server netip.AddrPort) *udpNAT {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = front.SetReadBuffer(8 << 20)
	_ = front.SetWriteBuffer(8 << 20)
	n := &udpNAT{front: front, server: server, outs: map[netip.AddrPort]*net.UDPConn{}}
	n.wg.Add(1)
	go n.forward()
	t.Cleanup(n.close)
	return n
}

func (n *udpNAT) port() int { return n.front.LocalAddr().(*net.UDPAddr).Port }

// forward relays client datagrams to the server through the client
// tuple's outbound socket, opening it on the tuple's first datagram.
func (n *udpNAT) forward() {
	defer n.wg.Done()
	buf := make([]byte, 65535)
	for {
		k, from, err := n.front.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		out := n.outbound(from)
		if out == nil {
			return
		}
		_, _ = out.WriteToUDPAddrPort(buf[:k], n.server)
	}
}

func (n *udpNAT) outbound(client netip.AddrPort) *net.UDPConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	if out, ok := n.outs[client]; ok {
		return out
	}
	out, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil
	}
	_ = out.SetReadBuffer(8 << 20)
	_ = out.SetWriteBuffer(8 << 20)
	n.outs[client] = out
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		buf := make([]byte, 65535)
		for {
			k, _, err := out.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = n.front.WriteToUDPAddrPort(buf[:k], client)
		}
	}()
	return out
}

// mapped returns the public tuple (as the server sees it) of each client
// tuple.
func (n *udpNAT) mapped() map[netip.AddrPort]netip.AddrPort {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[netip.AddrPort]netip.AddrPort{}
	for c, o := range n.outs {
		out[c] = o.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return out
}

func (n *udpNAT) close() {
	_ = n.front.Close()
	n.mu.Lock()
	for _, o := range n.outs {
		_ = o.Close()
	}
	n.mu.Unlock()
	n.wg.Wait()
}

// Path tags must match server flows to client paths across NAT, allowing
// both legs to report sender statistics and loss despite translated tuples.
func TestMPQUICPathsMatchBehindNAT(t *testing.T) {
	needLoopbackAlias(t)
	if err := common.MPQUICMultiAddrSupported(runtime.GOOS, true); err != nil {
		t.Skip(err)
	}
	s, c := startMPQUICServer(t, true)
	nat := startUDPNAT(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(s.GetMPQUICPort())))

	req := mpquicRequest(c, nat.port(), 2, false, common.MPQUICOptions{
		LocalAddrs: []string{"127.0.0.1", "127.0.0.2"},
		Scheduler:  common.MPQUICSchedulerRoundRobin,
	})
	res, err := c.RunMPQUICTestWithRequest(req, nil)
	if err != nil {
		t.Fatalf("MP-QUIC test through the NAT: %v", err)
	}
	if res.Download == nil {
		t.Fatalf("no download leg: %s", res.DownloadError)
	}
	if b, err := json.MarshalIndent(struct{ Up, Down *common.MPQUICInfo }{res.MPQUIC, res.Download.MPQUIC}, "", "  "); err == nil {
		t.Logf("NAT mappings %v\n%s", nat.mapped(), b)
	}

	mapped := nat.mapped()
	if len(mapped) < 2 {
		t.Fatalf("the NAT mapped %d client tuples, want one per path", len(mapped))
	}
	for _, leg := range []struct {
		name string
		r    *common.TestResult
	}{{"upload", res}, {"download", res.Download}} {
		info := leg.r.MPQUIC
		if info == nil || len(info.Paths) != 2 {
			t.Fatalf("%s: MPQUIC = %+v, want two paths", leg.name, info)
		}

		for _, f := range info.ServerFlows {
			for _, p := range info.Paths {
				if f.Remote == p.Local {
					t.Errorf("%s: server flow %s is the client's own tuple: the NAT did not rewrite it", leg.name, f.Remote)
				}
			}
		}
		for _, p := range info.Paths {
			local := netip.MustParseAddrPort(p.Local)
			public, ok := mapped[local]
			if !ok {
				t.Errorf("%s: path %d (%s) never crossed the NAT", leg.name, p.ID, p.Local)
				continue
			}
			tagged := false
			for _, f := range info.ServerFlows {
				if f.ClientLocal == p.Local && f.Remote == public.String() {
					tagged = true
				}
			}
			if !tagged {
				t.Errorf("%s: no server flow from %s names client %s: %+v", leg.name, public, p.Local, info.ServerFlows)
			}
			if !p.PeerMatched {
				t.Errorf("%s: path %d (%s) not matched behind the NAT", leg.name, p.ID, p.Local)
				continue
			}
			if p.PacketsSent == 0 || p.PacketsReceived == 0 || p.BytesSent == 0 || p.BytesReceived == 0 {
				t.Errorf("%s: path %d has empty counts: %+v", leg.name, p.ID, p)
			}
			if want := max(int64(p.PacketsSent)-int64(p.PacketsReceived), 0); p.RealLost != want {
				t.Errorf("%s: path %d real loss %d, want sent %d - received %d", leg.name, p.ID, p.RealLost, p.PacketsSent, p.PacketsReceived)
			}
			if p.PacketsReceived > p.PacketsSent {
				t.Errorf("%s: path %d received %d of %d sent", leg.name, p.ID, p.PacketsReceived, p.PacketsSent)
			}

			if leg.name == "download" && (p.SRTTMs == 0 || p.CwndBytes == 0) {
				t.Errorf("download: path %d lacks the server's RTT or window: %+v", p.ID, p)
			}
		}
	}
}

// The path tag rides in the MP-QUIC init line only; the standard QUIC
// test omits the field.
func TestQUICInitPathTag(t *testing.T) {
	type initLine struct {
		PathTag *string `json:"path-tag"`
	}
	var with, without initLine
	if err := json.Unmarshal(mustInit(t, quicRun{testType: common.MPQUICTest, pathTag: "00112233445566778899aabbccddeeff"}), &with); err != nil {
		t.Fatal(err)
	}
	if with.PathTag == nil || *with.PathTag != "00112233445566778899aabbccddeeff" {
		t.Errorf("MP-QUIC init path-tag = %v", with.PathTag)
	}
	if err := json.Unmarshal(mustInit(t, standardQUICRun), &without); err != nil {
		t.Fatal(err)
	}
	if without.PathTag != nil {
		t.Errorf("standard QUIC init carries path-tag %q", *without.PathTag)
	}
}

// mustInit returns the init line runQUICThroughput writes for run.
func mustInit(t *testing.T, run quicRun) []byte {
	t.Helper()
	c := NewClient("127.0.0.1", 1, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	st := &initCapture{}
	req := &common.TestRequest{Size: common.SmallTest, Duration: 1, OneWay: true}
	_, _ = c.runQUICThroughput(st, []byte("x"), req, nil, run)
	if len(st.written) == 0 {
		t.Fatal("no init line written")
	}
	return st.written
}

// initCapture is a stream that records the init line and fails the read
// of the server's acknowledgement.
type initCapture struct{ written []byte }

func (s *initCapture) Read([]byte) (int, error) { return 0, errors.New("no server") }
func (s *initCapture) Write(b []byte) (int, error) {
	if s.written == nil {
		s.written = append([]byte(nil), b...)
	}
	return len(b), nil
}
func (s *initCapture) Close() error                     { return nil }
func (s *initCapture) SetReadDeadline(time.Time) error  { return nil }
func (s *initCapture) SetWriteDeadline(time.Time) error { return nil }

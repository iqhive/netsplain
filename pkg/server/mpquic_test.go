package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/mpquic"
)

// startMPQUICTestServer starts a loopback server with the MP-QUIC listener
// configured by opts (nil: off).
func startMPQUICTestServer(t *testing.T, opts *common.MPQUICOptions) *Server {
	t.Helper()
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	s.SetMPQUIC(opts)
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

func probeInfo(t *testing.T, s *Server) *common.ServerInfo {
	t.Helper()
	return decodeProbeReply(t, probeServer(t, s, `{"type":"probe","want-info":true}`)).ServerInfo
}

func dialMPQUIC(t *testing.T, port int) *mpquic.ClientConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := mpquic.Dial(ctx, mpquic.DialConfig{
		Server:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)),
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("dial MP-QUIC port %d: %v", port, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// With SetMPQUIC the listener binds (an ephemeral port for Port 0), the
// probe advertises it, and Stop frees the port at once.
func TestMPQUICListenerLifecycle(t *testing.T) {
	s := startMPQUICTestServer(t, &common.MPQUICOptions{Port: 0, LocalAddrs: []string{"192.0.2.1"}})
	port := s.GetMPQUICPort()
	if port == 0 || !s.MPQUICListening() {
		t.Fatalf("MP-QUIC port %d listening %v, want a bound listener", port, s.MPQUICListening())
	}
	if port == s.GetQUICPort() || port == s.GetUDPPort() {
		t.Fatalf("MP-QUIC shares a UDP port: %d", port)
	}
	if o := s.mpquic.opts; o.Scheduler != common.DefaultMPQUICScheduler || o.MaxPaths != common.DefaultMPQUICMaxPaths || o.LocalAddrs != nil {
		t.Errorf("normalised options %+v", o)
	}
	info := probeInfo(t, s)
	if info.MPQUICPort != port || !slices.Contains(info.Capabilities, common.CapMPQUIC) {
		t.Fatalf("probe: MPQUICPort %d capabilities %v, want %d and %q", info.MPQUICPort, info.Capabilities, port, common.CapMPQUIC)
	}

	c := dialMPQUIC(t, port)
	if !c.Negotiated() {
		t.Error("multipath not negotiated with the server")
	}
	_ = c.Close()

	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if s.GetMPQUICPort() != 0 || s.MPQUICListening() {
		t.Error("the stopped server still reports an MP-QUIC listener")
	}
	again, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("UDP port %d not freed by Stop: %v", port, err)
	}
	_ = again.Close()

	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if s.GetMPQUICPort() == 0 {
		t.Fatal("no MP-QUIC listener after a restart")
	}
}

// Off by default: no listener, nothing advertised.
func TestMPQUICOffByDefault(t *testing.T) {
	s := startMPQUICTestServer(t, nil)
	if s.GetMPQUICPort() != 0 || s.MPQUICListening() {
		t.Fatal("MP-QUIC listener running without SetMPQUIC")
	}
	info := probeInfo(t, s)
	if info.MPQUICPort != 0 || slices.Contains(info.Capabilities, common.CapMPQUIC) {
		t.Fatalf("probe advertises MP-QUIC: port %d capabilities %v", info.MPQUICPort, info.Capabilities)
	}
}

// A port in use leaves MP-QUIC off with a warning; TCP, UDP and QUIC run.
func TestMPQUICListenerBestEffort(t *testing.T) {
	busy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := busy.LocalAddr().(*net.UDPAddr).Port

	s := startMPQUICTestServer(t, &common.MPQUICOptions{Port: port})
	if s.GetMPQUICPort() != 0 {
		t.Fatalf("MP-QUIC port %d reported though the bind failed", s.GetMPQUICPort())
	}
	if s.GetTCPPort() == 0 || s.GetUDPPort() == 0 || s.GetQUICPort() == 0 {
		t.Fatal("the other listeners did not start")
	}
	info := probeInfo(t, s)
	if info.MPQUICPort != 0 || slices.Contains(info.Capabilities, common.CapMPQUIC) {
		t.Fatalf("probe advertises the failed listener: %+v", info)
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

// Stop closes an MP-QUIC session in the middle of a test with an error the
// client sees at once, rather than leaving it to its idle timeout.
func TestMPQUICStopClosesSessionMidTest(t *testing.T) {
	s := startMPQUICTestServer(t, &common.MPQUICOptions{})
	c := dialMPQUIC(t, s.GetMPQUICPort())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	init, _ := json.Marshal(map[string]any{"type": common.MPQUICTest, "size": common.LargeTest, "duration": 10, "proto": common.QUICProtoVersion})
	if _, err := st.Write(append(init, '\n')); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(st).ReadString('\n')
	if err != nil || !strings.Contains(line, "ready") {
		t.Fatalf("ready ack %q: %v", line, err)
	}
	writeErr := make(chan error, 1)
	go func() {
		frame := make([]byte, common.QUICFrameHeaderLen+32*1024)
		binary.BigEndian.PutUint32(frame[0:4], 32*1024)
		for {
			binary.BigEndian.PutUint64(frame[8:16], uint64(time.Now().UnixNano()))
			_ = st.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := st.Write(frame); err != nil {
				writeErr <- err
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writeErr:
		if !strings.Contains(err.Error(), "server stopped") {
			t.Errorf("client error %v, want the server's close reason", err)
		}
		t.Logf("client saw the close %v after Stop: %v", time.Since(t0).Round(time.Millisecond), err)
	case <-time.After(5 * time.Second):
		t.Fatal("the client was not told the server stopped")
	}
}

// The session adapter is comparable by pointer (the tracked set keys on it)
// and annotates a leg with the server's view.
func TestMPQUICSessionAnnotate(t *testing.T) {
	s := startMPQUICTestServer(t, &common.MPQUICOptions{Scheduler: common.MPQUICSchedulerMinRTT, MaxPaths: 3})
	accepted := make(chan *mpquic.ServerConn, 1)

	l2, err := mpquic.Listen(mpquic.ListenConfig{Network: "udp4", Addr: "127.0.0.1:0", Certificate: mustCert(t, s), Scheduler: common.MPQUICSchedulerMinRTT, MaxPaths: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	go func() {
		c, err := l2.Accept(context.Background())
		if err == nil {
			accepted <- c
		}
	}()
	c := dialMPQUIC(t, l2.Port())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("hello"))
	sc := <-accepted
	defer sc.Release()
	var a, b quicSession = &mpquicSession{conn: sc}, &mpquicSession{conn: sc}
	if a == b {
		t.Fatal("distinct adapters compare equal")
	}
	sess := &mpquicSession{conn: sc, opts: *s.mpquic.opts}
	var r common.TestResult
	sess.AnnotateResult(common.DirectionUpload, &r)
	if r.MPQUIC == nil || !r.MPQUIC.Negotiated || r.MPQUIC.Scheduler != common.MPQUICSchedulerMinRTT || r.MPQUIC.MaxPaths != 3 {
		t.Fatalf("annotation %+v", r.MPQUIC)
	}
	if len(r.MPQUIC.ServerFlows) == 0 || r.MPQUIC.ServerFlows[0].RxPackets == 0 {
		t.Fatalf("server flows %+v, want the handshake and data counted", r.MPQUIC.ServerFlows)
	}
	for _, f := range r.MPQUIC.ServerFlows {
		if f.CwndBytes != 0 || f.PeakCwndBytes != 0 || f.BytesInFlight != 0 || f.PeakBytesInFlight != 0 {
			t.Errorf("upload server flow %+v carries the receiving server's congestion window", f)
		}
	}
	if r.MPQUIC.LocalAddrs != nil || r.MPQUIC.Paths != nil {
		t.Error("the server must leave the client-built fields empty")
	}

	if r.CongestionControl != nil {
		t.Errorf("upload annotation carries congestion control %+v", r.CongestionControl)
	}
	// On the download leg the server is the sender: the fork's controller.
	var down common.TestResult
	sess.AnnotateResult(common.DirectionDownload, &down)
	if down.MPQUIC == nil || !down.MPQUIC.Negotiated {
		t.Fatalf("download annotation %+v", down.MPQUIC)
	}
	checkLibraryCC(t, "download congestion control", down.CongestionControl, common.MPQUICGoModule, common.CCSideServer)
	if ver := moduleVersion(common.MPQUICGoModule); ver != "" {
		if want := "mp-quic-go " + ver + ", one uncoupled controller per path"; down.CongestionControl.Detail != want {
			t.Errorf("download congestion detail %q, want %q", down.CongestionControl.Detail, want)
		}
	}
	if sess.RemoteAddr() == nil || sess.Context() == nil {
		t.Error("adapter accessors")
	}
}

func mustCert(t *testing.T, s *Server) tls.Certificate {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := s.quicCertificate()
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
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

const downloadLoadRequest = `{"type":"tcp","size":"large","parallel":1,"duration":60,"mode":"download"}` + "\n"

// openDownloadLoad asks the server for a bufferbloat downlink load and
// returns the connection, a reader for what follows the acknowledgement and
// the status it carried.
func openDownloadLoad(t *testing.T, s *Server) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, downloadLoadRequest); err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("acknowledgement: %v", err)
	}
	var ack map[string]string
	if err := json.Unmarshal(line, &ack); err != nil {
		t.Fatalf("acknowledgement %q: %v", line, err)
	}
	return conn, r, ack["status"]
}

func awaitDownloadSlots(t *testing.T, s *Server, want int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); heldDownloadSlots(s) != want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d download slots held, want %d", heldDownloadSlots(s), want)
		}
	}
}

// The bufferbloat downlink load is the server sending at full rate, so it
// must be admitted like every other download. Without a slot anyone could
// open as many hour-long streams as they liked.
func TestDownloadLoadTakesADownloadSlot(t *testing.T) {
	setDownloadCaps(t, 1, 32)
	s := startTestServer(t)

	first, r, status := openDownloadLoad(t, s)
	if status != "ready" {
		t.Fatalf("status %q with a slot free, want ready", status)
	}
	if _, err := io.CopyN(io.Discard, r, 1<<20); err != nil {
		t.Fatalf("load: %v", err)
	}
	if held := heldDownloadSlots(s); held != 1 {
		t.Fatalf("a running load holds %d slots, want 1", held)
	}

	_, r, status = openDownloadLoad(t, s)
	if status != "busy" {
		t.Fatalf("status %q with every slot taken, want busy", status)
	}
	expectEOF(t, r)

	first.Close()
	awaitDownloadSlots(t, s, 0)
	if _, _, status = openDownloadLoad(t, s); status != "ready" {
		t.Fatalf("status %q after the first load ended, want ready", status)
	}
}

// A load ends with the server's other downloads, not when its own hour is up.
func TestDownloadLoadEndsWithTheServersDownloads(t *testing.T) {
	s := startTestServer(t)
	_, r, status := openDownloadLoad(t, s)
	if status != "ready" {
		t.Fatalf("status %q, want ready", status)
	}
	s.dlCancel()
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatalf("the load went on after the server ended its downloads: %v", err)
	}
	awaitDownloadSlots(t, s, 0)
}

// silentPeer is a connection whose peer sent one request, takes the
// acknowledgement and then takes as many bytes of each write as takes says
// before the write deadline passes.
type silentPeer struct {
	request io.Reader
	takes   []int
	writes  int
}

func (p *silentPeer) Read(b []byte) (int, error) { return p.request.Read(b) }
func (p *silentPeer) Write(b []byte) (int, error) {
	p.writes++
	if p.writes == 1 {
		return len(b), nil
	}
	if i := p.writes - 2; i < len(p.takes) {
		return p.takes[i], os.ErrDeadlineExceeded
	}
	return 0, net.ErrClosed
}
func (p *silentPeer) Close() error { return nil }
func (p *silentPeer) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 5201}
}
func (p *silentPeer) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}
}
func (p *silentPeer) SetDeadline(time.Time) error      { return nil }
func (p *silentPeer) SetReadDeadline(time.Time) error  { return nil }
func (p *silentPeer) SetWriteDeadline(time.Time) error { return nil }

// A peer that has stopped reading must not hold a download slot until its
// hour is up. One that reads slowly keeps its load.
func TestDownloadLoadEndsWhenThePeerStopsReading(t *testing.T) {
	s := &Server{}
	peer := &silentPeer{request: strings.NewReader(downloadLoadRequest), takes: []int{0, 4096, 0, 1, 0, 0, 0, 0, 0, 0}}
	s.handleTCPConnection(peer)

	// The acknowledgement, four writes that got somewhere at least every
	// other time, and the two that did not.
	if want := 1 + 4 + 2; peer.writes != want {
		t.Fatalf("%d writes, want %d: two in a row that send nothing end the load", peer.writes, want)
	}
	if held := heldDownloadSlots(s); held != 0 {
		t.Fatalf("%d download slots held after the load ended", held)
	}
}

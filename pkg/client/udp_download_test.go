package client

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// fakeUDPDownload selects how a fakeUDPServer behaves on the download leg.
type fakeUDPDownload int

const (
	fakeUDPPaced fakeUDPDownload = iota
	fakeUDPRefuse
	fakeUDPEndLost
	fakeUDPLoss
	fakeUDPBusyAtGo
)

// fakeUDPToken is the download token this server always issues; a real server
// randomises it, but a fixed value keeps the test's Go echo deterministic.
const fakeUDPToken uint64 = 0xA5A5A5A5A5A5A5A5

// fakeUDPServer speaks enough of the UDP test protocol to answer the upload
// control with a result and then run the download leg the scenario asks for.
// It records whether it ever saw a download request so a --one-way run can be
// proven to send none.
type fakeUDPServer struct {
	conn       *net.UDPConn
	mode       fakeUDPDownload
	lossEveryN int

	m1Seen atomic.Bool

	mu        sync.Mutex
	upBytes   int64
	upPkts    int64
	reqNonce  uint64
	grantSize int
	grantBW   int
	grantDur  int
	streaming bool
	endRecord []byte
}

func startFakeUDPServer(t *testing.T, mode fakeUDPDownload, lossEveryN int) *fakeUDPServer {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	s := &fakeUDPServer{conn: conn, mode: mode, lossEveryN: lossEveryN}
	t.Cleanup(func() { _ = conn.Close() })
	go s.serve()
	return s
}

func (s *fakeUDPServer) port() int { return s.conn.LocalAddr().(*net.UDPAddr).Port }

func (s *fakeUDPServer) client() *Client {
	return NewClient("127.0.0.1", 0, 0, s.port(), 0, 53, "", false, false, false, false, true, nil)
}

// request builds a UDP test request pointed at this fake server.
func (s *fakeUDPServer) request(size common.TestSize, payload, bandwidth, duration int, oneWay bool) *common.TestRequest {
	return &common.TestRequest{
		ServerAddr:    "127.0.0.1",
		ServerUDPPort: s.port(),
		TestType:      common.UDPTest,
		Size:          size,
		PayloadSize:   payload,
		Bandwidth:     bandwidth,
		Duration:      duration,
		OneWay:        oneWay,
	}
}

func (s *fakeUDPServer) serve() {
	buf := make([]byte, 65536)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 8 {
			continue
		}
		flags := binary.BigEndian.Uint32(buf[4:8])
		switch {
		case flags&common.FlagUDPDownloadRequest != 0:
			s.m1Seen.Store(true)
			req, ok := common.ParseUDPDownloadRequest(buf[:n])
			if !ok {
				continue
			}
			ch := common.UDPDownloadChallenge{Nonce: req.Nonce}
			if s.mode != fakeUDPRefuse {
				s.mu.Lock()
				s.reqNonce = req.Nonce
				s.grantSize = int(req.PayloadSize)
				s.grantBW = int(req.BandwidthMbps)
				s.grantDur = int(req.DurationSeconds)
				s.mu.Unlock()
				ch.Token = fakeUDPToken
				ch.GrantedBandwidthMbps = req.BandwidthMbps
				ch.GrantedDurationSeconds = req.DurationSeconds
			}
			_, _ = s.conn.WriteToUDP(common.BuildUDPDownloadChallenge(ch), addr)

		case flags&common.FlagUDPDownloadGo != 0:
			if s.mode == fakeUDPBusyAtGo {
				busy := common.BuildUDPDownloadEnd(common.UDPDownloadEnd{Status: common.UDPDownloadStatusRefusedBusy, Token: fakeUDPToken})
				_, _ = s.conn.WriteToUDP(busy, addr)
				continue
			}
			token, nonce, ok := common.ParseUDPDownloadGo(buf[:n])
			s.mu.Lock()
			match := ok && token == fakeUDPToken && nonce == s.reqNonce && !s.streaming
			if match {
				s.streaming = true
			}
			size, bw, dur := s.grantSize, s.grantBW, s.grantDur
			s.mu.Unlock()
			if match {
				client := &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
				go s.stream(client, size, bw, dur)
			}

		case flags&common.FlagUDPDownloadKeepalive != 0:

		case flags&common.FlagUDPDownloadDone != 0:
			if s.mode == fakeUDPEndLost {
				continue
			}
			s.mu.Lock()
			end := s.endRecord
			s.mu.Unlock()
			if end != nil {
				_, _ = s.conn.WriteToUDP(end, addr)
			}

		case flags&common.FlagUDPControl != 0:
			s.mu.Lock()
			r := common.TestResult{BytesReceived: s.upBytes, PacketsReceived: s.upPkts}
			s.mu.Unlock()
			data, _ := json.Marshal(&r)
			_, _ = s.conn.WriteToUDP(data, addr)

		default:
			s.mu.Lock()
			s.upBytes += int64(n)
			s.upPkts++
			s.mu.Unlock()
		}
	}
}

func (s *fakeUDPServer) stream(client *net.UDPAddr, size, bandwidth, durationSec int) {
	if size < common.UDPDataHeaderLen {
		size = common.UDPDataHeaderLen
	}
	pkt := make([]byte, size)
	for i := common.UDPDataHeaderLen; i < size; i++ {
		pkt[i] = byte(i)
	}
	delay := common.UDPPacketDelay(bandwidth, size)
	ticker := time.NewTicker(delay)
	defer ticker.Stop()

	start := time.Now()
	deadline := start.Add(time.Duration(durationSec) * time.Second)
	var seq uint32
	var bytesSent uint64
	for {
		<-ticker.C
		now := time.Now()
		if !now.Before(deadline) {
			break
		}
		due := common.UDPPacketsDue(now.Sub(start), delay, seq)
		for i := 0; i < due; i++ {
			common.StampUDPDataPacket(pkt, seq)
			drop := s.mode == fakeUDPLoss && s.lossEveryN > 0 && int(seq)%s.lossEveryN == s.lossEveryN-1
			if !drop {
				_, _ = s.conn.WriteToUDP(pkt, client)
			}
			seq++
			bytesSent += uint64(len(pkt))
		}
	}

	if s.mode == fakeUDPEndLost {
		return
	}
	end := common.BuildUDPDownloadEnd(common.UDPDownloadEnd{
		PacketsSent: seq,
		Status:      common.UDPDownloadStatusOK,
		BytesSent:   bytesSent,
		WindowNanos: uint64(time.Since(start)),
		Token:       fakeUDPToken,
	})
	s.mu.Lock()
	s.endRecord = end
	s.mu.Unlock()
	for i := 0; i < common.UDPDownloadEndRepeats; i++ {
		if i > 0 {
			time.Sleep(common.UDPDownloadEndRepeatGap)
		}
		if _, err := s.conn.WriteToUDP(end, client); err != nil {
			return
		}
	}
}

// A default UDP run measures the download leg on the same socket right after
// the upload, and never combines the two figures.
func TestUDPBidirectionalAgainstLocalServer(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	req := &common.TestRequest{
		ServerAddr:    "127.0.0.1",
		ServerUDPPort: c.serverUDPPort,
		TestType:      common.UDPTest,
		Size:          common.SmallTest,
		Bandwidth:     8,
		Duration:      1,
	}

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if err != nil {
		t.Fatalf("runUDPTestSingleAddress: %v", err)
	}
	if result.Direction != common.DirectionUpload {
		t.Errorf("top-level Direction = %q, want upload", result.Direction)
	}
	if result.DownloadError != "" {
		t.Fatalf("download failed: %s", result.DownloadError)
	}
	if result.Download == nil {
		t.Fatal("a default run must attach a Download leg")
	}
	down := result.Download
	if down.Direction != common.DirectionDownload {
		t.Errorf("Download.Direction = %q, want download", down.Direction)
	}
	if down.Download != nil {
		t.Error("Download.Download must be nil")
	}
	if down.BytesReceived == 0 {
		t.Fatal("download received no bytes on loopback")
	}
	if down.RequestSize != 64 {
		t.Errorf("Download.RequestSize = %d, want the 64-byte small datagram", down.RequestSize)
	}
	if down.PacketLoss > 2 {
		t.Errorf("Download.PacketLoss = %.2f%% on loopback, want near zero", down.PacketLoss)
	}
	if down.PacketsLost != 0 || down.PacketsReordered != 0 || down.PayloadCorrupted != 0 {
		t.Errorf("Download buckets on loopback = lost %d / reordered %d / corrupted %d, want all 0",
			down.PacketsLost, down.PacketsReordered, down.PayloadCorrupted)
	}
	if down.Aborted != "" {
		t.Errorf("Download.Aborted = %q, want empty", down.Aborted)
	}
	if down.Duration < 0.5 || down.Duration > 2.5 {
		t.Errorf("Download.Duration = %.2fs, want about the 1s requested", down.Duration)
	}
	if !measured(down.TimeToFirstByte) {
		t.Errorf("Download.TimeToFirstByte = %v, want > 0 (measured from the first Go)", down.TimeToFirstByte)
	}
	if len(down.IntervalMetrics) == 0 {
		t.Error("a 1 s download leg must yield an interval: the closing partial interval is kept")
	}
}

// The design's independence check for UDP: loss emulated on the client's
// upload sends shows up in the upload leg alone, and the download leg,
// received on the same socket right after, stays clean.
func TestUDPBidirectionalWithUploadImpairment(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	req := &common.TestRequest{
		ServerAddr:    "127.0.0.1",
		ServerUDPPort: c.serverUDPPort,
		TestType:      common.UDPTest,
		Size:          common.SmallTest,
		Bandwidth:     20,
		Duration:      1,
		ImpairSpec:    "loss=20%",
	}

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if err != nil {
		t.Fatalf("runUDPTestSingleAddress: %v", err)
	}
	if result.PacketLoss < 15 || result.PacketLoss > 25 {
		t.Errorf("upload PacketLoss = %.2f%%, want about the 20%% emulated", result.PacketLoss)
	}
	if result.DownloadError != "" {
		t.Fatalf("download failed: %s", result.DownloadError)
	}
	down := result.Download
	if down == nil {
		t.Fatal("no Download leg")
	}
	if down.PacketLoss >= 1 {
		t.Errorf("Download.PacketLoss = %.2f%%: the upload impairment leaked into the download leg", down.PacketLoss)
	}
	if down.PacketsReceived != down.PacketsSent {
		t.Errorf("Download received %d of %d packets on loopback", down.PacketsReceived, down.PacketsSent)
	}
	if down.RequestSize != result.RequestSize {
		t.Errorf("Download.RequestSize = %d, want the upload's MTU-clamped %d", down.RequestSize, result.RequestSize)
	}
	if down.Aborted != "" {
		t.Errorf("Download.Aborted = %q, want empty", down.Aborted)
	}
}

// A server that grants the token but has no slot when the Go arrives answers
// with a busy End; the client reports it exactly like a zero grant, with the
// upload intact and no Download.
func TestUDPDownloadBusyAtGoReportsError(t *testing.T) {
	s := startFakeUDPServer(t, fakeUDPBusyAtGo, 0)
	c := s.client()
	req := s.request(common.SmallTest, 0, 8, 1, false)

	var result *common.TestResult
	runWithTimeout(t, 20*time.Second, func() {
		result, _ = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if result == nil {
		t.Fatal("no result")
	}
	if result.BytesSent == 0 {
		t.Error("the upload figures must survive a refused download")
	}
	if result.Download != nil {
		t.Error("a download refused at the Go must not attach a Download")
	}
	if !strings.Contains(result.DownloadError, "busy") {
		t.Errorf("DownloadError = %q, want it to mention busy", result.DownloadError)
	}
}

// The download series closes at nominal boundaries from the first datagram,
// so a gap in the stream yields low and empty intervals rather than being
// folded into the next datagram's interval, and a closing partial interval
// of at least half an interval is kept, as the TCP and QUIC legs do.
func TestUDPDownloadSamplerClosesGapsAndTail(t *testing.T) {
	t0 := time.Unix(0, 0).UTC()
	s := udpDownloadSampler{interval: time.Second}
	var bytes, packets int64
	arrive := func(at time.Duration, n int64) {
		if s.last.IsZero() {
			s.start(t0.Add(at))
		}
		s.advance(t0.Add(at), bytes, packets)
		bytes += n
		packets++
	}
	for _, ms := range []int{0, 250, 500, 750} {
		arrive(time.Duration(ms)*time.Millisecond, 1000)
	}
	arrive(2600*time.Millisecond, 1000)
	arrive(2800*time.Millisecond, 1000)
	series := s.finish(t0.Add(2800*time.Millisecond), bytes, packets)

	wantBytes := []int64{4000, 0, 2000}
	wantPackets := []int64{4, 0, 2}
	wantAt := []time.Duration{time.Second, 2 * time.Second, 2800 * time.Millisecond}
	if len(series) != len(wantBytes) {
		t.Fatalf("got %d intervals %+v, want %d", len(series), series, len(wantBytes))
	}
	for i, m := range series {
		if m.BytesReceived != wantBytes[i] || m.PacketsReceived != wantPackets[i] || !m.Timestamp.Equal(t0.Add(wantAt[i])) {
			t.Errorf("interval %d = %+v, want %d bytes / %d packets at +%v", i, m, wantBytes[i], wantPackets[i], wantAt[i])
		}
		if m.BytesSent != 0 || m.PacketsSent != 0 {
			t.Errorf("interval %d carries sent counters on a download series", i)
		}
	}
	if series[1].Throughput != 0 {
		t.Errorf("the empty interval reports %.3f Mbps, want 0 so Min exposes the gap", series[1].Throughput)
	}
	if want := common.BytesToMbps(4000, 1); series[0].Throughput != want {
		t.Errorf("first interval = %.4f Mbps, want %.4f", series[0].Throughput, want)
	}

	short := udpDownloadSampler{interval: time.Second}
	short.start(t0)
	short.advance(t0.Add(900*time.Millisecond), 0, 0)
	if got := short.finish(t0.Add(900*time.Millisecond), 900, 9); len(got) != 1 || got[0].BytesReceived != 900 {
		t.Errorf("a 0.9 s leg yielded %+v, want one closing interval of 900 bytes", got)
	}
	brief := udpDownloadSampler{interval: time.Second}
	brief.start(t0)
	if got := brief.finish(t0.Add(300*time.Millisecond), 300, 3); len(got) != 0 {
		t.Errorf("a 0.3 s leg yielded %+v, want no interval under half an interval", got)
	}
	var none udpDownloadSampler
	none.interval = time.Second
	if got := none.finish(t0, 0, 0); got != nil {
		t.Errorf("a leg with no datagram yielded %+v, want nil", got)
	}
}

// Every End status the server sends is accounted for in the assembled leg: a
// liveness-stopped or cancelled stream is marked, a completed one is not,
// and the leg's TTFB runs from the first Go to the first datagram.
func TestAssembleUDPDownloadStatusMarkers(t *testing.T) {
	req := &common.TestRequest{TestType: common.UDPTest, Size: common.SmallTest}
	t0 := time.Unix(0, 0).UTC()
	for _, tc := range []struct {
		status uint32
		want   string
	}{
		{common.UDPDownloadStatusOK, ""},
		{common.UDPDownloadStatusLivenessStopped, "liveness-stopped"},
		{common.UDPDownloadStatusCancelled, "cancelled"},
	} {
		var recv common.UDPReceiveStats
		pkt := make([]byte, 64)
		for i := 0; i < 3; i++ {
			common.StampUDPDataPacket(pkt, uint32(i))
			recv.Observe(uint32(i), binary.BigEndian.Uint32(pkt[4:8]), pkt, t0.Add(time.Duration(i)*100*time.Millisecond))
		}
		end := &common.UDPDownloadEnd{PacketsSent: 4, Status: tc.status, BytesSent: 256}
		down := assembleUDPDownload(req, 64, &recv, nil, t0.Add(-5*time.Millisecond), t0, t0.Add(200*time.Millisecond), end)
		if down.Aborted != tc.want {
			t.Errorf("status %d: Aborted = %q, want %q", tc.status, down.Aborted, tc.want)
		}
		if down.PacketsSent != 4 || down.PacketLoss != 25 {
			t.Errorf("status %d: PacketsSent/PacketLoss = %d/%.2f, want 4/25", tc.status, down.PacketsSent, down.PacketLoss)
		}
		if down.PacketsLost != 1 {
			t.Errorf("status %d: PacketsLost = %d, want 1 (the claimed tail beyond the high-water mark)", tc.status, down.PacketsLost)
		}
		if down.TimeToFirstByte < 4.9 || down.TimeToFirstByte > 5.1 {
			t.Errorf("status %d: TimeToFirstByte = %.3f ms, want 5 (first Go to first datagram)", tc.status, down.TimeToFirstByte)
		}
	}
}

// Datagrams lost before the first one arrived are part of the leg's loss,
// with or without the server's End record.
func TestAssembleUDPDownloadCountsLossBeforeTheFirstArrival(t *testing.T) {
	req := &common.TestRequest{TestType: common.UDPTest, Size: common.SmallTest}
	t0 := time.Unix(0, 0).UTC()
	for _, tc := range []struct {
		name string
		end  *common.UDPDownloadEnd
	}{
		{"end record", &common.UDPDownloadEnd{PacketsSent: 1000}},
		{"end record lost", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recv common.UDPReceiveStats
			pkt := make([]byte, 64)
			for seq := uint32(100); seq < 1000; seq++ {
				common.StampUDPDataPacket(pkt, seq)
				recv.Observe(seq, binary.BigEndian.Uint32(pkt[4:8]), pkt, t0.Add(time.Duration(seq)*time.Millisecond))
			}
			down := assembleUDPDownload(req, 64, &recv, nil, t0, t0.Add(100*time.Millisecond), t0.Add(time.Second), tc.end)
			if down.PacketsSent != 1000 || down.PacketsReceived != 900 || down.PacketsLost != 100 || down.PacketLoss != 10 {
				t.Errorf("sent %d, received %d, lost %d, loss %v%%; want 1000, 900, 100, 10%%",
					down.PacketsSent, down.PacketsReceived, down.PacketsLost, down.PacketLoss)
			}
		})
	}
}

// --one-way runs the upload leg alone: no Download, no DownloadError, and the
// server never sees a download request.
func TestUDPOneWayHasNoDownload(t *testing.T) {
	s := startFakeUDPServer(t, fakeUDPPaced, 0)
	c := s.client()
	req := s.request(common.SmallTest, 0, 8, 1, true)

	var result *common.TestResult
	runWithTimeout(t, 20*time.Second, func() {
		result, _ = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if result == nil {
		t.Fatal("no result")
	}
	if result.Download != nil {
		t.Error("a --one-way run must not attach a Download")
	}
	if result.DownloadError != "" {
		t.Errorf("a --one-way run must not set DownloadError, got %q", result.DownloadError)
	}
	if s.m1Seen.Load() {
		t.Error("a --one-way run must not send a download request")
	}
}

// A server that declines the download (zero grant) leaves the upload intact
// and reports the refusal as a busy DownloadError with no Download.
func TestUDPDownloadRefusedReportsError(t *testing.T) {
	s := startFakeUDPServer(t, fakeUDPRefuse, 0)
	c := s.client()
	req := s.request(common.SmallTest, 0, 8, 1, false)

	var result *common.TestResult
	runWithTimeout(t, 20*time.Second, func() {
		result, _ = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if result == nil {
		t.Fatal("no result")
	}
	if result.Download != nil {
		t.Error("a refused download must not attach a Download")
	}
	if !strings.Contains(result.DownloadError, "busy") {
		t.Errorf("DownloadError = %q, want it to mention busy", result.DownloadError)
	}
}

// When the server's End record (and its repeats) never arrive, the client
// falls back to the highest sequence it saw: PacketsSent is highestSeq+1 and
// BytesSent is unknown (0), but the leg still reports.
func TestUDPDownloadEndLostFallsBack(t *testing.T) {
	s := startFakeUDPServer(t, fakeUDPEndLost, 0)
	c := s.client()
	req := s.request(common.SmallTest, 200, 8, 1, false)

	var result *common.TestResult
	runWithTimeout(t, 40*time.Second, func() {
		result, _ = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if result == nil {
		t.Fatal("no result")
	}
	if result.DownloadError != "" {
		t.Fatalf("the End was lost but the leg must still report: %s", result.DownloadError)
	}
	down := result.Download
	if down == nil {
		t.Fatal("a lost End must fall back to a Download, not drop it")
	}
	if down.BytesReceived == 0 {
		t.Fatal("the client received no data before the End was lost")
	}
	if down.BytesSent != 0 {
		t.Errorf("Download.BytesSent = %d, want 0 when the End record was lost", down.BytesSent)
	}
	if down.PacketsSent == 0 {
		t.Error("Download.PacketsSent must fall back to highestSeq+1, not 0")
	}
}

// A server dropping every 10th datagram is measured as ~10% loss, with the
// gaps counted as never arrived.
func TestUDPDownloadFakeServerLoss(t *testing.T) {
	s := startFakeUDPServer(t, fakeUDPLoss, 10)
	c := s.client()
	req := s.request(common.SmallTest, 200, 8, 1, false)

	var result *common.TestResult
	runWithTimeout(t, 30*time.Second, func() {
		result, _ = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if result == nil {
		t.Fatal("no result")
	}
	if result.DownloadError != "" {
		t.Fatalf("download failed: %s", result.DownloadError)
	}
	down := result.Download
	if down == nil {
		t.Fatal("no Download leg")
	}
	if down.PacketLoss < 7 || down.PacketLoss > 13 {
		t.Errorf("Download.PacketLoss = %.2f%%, want about 10%% for a drop-every-10th path", down.PacketLoss)
	}

	if down.PacketsLost == 0 {
		t.Error("the dropped datagrams left gaps that must be counted as never arrived")
	}
	if down.PacketsReordered != 0 || down.PayloadCorrupted != 0 {
		t.Errorf("Download reordered/corrupted = %d/%d, want 0: drops are a pure-loss path",
			down.PacketsReordered, down.PayloadCorrupted)
	}
	sum := down.PacketsLost + down.PacketsReordered + down.PayloadCorrupted
	if down.PacketsSent == 0 {
		t.Fatal("Download.PacketsSent = 0, want the server's claimed sent count")
	}
	if want := 100 * float64(sum) / float64(down.PacketsSent); down.PacketLoss < want-0.01 || down.PacketLoss > want+0.01 {
		t.Errorf("Download.PacketLoss = %.2f%% but the buckets sum to %d of %d sent (%.2f%%)",
			down.PacketLoss, sum, down.PacketsSent, want)
	}
}

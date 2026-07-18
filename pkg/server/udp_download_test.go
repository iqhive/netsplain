package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func newUDPNonce(t *testing.T) uint64 {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return binary.BigEndian.Uint64(b[:])
}

// smallUDPDownloadRequest is a 1 s stream of 200-byte datagrams at 8 Mbit/s:
// 5000 datagrams, small enough for a test socket and long enough to pace.
func smallUDPDownloadRequest(t *testing.T) common.UDPDownloadRequest {
	t.Helper()
	return common.UDPDownloadRequest{BandwidthMbps: 8, PayloadSize: 200, DurationSeconds: 1, Nonce: newUDPNonce(t)}
}

// collectDatagrams returns every datagram conn receives within window.
func collectDatagrams(t *testing.T, conn *net.UDPConn, window time.Duration) [][]byte {
	t.Helper()
	deadline := time.Now().Add(window)
	buf := make([]byte, 65536)
	var got [][]byte
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return got
			}
			t.Fatalf("read: %v", err)
		}
		got = append(got, append([]byte(nil), buf[:n]...))
	}
}

// requestUDPDownload sends M1 and returns the M2 that echoes its nonce.
func requestUDPDownload(t *testing.T, conn *net.UDPConn, req common.UDPDownloadRequest) common.UDPDownloadChallenge {
	t.Helper()
	if _, err := conn.Write(common.BuildUDPDownloadRequest(req)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 65536)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no challenge for the download request: %v", err)
		}
		if c, ok := common.ParseUDPDownloadChallenge(buf[:n]); ok && c.Nonce == req.Nonce {
			return c
		}
	}
}

func sendUDPDownloadGo(t *testing.T, conn *net.UDPConn, c common.UDPDownloadChallenge) {
	t.Helper()
	if _, err := conn.Write(common.BuildUDPDownloadGo(c.Token, c.Nonce)); err != nil {
		t.Fatal(err)
	}
}

// awaitUDPDownloadData returns the first data datagram of the stream.
func awaitUDPDownloadData(t *testing.T, conn *net.UDPConn, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 65536)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no download data: %v", err)
		}
		if n >= 8 && binary.BigEndian.Uint32(buf[4:8])&common.FlagUDPDownloadAny == 0 {
			return append([]byte(nil), buf[:n]...)
		}
	}
}

type udpStreamTally struct {
	stats    common.UDPReceiveStats
	badSize  int
	badFlags int
	// restarts counts a sequence 0 after data had flowed: a second stream.
	restarts  int
	ends      [][]byte
	end       common.UDPDownloadEnd
	firstData time.Time
	lastData  time.Time
}

type udpStreamOptions struct {
	size        int
	keepalive   bool
	wantEnds    int
	idle        time.Duration
	overall     time.Duration
	onFirstData func()
}

// readUDPDownloadStream consumes the download stream on conn, sending
// keepalives at the client's cadence when asked, until wantEnds End records
// arrived, nothing arrived for idle after data had flowed, or overall passed.
func readUDPDownloadStream(t *testing.T, conn *net.UDPConn, c common.UDPDownloadChallenge, opt udpStreamOptions) udpStreamTally {
	t.Helper()
	var tally udpStreamTally
	buf := make([]byte, 65536)
	start := time.Now()
	overall := start.Add(opt.overall)
	nextKeepalive := start.Add(common.UDPDownloadKeepaliveInterval)
	for {
		now := time.Now()
		if opt.wantEnds > 0 && len(tally.ends) >= opt.wantEnds {
			break
		}
		if now.After(overall) {
			break
		}
		if opt.idle > 0 && !tally.lastData.IsZero() && now.Sub(tally.lastData) > opt.idle {
			break
		}
		if opt.keepalive && now.After(nextKeepalive) {
			if _, err := conn.Write(common.BuildUDPDownloadKeepalive(uint32(tally.stats.Packets), c.Token, c.Nonce)); err != nil {
				t.Fatal(err)
			}
			nextKeepalive = now.Add(common.UDPDownloadKeepaliveInterval)
		}

		readUntil := now.Add(200 * time.Millisecond)
		if readUntil.After(overall) {
			readUntil = overall
		}
		_ = conn.SetReadDeadline(readUntil)
		n, err := conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			t.Fatalf("read: %v", err)
		}
		if n < 8 {
			continue
		}
		now = time.Now()
		seq := binary.BigEndian.Uint32(buf[0:4])
		flags := binary.BigEndian.Uint32(buf[4:8])
		switch {
		case flags&common.FlagUDPDownloadEnd != 0:
			e, ok := common.ParseUDPDownloadEnd(buf[:n])
			if !ok || e.Token != c.Token {
				t.Fatalf("malformed End record: %x", buf[:n])
			}
			tally.ends = append(tally.ends, append([]byte(nil), buf[:n]...))
			tally.end = e
		case flags&common.FlagUDPDownloadAny != 0:

		default:
			switch {
			case tally.firstData.IsZero():
				tally.firstData = now
				if opt.onFirstData != nil {
					opt.onFirstData()
				}

			case seq == 0:
				tally.restarts++
			}
			tally.lastData = now
			if n != opt.size {
				tally.badSize++
			}
			if flags != common.FlagUDPTimestamp|common.FlagUDPChecksum {
				tally.badFlags++
			}
			tally.stats.Observe(seq, flags, buf[:n], now)
		}
	}
	return tally
}

// finishUDPDownload sends Done until the server answers with the End record
// and returns that record and its exact bytes.
func finishUDPDownload(t *testing.T, conn *net.UDPConn, c common.UDPDownloadChallenge, received uint32) (common.UDPDownloadEnd, []byte) {
	t.Helper()
	buf := make([]byte, 65536)
	for attempt := 0; attempt < 5; attempt++ {
		if _, err := conn.Write(common.BuildUDPDownloadDone(received, c.Token, c.Nonce)); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if e, ok := common.ParseUDPDownloadEnd(buf[:n]); ok && e.Token == c.Token {
				return e, append([]byte(nil), buf[:n]...)
			}
		}
	}
	t.Fatal("no End record in reply to Done")
	return common.UDPDownloadEnd{}, nil
}

func heldDownloadSlots(s *Server) int {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	return s.dlGlobal
}

// A download request from a source with a data session is answered with
// exactly one 32-byte challenge and nothing else, so it can never elicit
// more bytes than it carried.
func TestUDPDownloadRequestElicitsExactlyOneSmallReply(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	sendUDPData(t, conn, 3)

	req := smallUDPDownloadRequest(t)
	if _, err := conn.Write(common.BuildUDPDownloadRequest(req)); err != nil {
		t.Fatal(err)
	}
	got := collectDatagrams(t, conn, 500*time.Millisecond)
	if len(got) != 1 {
		t.Fatalf("one request elicited %d datagrams, want exactly 1", len(got))
	}
	if len(got[0]) != common.UDPDownloadChallengeLen {
		t.Fatalf("reply is %d bytes, want %d", len(got[0]), common.UDPDownloadChallengeLen)
	}
	c, ok := common.ParseUDPDownloadChallenge(got[0])
	if !ok || c.Nonce != req.Nonce {
		t.Fatalf("reply %x is not a challenge echoing nonce %x", got[0], req.Nonce)
	}
	if c.GrantedBandwidthMbps != req.BandwidthMbps || c.GrantedDurationSeconds != req.DurationSeconds {
		t.Fatalf("grant = %d Mbps / %d s, want %d / %d", c.GrantedBandwidthMbps, c.GrantedDurationSeconds, req.BandwidthMbps, req.DurationSeconds)
	}
	if len(got[0]) > common.UDPControlPacketLen {
		t.Fatalf("reply (%d B) is larger than the request (%d B)", len(got[0]), common.UDPControlPacketLen)
	}
}

// A request from a source that never sent data (every upload packet lost)
// is still answered, with the same single small challenge, and nothing
// streams until the token comes back.
func TestUDPDownloadRequestFromUnknownSourceIsAnsweredSmall(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	req := smallUDPDownloadRequest(t)
	if _, err := conn.Write(common.BuildUDPDownloadRequest(req)); err != nil {
		t.Fatal(err)
	}
	got := collectDatagrams(t, conn, 500*time.Millisecond)
	if len(got) != 1 || len(got[0]) != common.UDPDownloadChallengeLen {
		t.Fatalf("got %d datagrams (first %d B), want one %d-byte challenge", len(got), func() int {
			if len(got) > 0 {
				return len(got[0])
			}
			return 0
		}(), common.UDPDownloadChallengeLen)
	}
	if c, ok := common.ParseUDPDownloadChallenge(got[0]); !ok || c.Nonce != req.Nonce || c.GrantedBandwidthMbps == 0 {
		t.Fatalf("reply %x is not a grant echoing nonce %x", got[0], req.Nonce)
	}
	if late := collectDatagrams(t, conn, time.Second); len(late) != 0 {
		t.Fatalf("%d datagrams followed the challenge without a Go", len(late))
	}
}

// A request shorter than the reply-size floor is dropped without a reply.
func TestUDPDownloadShortRequestIgnored(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	short := common.BuildUDPDownloadRequest(smallUDPDownloadRequest(t))[:100]
	if _, err := conn.Write(short); err != nil {
		t.Fatal(err)
	}
	if got := collectDatagrams(t, conn, 500*time.Millisecond); len(got) != 0 {
		t.Fatalf("a %d-byte request was answered with %d datagram(s)", len(short), len(got))
	}
}

// The challenge alone starts nothing: bulk data needs the token echoed back.
func TestUDPDownloadNeverStartsWithoutTokenEcho(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t))
	if c.GrantedBandwidthMbps == 0 {
		t.Fatal("request refused")
	}
	if got := collectDatagrams(t, conn, 1500*time.Millisecond); len(got) != 0 {
		t.Fatalf("%d datagrams arrived without a Go", len(got))
	}
}

// A Go with the wrong token is silently dropped and leaves the challenge
// intact: the correct Go afterwards still starts the stream.
func TestUDPDownloadWrongTokenIgnored(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t))
	if _, err := conn.Write(common.BuildUDPDownloadGo(c.Token^1, c.Nonce)); err != nil {
		t.Fatal(err)
	}
	if got := collectDatagrams(t, conn, time.Second); len(got) != 0 {
		t.Fatalf("a wrong token elicited %d datagram(s)", len(got))
	}

	sendUDPDownloadGo(t, conn, c)
	tally := readUDPDownloadStream(t, conn, c, udpStreamOptions{size: 200, keepalive: true, wantEnds: 1, idle: 2 * time.Second, overall: 5 * time.Second})
	if tally.stats.Packets == 0 {
		t.Fatal("the correct Go after a wrong one did not start the stream")
	}
	if tally.end.Status != common.UDPDownloadStatusOK {
		t.Fatalf("End status = %d, want %d", tally.end.Status, common.UDPDownloadStatusOK)
	}
}

// The token is bound to the AddrPort it was issued to: the correct token
// from another port matches no session and starts nothing anywhere.
func TestUDPDownloadGoFromOtherPortIgnored(t *testing.T) {
	s := startTestServer(t)
	a := dialTestUDP(t, s)
	b := dialTestUDP(t, s)

	c := requestUDPDownload(t, a, smallUDPDownloadRequest(t))
	if _, err := b.Write(common.BuildUDPDownloadGo(c.Token, c.Nonce)); err != nil {
		t.Fatal(err)
	}
	if got := collectDatagrams(t, a, time.Second); len(got) != 0 {
		t.Fatalf("the requester received %d datagram(s) after another port's Go", len(got))
	}
	if got := collectDatagrams(t, b, time.Second); len(got) != 0 {
		t.Fatalf("the other port received %d datagram(s) for a token it did not request", len(got))
	}
}

// Retried requests return the same token and start nothing; a retried Go is
// ignored. Control retries over a lossy path can never multiply streams.
func TestUDPDownloadRequestIsIdempotent(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)

	req := smallUDPDownloadRequest(t)
	for i := 0; i < 3; i++ {
		if _, err := conn.Write(common.BuildUDPDownloadRequest(req)); err != nil {
			t.Fatal(err)
		}
	}
	got := collectDatagrams(t, conn, 500*time.Millisecond)
	if len(got) != 3 {
		t.Fatalf("three requests elicited %d datagrams, want 3 challenges", len(got))
	}
	var c common.UDPDownloadChallenge
	for i, d := range got {
		ci, ok := common.ParseUDPDownloadChallenge(d)
		if !ok || ci.Nonce != req.Nonce || ci.GrantedBandwidthMbps == 0 {
			t.Fatalf("reply %d (%x) is not a grant for nonce %x", i, d, req.Nonce)
		}
		switch {
		case i == 0:
			c = ci

		case ci.Token != c.Token:
			t.Fatalf("retried request got token %x, want the original %x", ci.Token, c.Token)
		}
	}

	sendUDPDownloadGo(t, conn, c)
	tally := readUDPDownloadStream(t, conn, c, udpStreamOptions{
		size: 200, keepalive: true, wantEnds: 3, idle: 2 * time.Second, overall: 5 * time.Second,
		onFirstData: func() { sendUDPDownloadGo(t, conn, c) },
	})
	if tally.stats.Packets == 0 {
		t.Fatal("no data after the Go")
	}
	if tally.restarts != 0 {
		t.Fatalf("sequence restarted %d time(s): the retried Go started a second stream", tally.restarts)
	}
	if len(tally.ends) != 3 {
		t.Fatalf("got %d End records, want the one stream's %d repeats", len(tally.ends), common.UDPDownloadEndRepeats)
	}
	for i, e := range tally.ends[1:] {
		if !bytes.Equal(e, tally.ends[0]) {
			t.Fatalf("End repeat %d differs from the first", i+1)
		}
	}
	if lost := tally.end.PacketsSent - uint32(tally.stats.Packets); lost == 0 && (tally.stats.NeverArrived != 0 || tally.stats.OutOfOrder != 0 || tally.stats.PayloadCorrupted != 0) {
		t.Fatalf("nothing lost yet %d sequence gaps: two streams interleaved", tally.stats.NeverArrived+tally.stats.OutOfOrder+tally.stats.PayloadCorrupted)
	}
}

// The validated stream: paced at the granted rate, sequenced from 0, stamped
// and checksummed like the client's upload, ended with a repeated End record
// that Done (and a duplicate Done) is answered with byte for byte.
func TestUDPDownloadGoThenStream(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	_ = conn.SetReadBuffer(4 << 20)

	sendUDPData(t, conn, 5)
	if _, err := conn.Write(controlPacket(5, -1)); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, conn); r.PacketsReceived != 5 {
		t.Fatalf("upload result PacketsReceived = %d, want 5", r.PacketsReceived)
	}

	req := smallUDPDownloadRequest(t)
	c := requestUDPDownload(t, conn, req)
	if c.GrantedBandwidthMbps != 8 || c.GrantedDurationSeconds != 1 {
		t.Fatalf("grant = %d Mbps / %d s, want 8 / 1", c.GrantedBandwidthMbps, c.GrantedDurationSeconds)
	}
	sendUDPDownloadGo(t, conn, c)
	tally := readUDPDownloadStream(t, conn, c, udpStreamOptions{size: 200, keepalive: true, wantEnds: 3, idle: 2 * time.Second, overall: 5 * time.Second})

	if tally.stats.Packets == 0 {
		t.Fatal("no data after the Go")
	}
	if tally.badSize != 0 || tally.badFlags != 0 {
		t.Fatalf("%d datagrams of the wrong size, %d without timestamp|checksum flags", tally.badSize, tally.badFlags)
	}
	if tally.stats.PayloadCorrupted != 0 {
		t.Fatalf("%d checksum mismatches", tally.stats.PayloadCorrupted)
	}
	if len(tally.ends) != common.UDPDownloadEndRepeats {
		t.Fatalf("got %d End records, want %d", len(tally.ends), common.UDPDownloadEndRepeats)
	}
	for i, e := range tally.ends[1:] {
		if !bytes.Equal(e, tally.ends[0]) {
			t.Fatalf("End repeat %d differs from the first", i+1)
		}
	}
	end := tally.end
	if end.Status != common.UDPDownloadStatusOK || end.Token != c.Token {
		t.Fatalf("End status/token = %d/%x, want 0/%x", end.Status, end.Token, c.Token)
	}
	if end.BytesSent != uint64(end.PacketsSent)*200 {
		t.Fatalf("BytesSent = %d, want %d packets x 200", end.BytesSent, end.PacketsSent)
	}
	if end.WindowNanos == 0 {
		t.Fatal("End carries no send window")
	}
	rate := float64(end.BytesSent*8) / (float64(end.WindowNanos) / 1e9) / 1e6
	if rate < 6.4 || rate > 9.6 {
		t.Fatalf("server paced at %.2f Mbit/s over %.2fs, want 8 +/- 20%%", rate, float64(end.WindowNanos)/1e9)
	}
	received := uint32(tally.stats.Packets)
	if received > end.PacketsSent {
		t.Fatalf("received %d packets but the server claims %d sent", received, end.PacketsSent)
	}
	switch lost := end.PacketsSent - received; {
	case lost > end.PacketsSent/100:
		t.Fatalf("lost %d of %d packets on loopback", lost, end.PacketsSent)

	case lost == 0 && (tally.stats.NeverArrived != 0 || tally.stats.OutOfOrder != 0 || tally.stats.PayloadCorrupted != 0 || tally.stats.HighestSeq+1 != end.PacketsSent):
		t.Fatalf("nothing lost but %d gaps and highest seq %d for %d sent: not contiguous from 0",
			tally.stats.NeverArrived+tally.stats.OutOfOrder+tally.stats.PayloadCorrupted, tally.stats.HighestSeq, end.PacketsSent)
	}

	_, reply := finishUDPDownload(t, conn, c, received)
	if !bytes.Equal(reply, tally.ends[0]) {
		t.Fatalf("Done reply %x differs from the End record %x", reply, tally.ends[0])
	}
	_, again := finishUDPDownload(t, conn, c, received)
	if !bytes.Equal(again, reply) {
		t.Fatalf("duplicate Done reply %x differs from the first %x", again, reply)
	}
}

// Without keepalives the stream stops within the liveness timeout, however
// long the grant was: a stream aimed at a host that is not listening
// delivers at most UDPDownloadLivenessTimeout worth of data.
func TestUDPDownloadStopsWithoutKeepalive(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	_ = conn.SetReadBuffer(4 << 20)

	req := smallUDPDownloadRequest(t)
	req.DurationSeconds = 30
	c := requestUDPDownload(t, conn, req)
	goAt := time.Now()
	sendUDPDownloadGo(t, conn, c)
	tally := readUDPDownloadStream(t, conn, c, udpStreamOptions{size: 200, keepalive: false, wantEnds: 1, idle: 5 * time.Second, overall: 8 * time.Second})

	if tally.stats.Packets == 0 {
		t.Fatal("no data after the Go")
	}
	if len(tally.ends) == 0 {
		t.Fatal("no End record after the stream stopped")
	}
	if tally.end.Status != common.UDPDownloadStatusLivenessStopped {
		t.Fatalf("End status = %d, want %d (liveness stopped)", tally.end.Status, common.UDPDownloadStatusLivenessStopped)
	}
	if since := tally.lastData.Sub(goAt); since > 3500*time.Millisecond {
		t.Fatalf("last data %.2fs after the Go, want within about 3.5 s", since.Seconds())
	}
	if w := time.Duration(tally.end.WindowNanos); w > 3600*time.Millisecond {
		t.Fatalf("send window %.2fs, want at most about 3.5 s", w.Seconds())
	}

	if tally.end.BytesSent > 3_600_000 {
		t.Fatalf("BytesSent = %d, more than 3.5 s at the granted rate", tally.end.BytesSent)
	}
}

// Client-supplied numbers are clamped to sendable, bounded values, and the
// per-IP slot cap is honoured across sessions at the Go: a challenge holds
// no slot, a Go that finds none is answered with a busy End and no data, and
// the same challenge is admitted once the running stream has ended.
func TestUDPDownloadClampsAndCaps(t *testing.T) {
	setDownloadCaps(t, 128, 1)
	s := startTestServer(t)

	a := dialTestUDP(t, s)
	_ = a.SetReadBuffer(4 << 20)
	huge := common.UDPDownloadRequest{BandwidthMbps: 1_000_000, PayloadSize: 70_000, DurationSeconds: 1_000_000, Nonce: newUDPNonce(t)}
	ca := requestUDPDownload(t, a, huge)
	if ca.GrantedBandwidthMbps != common.MaxUDPDownloadBandwidthMbps {
		t.Fatalf("granted %d Mbps, want the %d cap", ca.GrantedBandwidthMbps, common.MaxUDPDownloadBandwidthMbps)
	}
	if ca.GrantedDurationSeconds != uint32(maxTestDurationSeconds) {
		t.Fatalf("granted %d s, want the %d cap", ca.GrantedDurationSeconds, maxTestDurationSeconds)
	}

	b := dialTestUDP(t, s)
	cb := requestUDPDownload(t, b, smallUDPDownloadRequest(t))
	if cb.GrantedBandwidthMbps == 0 {
		t.Fatal("second session refused at the request although no stream is running")
	}
	if held := heldDownloadSlots(s); held != 0 {
		t.Fatalf("%d slot(s) held by challenges alone, want 0", held)
	}

	sendUDPDownloadGo(t, a, ca)
	if first := awaitUDPDownloadData(t, a, 2*time.Second); len(first) != common.MaxUDPPacketSize {
		t.Fatalf("datagram is %d bytes, want the %d clamp", len(first), common.MaxUDPPacketSize)
	}
	if held := heldDownloadSlots(s); held != 1 {
		t.Fatalf("%d slot(s) held with one stream running, want 1", held)
	}

	sendUDPDownloadGo(t, b, cb)
	busy := readUDPDownloadStream(t, b, cb, udpStreamOptions{size: 200, wantEnds: 1, overall: time.Second})
	if busy.stats.Packets != 0 {
		t.Fatalf("%d datagrams streamed to a session refused for the per-IP cap", busy.stats.Packets)
	}
	if len(busy.ends) != 1 || busy.end.Status != common.UDPDownloadStatusRefusedBusy || busy.end.PacketsSent != 0 {
		t.Fatalf("refused Go answered with %d End(s), status %d, %d packets; want one busy End with nothing sent",
			len(busy.ends), busy.end.Status, busy.end.PacketsSent)
	}
	if len(busy.ends[0]) != common.UDPDownloadEndLen {
		t.Fatalf("busy End is %d bytes, want %d", len(busy.ends[0]), common.UDPDownloadEndLen)
	}

	end, _ := finishUDPDownload(t, a, ca, 1)
	if end.Status != common.UDPDownloadStatusCancelled || end.PacketsSent == 0 {
		t.Fatalf("End after Done: status %d, %d packets; want cancelled with data sent", end.Status, end.PacketsSent)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		sendUDPDownloadGo(t, b, cb)
		tally := readUDPDownloadStream(t, b, cb, udpStreamOptions{size: 200, wantEnds: 1, overall: 500 * time.Millisecond})
		if tally.stats.Packets > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not released after the first stream ended")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Challenges are not admissions: with the global cap at 1, any number of
// requests is granted a token while nothing is held, and a source that then
// echoes its token is still admitted. Reserving at the request let forged
// requests, whose source is unverified, drain the pool shared with TCP and
// QUIC downloads.
func TestUDPDownloadChallengesHoldNoSlot(t *testing.T) {
	setDownloadCaps(t, 1, 32)
	s := startTestServer(t)

	const challenged = 4
	for i := 0; i < challenged; i++ {
		conn := dialTestUDP(t, s)
		if c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t)); c.GrantedBandwidthMbps == 0 {
			t.Fatalf("request %d refused although no stream is running", i)
		}
	}
	if held := heldDownloadSlots(s); held != 0 {
		t.Fatalf("%d slot(s) held by %d unredeemed challenges, want 0", held, challenged)
	}

	late := dialTestUDP(t, s)
	_ = late.SetReadBuffer(4 << 20)
	c := requestUDPDownload(t, late, smallUDPDownloadRequest(t))
	if c.GrantedBandwidthMbps == 0 {
		t.Fatal("request refused with the pool empty")
	}
	sendUDPDownloadGo(t, late, c)
	awaitUDPDownloadData(t, late, 2*time.Second)
	if held := heldDownloadSlots(s); held != 1 {
		t.Fatalf("%d slot(s) held with one stream running, want 1", held)
	}
	finishUDPDownload(t, late, c, 1)
}

// A challenge outstanding at Stop leaves nothing behind: the same Server
// restarted holds no slot and admits a fresh download. A slot is taken at
// the Go, and the packet loop drops its table on exit.
func TestRestartAfterChallengeHoldsNoSlot(t *testing.T) {
	setDownloadCaps(t, 1, 1)
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })

	conn := dialTestUDP(t, s)
	if c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t)); c.GrantedBandwidthMbps == 0 {
		t.Fatal("request refused")
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if held := heldDownloadSlots(s); held != 0 {
		t.Fatalf("%d slot(s) held after a restart with a challenge outstanding, want 0", held)
	}

	again := dialTestUDP(t, s)
	_ = again.SetReadBuffer(4 << 20)
	c := requestUDPDownload(t, again, smallUDPDownloadRequest(t))
	if c.GrantedBandwidthMbps == 0 {
		t.Fatal("download refused on the restarted server with nothing running")
	}
	sendUDPDownloadGo(t, again, c)
	awaitUDPDownloadData(t, again, 2*time.Second)
	finishUDPDownload(t, again, c, 1)
}

// Eviction must never select a running download, including during a flood
// of fresh source addresses. If all sessions have running downloads, evict
// nothing.
func TestEvictUDPSessionSparesRunningDownload(t *testing.T) {
	sessions := make(map[netip.AddrPort]*udpSession)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	live := netip.MustParseAddrPort("192.0.2.1:5000")
	sessions[live] = &udpSession{addr: live, dl: &udpDownloadState{phase: udpDownloadRunning, ctx: ctx, cancel: cancel}}

	const flood = 64
	for i := 0; i < flood; i++ {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 40000)
		sessions[ap] = &udpSession{addr: ap}
	}
	for i := 0; i < flood; i++ {
		evictUDPSession(sessions)
	}
	if len(sessions) != 1 || sessions[live] == nil {
		t.Fatalf("%d session(s) left after %d evictions (live present: %v), want the running download alone", len(sessions), flood, sessions[live] != nil)
	}
	if ctx.Err() != nil {
		t.Fatalf("the running download was cancelled: %v", context.Cause(ctx))
	}

	evictUDPSession(sessions)
	if len(sessions) != 1 || ctx.Err() != nil {
		t.Fatal("eviction touched the only running download")
	}
}

// Sessions whose result is a QoS or burst report never get a download, so a
// grant can never travel next to a multi-kilobyte reply.
func TestUDPDownloadRefusedForQoSSession(t *testing.T) {
	s := startTestServer(t)

	t.Run("burst", func(t *testing.T) {
		conn := dialTestUDP(t, s)
		hdr := make([]byte, 24)
		binary.BigEndian.PutUint32(hdr[4:8], common.FlagQoSBurst)
		binary.BigEndian.PutUint32(hdr[12:16], 46)
		binary.BigEndian.PutUint64(hdr[16:24], 1)
		if _, err := conn.Write(hdr); err != nil {
			t.Fatal(err)
		}
		if echoes := collectDatagrams(t, conn, 500*time.Millisecond); len(echoes) != 1 {
			t.Fatalf("burst packet echoed %d times, want 1", len(echoes))
		}
		if c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t)); c.GrantedBandwidthMbps != 0 {
			t.Fatalf("burst session granted %d Mbps, want refusal", c.GrantedBandwidthMbps)
		}
		if held := heldDownloadSlots(s); held != 0 {
			t.Fatalf("%d slot(s) held after a refusal", held)
		}
	})

	t.Run("legacy dscp control", func(t *testing.T) {
		conn := dialTestUDP(t, s)
		sendUDPData(t, conn, 3)
		if _, err := conn.Write(controlPacket(3, 46)); err != nil {
			t.Fatal(err)
		}
		if r := readResult(t, conn); r.Type != common.QoSTest {
			t.Fatalf("result type %q, want a QoS session", r.Type)
		}
		if c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t)); c.GrantedBandwidthMbps != 0 {
			t.Fatalf("QoS session granted %d Mbps, want refusal", c.GrantedBandwidthMbps)
		}
		if held := heldDownloadSlots(s); held != 0 {
			t.Fatalf("%d slot(s) held after a refusal", held)
		}
	})
}

// The handshake datagrams bypass the upload accounting entirely: after a
// whole download the upload control still reports exactly the data packets.
func TestUDPDownloadControlsDoNotTouchUploadAccounting(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	_ = conn.SetReadBuffer(4 << 20)
	sendUDPData(t, conn, 10)

	c := requestUDPDownload(t, conn, smallUDPDownloadRequest(t))
	sendUDPDownloadGo(t, conn, c)
	tally := readUDPDownloadStream(t, conn, c, udpStreamOptions{size: 200, keepalive: true, wantEnds: 3, idle: 2 * time.Second, overall: 5 * time.Second})
	if tally.stats.Packets == 0 {
		t.Fatal("no download data")
	}
	finishUDPDownload(t, conn, c, uint32(tally.stats.Packets))

	if _, err := conn.Write(controlPacket(10, -1)); err != nil {
		t.Fatal(err)
	}
	r := readResultSkippingEchoes(t, conn)
	if r.PacketsReceived != 10 || r.BytesReceived != 10*64 || r.PacketLoss != 0 {
		t.Fatalf("upload result received=%d bytes=%d loss=%v after a download, want 10/640/0",
			r.PacketsReceived, r.BytesReceived, r.PacketLoss)
	}
}

// A short control from a source with a data session is dropped like an
// unsolicited one; only the padded control the client sends is answered.
func TestUDPShortControlFromSessionIsIgnored(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	sendUDPData(t, conn, 5)

	if _, err := conn.Write(shortControlPacket(5)); err != nil {
		t.Fatal(err)
	}
	if got := collectDatagrams(t, conn, 500*time.Millisecond); len(got) != 0 {
		t.Fatalf("a %d-byte control from a session was answered with %d datagram(s)", len(shortControlPacket(5)), len(got))
	}
	if _, err := conn.Write(controlPacket(5, -1)); err != nil {
		t.Fatal(err)
	}
	if r := readResult(t, conn); r.PacketsReceived != 5 {
		t.Fatalf("padded control: PacketsReceived = %d, want 5", r.PacketsReceived)
	}
}

// Stop ends a running sender promptly and waits for it, so the UDP port can
// be rebound at once and no sender goroutine is left behind.
func TestStopEndsUDPSendersAndFreesPort(t *testing.T) {
	runtime.GC()
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()

	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = s.Stop()
		}
	}()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.GetUDPPort()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	req := smallUDPDownloadRequest(t)
	req.DurationSeconds = 30
	c := requestUDPDownload(t, conn, req)
	sendUDPDownloadGo(t, conn, c)
	awaitUDPDownloadData(t, conn, 2*time.Second)

	udpPort := s.GetUDPPort()
	begin := time.Now()
	if err := s.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	stopped = true
	if d := time.Since(begin); d > 2*time.Second {
		t.Fatalf("Stop took %v with a download running, want under 2 s", d)
	}

	again := NewServer("127.0.0.1", 0, 0, udpPort, 0, false, false, "", "")
	if err := again.Start(); err != nil {
		t.Fatalf("rebinding UDP port %d after Stop: %v", udpPort, err)
	}
	if err := again.Stop(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines after Stop: %d, baseline %d (a UDP sender outlived Stop)", runtime.NumGoroutine(), before)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
)

// errDownloadNotStarted is the download leg's outcome when the server never
// sent a data datagram or an End record after the Go was echoed: the token
// handshake succeeded but no stream materialised (the Go was lost, or the
// path drops the server's datagrams).
var errDownloadNotStarted = errors.New("download did not start")

const (
	// udpDownloadGoRetries bounds how many times the client re-sends the Go
	// while waiting for the stream to begin; udpDownloadGoRetryGap paces them.
	udpDownloadGoRetries  = 3
	udpDownloadGoRetryGap = time.Second
	// udpDownloadStartTimeout is how long the client waits for the first data
	// datagram or an End after the first Go before giving up.
	udpDownloadStartTimeout = 3 * time.Second
	// udpDownloadIdleTimeout ends the receive loop once data has flowed but
	// nothing has arrived for this long: the stream (and any repeated End) is
	// gone, so the client falls back to its Done round trip.
	udpDownloadIdleTimeout = 2 * time.Second
	// udpDownloadReadSlice bounds a single blocking read so the loop wakes
	// often enough to notice the idle and absolute bounds and a cancellation.
	udpDownloadReadSlice = 250 * time.Millisecond
	// udpDownloadGrace is added to the granted duration for the absolute
	// bound on the leg, mirroring resultDeadline's grace on the upload.
	udpDownloadGrace = 15 * time.Second
)

// runUDPDownloadLeg runs the server->client leg of a UDP test on the same
// connected socket the upload used, right after the upload result has been
// assembled. It returns the Download object or the error that becomes the
// parent's DownloadError; the upload figures are never touched by a download
// failure. A leg whose context is already cancelled is skipped and reports
// the cause. progressCallback may be nil.
func (c *Client) runUDPDownloadLeg(ctx context.Context, conn *net.UDPConn, testReq *common.TestRequest, packetSize int, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}

	if effective, ok := common.UDPReceiveBufferBytes(conn); ok {
		if usable := effective / 2; usable < udpSocketBufferBytes {
			iqlog.Warnf("UDP download receive buffer is %d bytes, well below the %d requested: a high-rate download will report loss that is this host dropping packets in its socket queue, not the network. Raise it with: sysctl -w net.core.rmem_max=%d",
				usable, udpSocketBufferBytes, udpSocketBufferBytes)
		}
	}

	var nb [8]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return nil, fmt.Errorf("download: could not generate a nonce: %w", err)
	}
	nonce := binary.BigEndian.Uint64(nb[:])

	req := common.UDPDownloadRequest{
		BandwidthMbps:   uint32(testReq.Bandwidth),
		PayloadSize:     uint32(packetSize),
		DurationSeconds: uint32(testReq.DownloadDurationSeconds()),
		Nonce:           nonce,
	}
	challenge, err := requestUDPDownload(conn, req)
	if err != nil {
		return nil, err
	}

	if challenge.GrantedBandwidthMbps == 0 {
		return nil, errDownloadRefused
	}

	return c.receiveUDPDownload(ctx, conn, testReq, packetSize, nonce, challenge, progressCallback)
}

// requestUDPDownload sends M1 and returns the matching M2 challenge, retrying
// the request over the (lossy) path under test and draining strays within an
// attempt, exactly as exchangeUDPControl does for the upload result.
func requestUDPDownload(conn *net.UDPConn, req common.UDPDownloadRequest) (common.UDPDownloadChallenge, error) {
	reply, err := exchangeUDPBinary(conn, common.BuildUDPDownloadRequest(req), udpControlAttempts, udpControlTimeout, func(p []byte) bool {
		c, ok := common.ParseUDPDownloadChallenge(p)
		return ok && c.Nonce == req.Nonce
	})
	if err != nil {
		return common.UDPDownloadChallenge{}, fmt.Errorf("download request unanswered: %w", err)
	}
	c, _ := common.ParseUDPDownloadChallenge(reply)
	return c, nil
}

// exchangeUDPBinary sends packet once per attempt and waits for a datagram
// that accept matches, retrying on a fresh attempt when the packet or its
// reply is lost. Datagrams that do not match (late data, a stray control) are
// drained within the attempt without re-sending, so a handful of them cannot
// turn one exchange into a burst of requests. It returns a copy of the
// matching datagram.
func exchangeUDPBinary(conn *net.UDPConn, packet []byte, attempts int, timeout time.Duration, accept func(pkt []byte) bool) ([]byte, error) {
	buf := make([]byte, 65536)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if _, err := conn.Write(packet); err != nil {
			return nil, fmt.Errorf("failed to send: %w", err)
		}
		deadline := time.Now().Add(timeout)
		for {
			if err := conn.SetReadDeadline(deadline); err != nil {
				iqlog.Errorf("Error setting read deadline: %v", err)
			}
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				lastErr = err
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return nil, err
			}
			if accept(buf[:n]) {
				out := make([]byte, n)
				copy(out, buf[:n])
				return out, nil
			}

		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reply after %d attempts", attempts)
	}
	return nil, lastErr
}

// receiveUDPDownload echoes the token, receives the paced stream while
// keeping the server alive with keepalives, and assembles the Download
// result. The receive stats use common.UDPReceiveStats, so the download leg
// is judged by exactly the rules the server applies to the upload leg.
func (c *Client) receiveUDPDownload(ctx context.Context, conn *net.UDPConn, testReq *common.TestRequest, packetSize int, nonce uint64, challenge common.UDPDownloadChallenge, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	token := challenge.Token
	goPkt := common.BuildUDPDownloadGo(token, nonce)

	dlSeconds := int(challenge.GrantedDurationSeconds)
	if dlSeconds <= 0 {
		dlSeconds = testReq.DownloadDurationSeconds()
	}

	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	firstGo := time.Now()
	if _, err := conn.Write(goPkt); err != nil {
		return nil, fmt.Errorf("download: failed to send go: %w", err)
	}
	absolute := firstGo.Add(time.Duration(dlSeconds)*time.Second + udpDownloadGrace)

	var (
		mu      sync.Mutex
		recv    common.UDPReceiveStats
		started bool
	)

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ka := time.NewTicker(common.UDPDownloadKeepaliveInterval)
		defer ka.Stop()
		goRetry := time.NewTicker(udpDownloadGoRetryGap)
		defer goRetry.Stop()
		goSends := 1
		for {
			select {
			case <-done:
				return
			case <-ka.C:
				mu.Lock()
				received := uint32(recv.Packets)
				mu.Unlock()
				_, _ = conn.Write(common.BuildUDPDownloadKeepalive(received, token, nonce))
			case <-goRetry.C:
				mu.Lock()
				begun := started
				mu.Unlock()
				if !begun && goSends < udpDownloadGoRetries {
					_, _ = conn.Write(goPkt)
					goSends++
				}
			}
		}
	}()

	var (
		firstData    time.Time
		lastData     time.Time
		end          *common.UDPDownloadEnd
		sampler      = udpDownloadSampler{interval: effectiveMonitoringInterval(testReq)}
		lastProgress = firstGo
		buf          = make([]byte, 65536)
	)

	stopKeepalive := func() {
		close(done)
		wg.Wait()
	}

loop:
	for {
		now := time.Now()
		if ctx.Err() != nil {
			stopKeepalive()
			return nil, context.Cause(ctx)
		}
		if !started && now.Sub(firstGo) >= udpDownloadStartTimeout {
			stopKeepalive()
			return nil, errDownloadNotStarted
		}
		if !now.Before(absolute) {
			break loop
		}

		deadline := now.Add(udpDownloadReadSlice)
		if deadline.After(absolute) {
			deadline = absolute
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			iqlog.Errorf("Error setting read deadline: %v", err)
		}
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				stopKeepalive()
				return nil, context.Cause(ctx)
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if started && time.Since(lastData) >= udpDownloadIdleTimeout {
					break loop
				}
				continue
			}
			stopKeepalive()
			return nil, fmt.Errorf("download: read failed: %w", err)
		}
		if n < 8 {
			continue
		}
		now = time.Now()
		flags := binary.BigEndian.Uint32(buf[4:8])

		if flags&common.FlagUDPDownloadEnd != 0 {
			if e, ok := common.ParseUDPDownloadEnd(buf[:n]); ok && e.Token == token {
				end = &e
				break loop
			}
			continue
		}

		if flags&(common.FlagUDPDownloadAny|common.FlagUDPControl|common.FlagUDPMTUProbe) != 0 {
			continue
		}

		seq := binary.BigEndian.Uint32(buf[0:4])
		mu.Lock()
		if !recv.Started() {
			firstData = now
			sampler.start(now)
		}

		sampler.advance(now, recv.Bytes, recv.Packets)
		recv.Observe(seq, flags, buf[:n], now)
		started = true
		bytesNow := recv.Bytes
		packetsNow := recv.Packets
		highest := recv.HighestSeq
		mu.Unlock()
		lastData = now

		if progressCallback != nil && now.Sub(lastProgress) > 100*time.Millisecond {
			elapsed := now.Sub(firstGo).Seconds()
			progress := 0.0
			if dlSeconds > 0 {
				progress = elapsed / float64(dlSeconds) * 100
				if progress > 100 {
					progress = 100
				}
			}
			loss := 0.0
			if highest+1 > 0 {
				loss = 100 * (1 - float64(packetsNow)/float64(highest+1))
			}
			progressCallback(common.TestProgress{
				TestType:        testReq.TestType,
				TestSize:        testReq.Size,
				Direction:       common.DirectionDownload,
				Progress:        progress,
				ElapsedTime:     elapsed,
				CurrentRate:     common.BytesToMbps(bytesNow, elapsed),
				BytesReceived:   bytesNow,
				PacketsReceived: packetsNow,
				LossPct:         loss,
				Status:          "running",
			})
			lastProgress = now
		}
	}

	stopKeepalive()

	if end != nil && end.Status == common.UDPDownloadStatusRefusedBusy {
		return nil, errDownloadRefused
	}
	received := uint32(recv.Packets)
	switch {
	case end == nil:

		if reply, err := exchangeUDPBinary(conn, common.BuildUDPDownloadDone(received, token, nonce), udpControlAttempts, udpControlTimeout, func(p []byte) bool {
			e, ok := common.ParseUDPDownloadEnd(p)
			return ok && e.Token == token
		}); err == nil {
			if e, ok := common.ParseUDPDownloadEnd(reply); ok {
				end = &e
			}
		}

	default:

		_, _ = conn.Write(common.BuildUDPDownloadDone(received, token, nonce))
	}

	intervals := sampler.finish(lastData, recv.Bytes, recv.Packets)
	return assembleUDPDownload(testReq, packetSize, &recv, intervals, firstGo, firstData, lastData, end), nil
}

// udpDownloadSampler turns the client's received counters into the download
// leg's interval series. Intervals close at nominal boundaries counted from
// the first datagram, lazily, when the next datagram arrives (a gap in the
// stream therefore yields low or empty intervals instead of being folded
// into one long interval whose rate hides it), and the closing partial
// interval is kept when it spans at least half an interval, as the TCP and
// QUIC download samplers do, so a short leg still yields a sample.
type udpDownloadSampler struct {
	interval time.Duration
	last     time.Time // end of the last closed interval; zero until start
	bytes    int64     // counters at last
	packets  int64
	series   []common.IntervalMetric
}

// start anchors the series at the first datagram.
func (s *udpDownloadSampler) start(at time.Time) { s.last = at }

// advance closes every interval whose boundary lies at or before now, with
// bytes/packets being the counters as they stood before whatever arrived at
// now, so a datagram is attributed to the interval it falls in.
func (s *udpDownloadSampler) advance(now time.Time, bytes, packets int64) {
	if s.last.IsZero() || s.interval <= 0 {
		return
	}
	for next := s.last.Add(s.interval); !next.After(now); next = s.last.Add(s.interval) {
		s.close(next, bytes, packets)
	}
}

func (s *udpDownloadSampler) close(at time.Time, bytes, packets int64) {
	s.series = append(s.series, common.IntervalMetric{
		Timestamp:       at,
		Throughput:      common.BytesToMbps(bytes-s.bytes, at.Sub(s.last).Seconds()),
		BytesReceived:   bytes - s.bytes,
		PacketsReceived: packets - s.packets,
	})
	s.last, s.bytes, s.packets = at, bytes, packets
}

// finish closes the series at the last datagram with the final counters and
// returns it: nil when no datagram ever arrived.
func (s *udpDownloadSampler) finish(lastData time.Time, bytes, packets int64) []common.IntervalMetric {
	if s.last.IsZero() {
		return nil
	}
	s.advance(lastData, bytes, packets)
	if lastData.Sub(s.last) >= s.interval/2 {
		s.close(lastData, bytes, packets)
	}
	return s.series
}

// assembleUDPDownload builds the Download result from the client-side receive
// stats and the server's End record (or the highest-sequence fallback when
// the End was lost). A refused-busy End never reaches it: the receive loop
// turns that into errDownloadRefused before anything is assembled.
func assembleUDPDownload(testReq *common.TestRequest, packetSize int, recv *common.UDPReceiveStats, intervals []common.IntervalMetric, firstGo, firstData, lastData time.Time, end *common.UDPDownloadEnd) *common.TestResult {
	down := &common.TestResult{
		Type:        testReq.TestType,
		Size:        testReq.Size,
		Parallel:    testReq.Parallel,
		Direction:   common.DirectionDownload,
		RequestSize: int64(packetSize),
	}

	if end != nil && end.PacketsSent > recv.ExpectedSeq {
		recv.NeverArrived += int64(end.PacketsSent - recv.ExpectedSeq)
	}
	recv.Apply(down)
	down.IntervalMetrics = intervals

	if recv.Started() {
		down.StartTime = firstData
		down.EndTime = lastData
		down.Duration = lastData.Sub(firstData).Seconds()

		down.TimeToFirstByte = firstData.Sub(firstGo).Seconds() * 1000
	}

	switch {
	case end != nil:
		down.PacketsSent = int64(end.PacketsSent)
		down.BytesSent = int64(end.BytesSent)
		switch end.Status {
		case common.UDPDownloadStatusLivenessStopped:
			down.Aborted = "liveness-stopped"
		case common.UDPDownloadStatusCancelled:

			down.Aborted = "cancelled"
		}
		down.PacketLoss = recv.LossPct(end.PacketsSent)

	default:

		claimed := recv.HighestSeq + 1
		down.PacketsSent = int64(claimed)
		down.BytesSent = 0
		down.PacketLoss = recv.LossPct(claimed)
		iqlog.Warnf("UDP download: server end record lost; loss computed against the highest sequence seen")
	}

	mean := common.BytesToMbps(down.BytesReceived, down.Duration)
	down.MeanThroughput = mean
	switch {
	case len(intervals) > 0:
		minT, _, maxT, _, _, _ := common.CalculateIntervalStatistics(intervals)
		down.MinThroughput = minT
		down.MaxThroughput = maxT
		down.MedianThroughput = medianIntervalThroughput(intervals)

	default:
		down.MinThroughput = mean
		down.MedianThroughput = mean
		down.MaxThroughput = mean
	}
	return down
}

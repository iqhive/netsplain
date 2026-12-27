package client

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/iqhive/iqlog"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunQUICTest(params common.QUICTestParams) (*common.TestResult, error) {
	return c.RunQUICTestWithProgress(params, nil)
}

// RunQUICTestWithProgress measures QUIC throughput with optional progress updates.
func (c *Client) RunQUICTestWithProgress(params common.QUICTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithQUICParams(params)

	return c.runQUICTestWithRequest(testReq, progressCallback)
}

// TestRequest entry points
func (c *Client) RunQUICTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	return c.runQUICTestWithRequest(testReq, progressCallback)
}

func (c *Client) runQUICTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (result *common.TestResult, err error) {
	defer func() { c.noteCapturePressure(result, err) }()
	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	var lastErr error

	for _, addr := range addresses {
		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		result, err := c.runQUICTestSingleAddress(&addrTestReq, progressCallback)

		if err != nil {
			if c.baseContext().Err() != nil {
				return nil, fmt.Errorf("%v: %w", err, context.Cause(c.baseContext()))
			}
			lastErr = err
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error testing QUIC on address %s: %v", addr, err)
			}
			continue
		}

		switch {
		case combinedResult == nil:
			combinedResult = result

		default:
			if result.MeanThroughput > combinedResult.MeanThroughput {
				combinedResult = result
			}
		}
	}

	if combinedResult == nil {
		return nil, fmt.Errorf("failed to run QUIC test on any resolved address: %w", lastErr)
	}

	return combinedResult, nil
}

// quicAckTimeout bounds each wait for the server's per-message ack and for
// the final result, and the download leg's grace beyond its requested length.
const quicAckTimeout = 15 * time.Second

// quicTLSConfig returns the TLS configuration for QUIC connections. Skip
// verification by default (test servers use self-signed certificates), but
// honor the tlsVerifyCert setting instead of hardcoding the skip.
func (c *Client) quicTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: !c.tlsVerifyCert, //nolint:gosec // configurable; self-signed test servers are the default workflow
		NextProtos:         []string{"netsplain-quic"},
	}
}

// dialQUIC is quic.DialAddr with buffers that suit a throughput test. FreeBSD
// refuses the 7 MB that quic-go asks for, and the socket it opens would keep
// receiving into 42 KB.
func (c *Client) dialQUIC(ctx context.Context, serverAddr string) (*quic.Conn, error) {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, err
	}
	remote, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	_ = common.SetUDPBuffers(udpConn)

	tlsConf := c.quicTLSConfig()
	tlsConf.ServerName = host
	session, err := quic.Dial(ctx, udpConn, remote, tlsConf, nil)
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}
	context.AfterFunc(session.Context(), func() { _ = udpConn.Close() })
	return session, nil
}

// quicStream is the part of a QUIC stream the framed throughput protocol
// uses. quic-go's *quic.Stream and mp-quic-go's *Stream both satisfy it
// (their StreamID types differ, so it is left out), so the standard QUIC
// test and the MP-QUIC test share runQUICThroughput.
type quicStream interface {
	io.Reader
	io.Writer
	io.Closer
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// quicRun describes one framed throughput session for runQUICThroughput:
// the test it is labelled as, the QUIC library it runs on, and optional
// per-leg hooks for transport-specific statistics.
type quicRun struct {
	// testType labels the init line, the progress reports and both legs'
	// results (common.QUICTest or common.MPQUICTest).
	testType common.TestType
	// module is the QUIC library's module path (common.QUICGoModule or
	// common.MPQUICGoModule), for congestion-control reporting.
	module string
	// legStarted is called when a leg's measurement window opens (upload:
	// right after the server's ready ack; download: when the leg begins);
	// legEnding once the client has finished its own side of the leg
	// (upload: end marker written; download: its result frame written),
	// before it waits for the server's result frame, which the server
	// writes right after cutting its own counters; legDone once the leg's
	// result is complete, before it is returned, so it may add fields such
	// as TestResult.MPQUIC. All may be nil and are not called for a leg
	// that failed.
	legStarted func(dir common.Direction)
	legEnding  func(dir common.Direction)
	legDone    func(dir common.Direction, r *common.TestResult)
	// pathTag is the MP-QUIC connection's path-tag token, sent in the init
	// line ("path-tag") so the server can tie the tags to the connection
	// (pkg/mpquic/pathtag.go); empty for the standard QUIC test. Servers
	// that predate it ignore the field.
	pathTag string
}

func (r quicRun) started(dir common.Direction) {
	if r.legStarted != nil {
		r.legStarted(dir)
	}
}

func (r quicRun) ending(dir common.Direction) {
	if r.legEnding != nil {
		r.legEnding(dir)
	}
}

func (r quicRun) done(dir common.Direction, res *common.TestResult) {
	if r.legDone != nil {
		r.legDone(dir, res)
	}
}

// standardQUICRun is the standard QUIC test: quic-go, no hooks.
var standardQUICRun = quicRun{testType: common.QUICTest, module: common.QUICGoModule}

// quicTestPayload returns the random payload a QUIC or MP-QUIC test cycles
// through for testReq's size, sized from the MTU less the IP/UDP/QUIC
// overhead of the server address's family.
func quicTestPayload(testReq *common.TestRequest) ([]byte, error) {
	QUICOverhead := 44

	if isIPv6Host(stripBrackets(testReq.ServerAddr)) {
		QUICOverhead = 64
	}

	var dataSize int

	mtu := testReq.MTU
	if mtu == 0 {
		mtu = 1500
	}
	if mtu <= QUICOverhead {
		return nil, fmt.Errorf("MTU %d is too small for a QUIC payload (need more than %d)", mtu, QUICOverhead)
	}
	switch testReq.Size {
	case common.SmallTest:
		dataSize = mtu - QUICOverhead
	case common.MediumTest:
		dataSize = (mtu - QUICOverhead) * 44
	case common.LargeTest:
		dataSize = (mtu - QUICOverhead) * 1440
	default:
		return nil, fmt.Errorf("invalid test size: %s", testReq.Size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		return nil, fmt.Errorf("failed to generate random test data: %w", err)
	}
	return data, nil
}

func (c *Client) runQUICTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	serverAddr := joinHostPort(testReq.ServerAddr, testReq.ServerQUICPort)
	data, err := quicTestPayload(testReq)
	if err != nil {
		return nil, err
	}

	session, err := c.dialQUIC(c.baseContext(), serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to establish QUIC session to %s (check that the server is running and UDP port %d is allowed through the firewall): %w", serverAddr, testReq.ServerQUICPort, err)
	}
	defer func() {
		if err := session.CloseWithError(0, "test complete"); err != nil {
			iqlog.Errorf("Error closing QUIC session: %v", err)
		}
	}()

	stopCancellation := context.AfterFunc(c.baseContext(), func() {
		_ = session.CloseWithError(0, "test cancelled")
	})
	defer stopCancellation()

	iqlog.Debugf("QUIC: Connected to %s", serverAddr)

	stream, err := session.OpenStreamSync(c.baseContext())
	if err != nil {
		return nil, fmt.Errorf("failed to open QUIC stream: %w", err)
	}
	defer stream.Close()

	return c.runQUICThroughput(stream, data, testReq, progressCallback, standardQUICRun)
}

// runQUICThroughput runs the framed throughput protocol (common.
// QUICProtoVersion) over an open stream of either QUIC library: the init
// line, the upload leg with per-frame acks, and unless testReq.OneWay the
// download leg on the same stream. data is the payload cycled through
// (quicTestPayload). The caller owns the connection: it closes it, and
// closes it on cancellation to unblock this function.
func (c *Client) runQUICThroughput(stream quicStream, data []byte, testReq *common.TestRequest, progressCallback common.ProgressCallback, run quicRun) (*common.TestResult, error) {
	dataSize := len(data)

	testParams := struct {
		Type             common.TestType `json:"type"`
		Size             common.TestSize `json:"size"`
		Duration         int             `json:"duration"`
		Proto            int             `json:"proto"`
		Mode             string          `json:"mode,omitempty"`
		DownloadDuration int             `json:"download-duration,omitempty"`
		PathTag          string          `json:"path-tag,omitempty"`
	}{
		Type:     run.testType,
		Size:     testReq.Size,
		Duration: testReq.Duration,
		Proto:    common.QUICProtoVersion,
		PathTag:  run.pathTag,
	}
	if !testReq.OneWay {
		testParams.Mode = common.TCPBidirMode
		testParams.DownloadDuration = testReq.DownloadDurationSeconds()
	}

	if err := json.NewEncoder(stream).Encode(testParams); err != nil {
		return nil, fmt.Errorf("failed to send test parameters: %w", err)
	}

	var ack map[string]string
	_ = stream.SetReadDeadline(time.Now().Add(quicAckTimeout))
	ackDecoder := json.NewDecoder(stream)
	if err := ackDecoder.Decode(&ack); err != nil {
		return nil, fmt.Errorf("failed to receive server acknowledgment: %w", err)
	}

	if ack["status"] != "ready" {
		return nil, fmt.Errorf("server not ready: %s", ack["status"])
	}

	startTime := time.Now()
	sendDuration := time.Duration(testReq.Duration) * time.Second
	run.started(common.DirectionUpload)

	// State shared between the sender, the ack reader and the sampler.
	var mu sync.Mutex
	bytesSent := int64(0)
	latencies := make([]float64, 0, 1024)
	var intervalMetrics []common.IntervalMetric

	monitoringInterval := effectiveMonitoringInterval(testReq)
	intervalDone := make(chan bool)
	var intervalDoneOnce sync.Once
	stopInterval := func() { intervalDoneOnce.Do(func() { close(intervalDone) }) }
	defer stopInterval()

	go func() {
		intervalTicker := time.NewTicker(monitoringInterval)
		defer intervalTicker.Stop()
		lastIntervalTime := startTime
		var lastIntervalBytes int64
		lastLatencyIdx := 0

		for {
			select {
			case <-intervalDone:
				return
			case <-intervalTicker.C:
				mu.Lock()
				now := time.Now()
				intervalDuration := now.Sub(lastIntervalTime).Seconds()
				if intervalDuration > 0 {
					intervalBytes := bytesSent - lastIntervalBytes
					var intervalLatency, intervalJitter float64

					if newLatencies := latencies[lastLatencyIdx:]; len(newLatencies) > 0 {
						var sum float64
						for _, lat := range newLatencies {
							sum += lat
						}
						intervalLatency = sum / float64(len(newLatencies))
						if len(newLatencies) >= 2 {
							_, intervalJitter, _, _, _, _ = common.CalculateJitterStatistics(newLatencies)
						}
					}
					intervalMetrics = append(intervalMetrics, common.IntervalMetric{
						Timestamp:  now,
						Throughput: common.BytesToMbps(intervalBytes, intervalDuration),
						Latency:    intervalLatency,
						Jitter:     intervalJitter,
						BytesSent:  intervalBytes,
					})
					lastIntervalTime = now
					lastIntervalBytes = bytesSent
					lastLatencyIdx = len(latencies)
				}
				mu.Unlock()
			}
		}
	}()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    run.testType,
			TestSize:    testReq.Size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	ackReader := bufio.NewReader(io.MultiReader(ackDecoder.Buffered(), stream))
	_ = stream.SetReadDeadline(startTime.Add(sendDuration + quicAckTimeout))
	resultCh := make(chan *common.TestResult, 1)
	readErrCh := make(chan error, 1)
	go func() {
		if err := common.SkipJSONLineTail(ackReader); err != nil {
			readErrCh <- err
			return
		}
		hdr := make([]byte, common.QUICAckLen)
		for {
			if _, err := io.ReadFull(ackReader, hdr); err != nil {
				readErrCh <- err
				return
			}
			first := binary.BigEndian.Uint64(hdr[0:8])
			second := binary.BigEndian.Uint64(hdr[8:16])
			if first == common.QUICResultMarker {
				if second > common.MaxQUICResultBytes {
					readErrCh <- fmt.Errorf("result frame of %d bytes exceeds the limit", second)
					return
				}
				body := make([]byte, second)
				if _, err := io.ReadFull(ackReader, body); err != nil {
					readErrCh <- err
					return
				}
				var result common.TestResult
				if err := json.Unmarshal(body, &result); err != nil {
					readErrCh <- fmt.Errorf("malformed result: %w", err)
					return
				}
				resultCh <- &result
				return
			}
			rtt := float64(time.Now().UnixNano()-int64(second)) / float64(time.Millisecond)
			mu.Lock()
			latencies = append(latencies, rtt)
			mu.Unlock()
		}
	}()

	chunkSize := len(data)
	if chunkSize > common.QUICMaxFrameChunk {
		chunkSize = common.QUICMaxFrameChunk
	}
	frame := make([]byte, common.QUICFrameHeaderLen+chunkSize)
	binary.BigEndian.PutUint32(frame[4:8], 0)

	ctx, cancel := context.WithDeadline(c.baseContext(), startTime.Add(sendDuration))
	defer cancel()
	lastProgressUpdate := startTime

	offset := 0
	for ctx.Err() == nil {
		piece := data[offset:]
		if len(piece) > chunkSize {
			piece = piece[:chunkSize]
		}
		binary.BigEndian.PutUint32(frame[0:4], uint32(len(piece)))
		binary.BigEndian.PutUint64(frame[8:16], uint64(time.Now().UnixNano()))
		copy(frame[common.QUICFrameHeaderLen:], piece)
		wireFrame := frame[:common.QUICFrameHeaderLen+len(piece)]

		_ = stream.SetWriteDeadline(time.Now().Add(quicAckTimeout))
		if _, err := stream.Write(wireFrame); err != nil {
			return nil, fmt.Errorf("failed to send data: %w (a server older than this client does not speak the framed QUIC protocol)", err)
		}
		mu.Lock()
		bytesSent += int64(len(piece))
		sentSoFar := bytesSent
		mu.Unlock()

		offset += len(piece)
		if offset >= len(data) {
			offset = 0
		}

		select {
		case err := <-readErrCh:
			return nil, fmt.Errorf("failed to receive ack: %w", err)
		default:
		}

		if progressCallback != nil && time.Since(lastProgressUpdate) > 100*time.Millisecond {
			elapsed := time.Since(startTime).Seconds()
			progress := 0.0
			if testReq.Duration > 0 {
				progress = math.Min(100, elapsed/float64(testReq.Duration)*100)
			}
			progressCallback(common.TestProgress{
				TestType:    run.testType,
				TestSize:    testReq.Size,
				Progress:    progress,
				ElapsedTime: elapsed,
				CurrentRate: common.BytesToMbps(sentSoFar, elapsed),
				BytesSent:   sentSoFar,
				Status:      "running",
			})
			lastProgressUpdate = time.Now()
		}
	}

	sendEnd := time.Now()
	stopInterval()

	mu.Lock()
	sentBytes := bytesSent
	metricsSnapshot := append([]common.IntervalMetric(nil), intervalMetrics...)
	mu.Unlock()

	iqlog.Debugf("QUIC: Test completed, sent %d bytes", sentBytes)

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    run.testType,
			TestSize:    testReq.Size,
			Progress:    100.0,
			ElapsedTime: sendEnd.Sub(startTime).Seconds(),
			BytesSent:   sentBytes,
			Status:      "finishing",
		})
	}

	endFrame := make([]byte, common.QUICFrameHeaderLen)
	binary.BigEndian.PutUint32(endFrame[4:8], common.QUICFrameFlagEnd)
	binary.BigEndian.PutUint64(endFrame[8:16], uint64(time.Now().UnixNano()))
	_ = stream.SetWriteDeadline(time.Now().Add(quicAckTimeout))
	if _, err := stream.Write(endFrame); err != nil {
		return nil, fmt.Errorf("failed to send end marker: %w", err)
	}
	run.ending(common.DirectionUpload)

	var result *common.TestResult
	select {
	case result = <-resultCh:
	case err := <-readErrCh:
		return nil, fmt.Errorf("failed to receive test result: %w", err)
	case <-time.After(quicAckTimeout):
		return nil, fmt.Errorf("timed out waiting for the test result")
	}

	serverBytes, serverDuration := result.BytesReceived, result.Duration
	mu.Lock()
	latenciesSnapshot := append([]float64(nil), latencies...)
	mu.Unlock()

	result.Type = run.testType
	result.Size = testReq.Size
	result.BytesSent = sentBytes
	result.RequestSize = int64(dataSize)
	result.StartTime = startTime
	result.EndTime = sendEnd
	result.Duration = sendEnd.Sub(startTime).Seconds()
	result.IntervalMetrics = metricsSnapshot

	mean := common.BytesToMbps(sentBytes, result.Duration)
	if serverBytes > 0 && serverDuration > 0 {
		mean = common.BytesToMbps(serverBytes, serverDuration)
	}
	result.MeanThroughput = mean
	switch {
	case len(metricsSnapshot) > 0:
		minThroughput, _, maxThroughput, _, _, _ := common.CalculateIntervalStatistics(metricsSnapshot)
		result.MinThroughput = minThroughput
		result.MaxThroughput = maxThroughput

		result.MedianThroughput = medianIntervalThroughput(metricsSnapshot)

	default:
		result.MinThroughput = mean
		result.MedianThroughput = mean
		result.MaxThroughput = mean
	}

	if len(latenciesSnapshot) > 0 {
		result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(latenciesSnapshot)
	}
	if len(latenciesSnapshot) >= 2 {
		result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(latenciesSnapshot)
	}

	result.Direction = common.DirectionUpload

	result.CongestionControl = quicUploadCongestion(run.module)
	run.done(common.DirectionUpload, result)
	if !testReq.OneWay {
		downloadCtx, downloadCancel := context.WithCancel(c.baseContext())
		down, derr := runQUICDownloadLeg(downloadCtx, stream, ackReader, testReq, progressCallback, run)
		downloadCancel()
		switch {
		case derr != nil:
			result.DownloadError = derr.Error()

		default:
			result.Download = down
		}
	}

	return result, nil
}

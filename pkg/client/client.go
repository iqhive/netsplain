package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iqhive/iqlog"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/libp2p/go-netroute"
)

// Client holds the configuration and state for measurement requests.
type Client struct {
	serverAddr       string
	serverTCPPort    int
	serverTLSPort    int
	serverUDPPort    int
	serverQUICPort   int
	dnsServerIP      string
	dnsServerPort    int
	verbose          bool
	useTLS           bool
	useIPv6          bool
	tlsVerifyCert    bool
	tlsSessionResume bool
	config           interface{} // Will hold config with MonitoringInterval() method
	pcapCapture      *pcap.LiveCapture
	lastPCAPRing     *pcap.RingSummary

	// ctx is attached via SetContext (the API sets it from the HTTP
	// request's context) so a caller that goes away stops the test instead
	// of it running to completion against nobody. It is read-only once a
	// test has started: SetContext must be called before running one.
	ctx context.Context

	detectedTFOMu      sync.Mutex
	detectedTFOEnabled bool

	// foProbes caches the startup TCP Fast Open probe per server address
	// (fastopen_probe.go); inv records which investigations already ran
	// for which address, so each runs at most once per Client
	// (investigate.go).
	foProbes fastOpenProbeCache
	inv      investigationState
}

// NewClient constructs a client for the configured measurement endpoint.
func NewClient(serverAddr string, serverTCPPort int, serverTLSPort int, serverUDPPort int, serverQUICPort int, dnsServerPort int, dnsServerIP string, verbose bool, useTLS bool, useIPv6 bool, tlsVerifyCert bool, tlsSessionResume bool, config interface{}) *Client {
	return &Client{
		serverAddr:       serverAddr,
		serverTCPPort:    serverTCPPort,
		serverTLSPort:    serverTLSPort,
		serverUDPPort:    serverUDPPort,
		serverQUICPort:   serverQUICPort,
		dnsServerIP:      dnsServerIP,
		dnsServerPort:    dnsServerPort,
		verbose:          verbose,
		useTLS:           useTLS,
		useIPv6:          useIPv6,
		tlsVerifyCert:    tlsVerifyCert,
		tlsSessionResume: tlsSessionResume,
		config:           config,
	}
}

// SetContext attaches ctx to the client so its tests observe the caller's
// cancellation: when ctx is done, every context.WithTimeout/WithDeadline a
// running test derives from it is done too, its select loop takes the same
// path it takes when the test's own duration elapses, and dials made with
// it abort immediately. Without this, a test started by an HTTP handler
// kept running (and consuming the target link) for its full requested
// duration even after the caller disconnected, timed out, or was
// cancelled, and revoking the caller's API key did not stop it either. It
// must be called before starting a test; the default is
// c.baseContext(), i.e. unaffected by anything.
func (c *Client) SetContext(ctx context.Context) {
	c.ctx = ctx
}

// baseContext returns the context a test should derive its own timeouts
// and dials from: the one attached via SetContext, or c.baseContext()
// when none was set.
func (c *Client) baseContext() context.Context {
	if c.ctx != nil {
		return c.ctx
	}
	return context.Background()
}

// SetTLSPort sets the TLS port for the client
func (c *Client) SetTLSPort(port int) {
	c.serverTLSPort = port
}

// resolveAddresses resolves a hostname to both IPv4 and IPv6 addresses if possible
func (c *Client) resolveAddresses(host string) ([]string, error) {
	if _, err := netip.ParseAddr(host); err == nil {
		return []string{host}, nil
	}

	if !c.useIPv6 {
		return []string{host}, nil
	}

	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve hostname %s: %w", host, err)
	}

	// Separate IPv4 and IPv6 addresses
	var ipv4Addrs, ipv6Addrs []string
	for _, addr := range addrs {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		switch {
		case ip.Unmap().Is4():
			ipv4Addrs = append(ipv4Addrs, addr)

		default:
			ipv6Addrs = append(ipv6Addrs, addr)
		}
	}

	all := append(ipv4Addrs, ipv6Addrs...)
	if len(all) == 0 {
		return nil, fmt.Errorf("hostname %s resolved to no usable addresses", host)
	}
	return all, nil
}

// RunTCPTest measures TCP transfer performance for the requested test settings.
func (c *Client) RunTCPTest(params common.TCPTestParams) (*common.TestResult, error) {
	return c.RunTCPTestWithProgress(params, nil, nil)
}

// RunTCPTestWithProgress measures TCP throughput. Pass a nil progress callback for a result without progress updates.
func (c *Client) RunTCPTestWithProgress(params common.TCPTestParams, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithTCPParams(params)

	return c.runTCPTestWithRequest(testReq, progressCallback, plateauCallback)
}

func (c *Client) runTCPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (result *common.TestResult, err error) {
	defer func() { c.noteCapturePressure(result, err) }()
	ctx, cancel := context.WithTimeout(c.baseContext(), 5*time.Second)
	defer cancel()
	if testReq.UseFastOpen {
		if !c.detectAndCacheTFO(ctx, testReq) {
			testReq.UseFastOpen = false
			testReq.NoFastOpen = true
		}
	}

	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	var lastErr error

	for _, addr := range addresses {
		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		if !addrTestReq.UseFastOpen && c.fastOpenDialEnabled(&addrTestReq) {
			probeCtx, probeCancel := context.WithTimeout(c.baseContext(), fastOpenProbeTimeout)
			c.probeFastOpen(probeCtx, addr, addrTestReq.ServerTCPPort)
			probeCancel()
		}

		var result *common.TestResult
		var err error

		switch {
		case addrTestReq.UseFastOpen:
			switch {
			case addrTestReq.UseTLS:
				result, err = c.runTLSFastOpenTestSingleAddress(&addrTestReq, progressCallback)

			default:
				result, err = c.runTCPFastOpenTestSingleAddress(&addrTestReq, progressCallback)
			}

		default:
			minAuto := addrTestReq.MinAutoRunSeconds
			maxPlateau := addrTestReq.MaxTimeToPlateauSeconds
			afterPlateau := addrTestReq.RunAfterPlateauSeconds
			addrTestReq.MinAutoRunSeconds = minAuto
			addrTestReq.MaxTimeToPlateauSeconds = maxPlateau
			addrTestReq.RunAfterPlateauSeconds = afterPlateau
			result, err = c.runTCPTestSingleAddress(&addrTestReq, progressCallback, plateauCallback)
		}

		if err != nil {
			if ctx := c.baseContext(); ctx.Err() != nil {
				return nil, fmt.Errorf("%v: %w", err, context.Cause(ctx))
			}
			lastErr = err
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error testing address %s: %v", addr, err)
			}
			continue
		}

		switch {
		case combinedResult == nil:
			combinedResult = result

		default:
			// Keep the higher-throughput result when both address families succeed.
			if result.MeanThroughput > combinedResult.MeanThroughput {
				combinedResult = result
			}
		}
	}

	if combinedResult == nil {
		return nil, fmt.Errorf("failed to run TCP test on any resolved address: %w", lastErr)
	}

	return combinedResult, nil
}

func (c *Client) runTCPTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	if testReq.Parallel < 1 {
		testReq.Parallel = 1
	}
	if testReq.Parallel > maxParallel {
		return nil, fmt.Errorf("parallel must not exceed %d", maxParallel)
	}
	if testReq.Duration < 1 {
		return nil, fmt.Errorf("duration must be at least 1 second (got %d)", testReq.Duration)
	}

	var wg sync.WaitGroup
	results := make(chan tcpStreamResult, testReq.Parallel)
	errs := make(chan error, testReq.Parallel)

	stats := &tcpRunStats{}

	var dataSize int
	switch testReq.Size {
	case common.SmallTest:
		dataSize = 1 * 1024
	case common.MediumTest:
		dataSize = 64 * 1024
	case common.LargeTest:
		dataSize = (10 * 1024 * 1024)
	default:
		return nil, fmt.Errorf("invalid test size: %s", testReq.Size)
	}

	if testReq.PayloadSize > 0 {
		dataSize = testReq.PayloadSize
	}
	if dataSize > maxTCPPayloadSize {
		return nil, fmt.Errorf("payload size %d exceeds the %d-byte limit", dataSize, maxTCPPayloadSize)
	}

	if testReq.MTU > 40 && dataSize > testReq.MTU {
		dataSize = (dataSize / (testReq.MTU - 40)) * (testReq.MTU - 40)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		iqlog.Errorf("Error generating random data: %v", err)
	}

	abortCtx, abort := context.WithCancelCause(c.baseContext())
	defer abort(nil)
	// No deadline: each stream times its upload from its own ready ack, so
	// what it took to connect does not come out of the test. An auto-mode
	// plateau cancels it early.
	ctx, cancel := context.WithCancel(abortCtx)
	defer cancel()

	downloadCtx, downloadAbort := context.WithCancelCause(abortCtx)
	defer downloadAbort(nil)

	samplerCfg := samplerConfig{
		interval:         effectiveMonitoringInterval(testReq),
		auto:             testReq.TestMode == "auto",
		autoShort:        testReq.AutoShortTermSeconds,
		autoLong:         testReq.AutoLongTermSeconds,
		minAutoRun:       testReq.MinAutoRunSeconds,
		maxTimeToPlateau: testReq.MaxTimeToPlateauSeconds,
		onPlateau: func(elapsed, rate float64, intervals []common.IntervalMetric) {
			if plateauCallback != nil {
				plateauCallback(common.PlateauInfo{
					TestType:    common.TCPTest,
					TestSize:    testReq.Size,
					ElapsedTime: elapsed,
					CurrentRate: rate,
					Intervals:   intervals,
				})
			}

			go func() {
				time.Sleep(time.Duration(testReq.RunAfterPlateauSeconds) * time.Second)
				cancel()
			}()
		},
	}
	var uploadIntervals, downloadIntervals []common.IntervalMetric
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		uploadIntervals = runRateSampler(ctx, stats, common.DirectionUpload, samplerCfg)
		if !testReq.OneWay {
			downloadIntervals = runRateSampler(downloadCtx, stats, common.DirectionDownload, samplerConfig{interval: samplerCfg.interval})
		}
	}()

	prog := startTCPProgress(progressCallback, stats, testReq.TestType, testReq)
	defer prog.stop()

	for i := 0; i < testReq.Parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			res, err := c.runSingleTCPTestWithIntervals(ctx, downloadCtx, connID, testReq, data, stats, prog)
			if err != nil {
				prog.streamFailed()
				abort(errSiblingStreamFailed)
				errs <- err
				return
			}
			if res.DownloadErr != nil {
				downloadAbort(errSiblingDownloadFailed)
			}
			results <- res
		}(i)
	}

	wg.Wait()
	close(results)
	close(errs)

	downloadAbort(nil)
	cancel()
	<-samplerDone

	if len(errs) > 0 {
		// Report the stream's own failure rather than the abort it caused
		// in its siblings.
		var first error
		for err := range errs {
			if !errors.Is(err, errSiblingStreamFailed) {
				return nil, err
			}
			if first == nil {
				first = err
			}
		}
		return nil, first
	}

	prog.finish()

	streams := make([]tcpStreamResult, 0, testReq.Parallel)
	uploads := make([]common.TestResult, 0, testReq.Parallel)
	for res := range results {
		streams = append(streams, res)
		uploads = append(uploads, res.Upload)
	}
	total := aggregateTCPStreams(uploads, uploadIntervals, common.DirectionUpload, common.TCPTest, testReq.Size, testReq.Parallel, int64(dataSize))

	applyFastOpenAggregate(&total, uploads)
	attachTCPDownload(&total, streams, downloadIntervals, common.TCPTest, testReq.Size, testReq.Parallel)
	return &total, nil
}

// runTCPFastOpenTestSingleAddress runs testReq.Parallel Fast Open streams
// against one address. progressCallback may be nil (RunTCPFastOpenMTUTest
// passes nil); otherwise the run reports like the plain path, labelled
// TCPFastOpenTest, which is the type its result carries.
func (c *Client) runTCPFastOpenTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if testReq.Parallel < 1 {
		testReq.Parallel = 1
	}
	if testReq.Parallel > maxParallel {
		return nil, fmt.Errorf("parallel must not exceed %d", maxParallel)
	}

	var wg sync.WaitGroup
	results := make(chan tcpStreamResult, testReq.Parallel)
	errors := make(chan error, testReq.Parallel)

	dataSize, err := fastOpenPayloadSize(testReq)
	if err != nil {
		return nil, err
	}
	if dataSize > maxTCPPayloadSize {
		return nil, fmt.Errorf("payload size %d exceeds the %d-byte limit", dataSize, maxTCPPayloadSize)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		iqlog.Errorf("Error generating random data: %v", err)
	}

	stats := &tcpRunStats{}
	prog := startTCPProgress(progressCallback, stats, common.TCPFastOpenTest, testReq)
	defer prog.stop()

	for i := 0; i < testReq.Parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTCPFastOpenTest(connID, testReq, data, stats, prog)
			if err != nil {
				prog.streamFailed()
				errors <- err
				return
			}
			results <- result
		}(i)
	}

	wg.Wait()
	close(results)
	close(errors)

	if len(errors) > 0 {
		return nil, <-errors
	}
	prog.finish()

	streams := make([]tcpStreamResult, 0, testReq.Parallel)
	uploads := make([]common.TestResult, 0, testReq.Parallel)
	for res := range results {
		streams = append(streams, res)
		uploads = append(uploads, res.Upload)
	}

	totalResult := aggregateTCPStreams(uploads, nil, common.DirectionUpload, common.TCPFastOpenTest, testReq.Size, testReq.Parallel, int64(dataSize))
	applyFastOpenAggregate(&totalResult, uploads)
	attachTCPDownload(&totalResult, streams, nil, common.TCPFastOpenTest, testReq.Size, testReq.Parallel)
	totalResult.MTUHint = testReq.MTUHint
	if testReq.MTU > 0 {
		totalResult.MTUHint = testReq.MTU
	}

	return &totalResult, nil
}

// RunTCPFastOpenMTUTest runs once per resolved address and reports the
// kernel's connection path MTU in the result's MTU field.
func (c *Client) RunTCPFastOpenMTUTest(params common.TCPTestParams) (*common.TestResult, error) {
	ctx, cancel := context.WithTimeout(c.baseContext(), 5*time.Second)
	defer cancel()
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithTCPParams(params)
	testReq.UseFastOpen = true
	if !c.detectAndCacheTFO(ctx, testReq) {
		return nil, fmt.Errorf("TCP Fast Open not available or disabled")
	}

	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var bestResult *common.TestResult
	var lastErr error

	for _, addr := range addresses {
		addrReq := common.ConfigToTestRequest(
			addr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
			c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
		).WithTCPParams(params)
		addrReq.UseFastOpen = true

		var result *common.TestResult
		switch {
		case c.useTLS:
			result, err = c.runTLSFastOpenTestSingleAddress(addrReq, nil)

		default:
			result, err = c.runTCPFastOpenTestSingleAddress(addrReq, nil)
		}
		if err != nil {
			lastErr = err
			iqlog.Debugf("TCP Fast Open test failed on %s: %v", addr, err)
			continue
		}
		if result.MTU == 0 {
			result.MTU = addrReq.MTUHint
		}
		iqlog.Debugf("TCP Fast Open on %s: successful=%v path MTU=%d (TTFB: %.2fms, Throughput: %.2f Mbps)",
			addr, result.FastOpenSuccessful, result.MTU, result.TimeToFirstByte, result.MeanThroughput)

		if bestResult == nil || (result.FastOpenSuccessful && !bestResult.FastOpenSuccessful) {
			bestResult = result
		}
	}

	if bestResult == nil {
		if lastErr != nil {
			return nil, fmt.Errorf("TCP Fast Open test failed: %w", lastErr)
		}
		return nil, fmt.Errorf("TCP Fast Open test failed on every address")
	}

	return bestResult, nil
}

// runTLSFastOpenTestSingleAddress is runTCPFastOpenTestSingleAddress over
// TLS; its progress reports are labelled TLSFastOpenTest.
func (c *Client) runTLSFastOpenTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if testReq.Parallel < 1 {
		testReq.Parallel = 1
	}
	if testReq.Parallel > maxParallel {
		return nil, fmt.Errorf("parallel must not exceed %d", maxParallel)
	}

	var wg sync.WaitGroup
	results := make(chan tcpStreamResult, testReq.Parallel)
	errors := make(chan error, testReq.Parallel)

	dataSize, err := fastOpenPayloadSize(testReq)
	if err != nil {
		return nil, err
	}
	if dataSize > maxTCPPayloadSize {
		return nil, fmt.Errorf("payload size %d exceeds the %d-byte limit", dataSize, maxTCPPayloadSize)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		iqlog.Errorf("Error generating random data: %v", err)
	}

	stats := &tcpRunStats{}
	prog := startTCPProgress(progressCallback, stats, common.TLSFastOpenTest, testReq)
	defer prog.stop()

	for i := 0; i < testReq.Parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTLSFastOpenTest(connID, testReq, data, stats, prog)
			if err != nil {
				prog.streamFailed()
				errors <- err
				return
			}
			results <- result
		}(i)
	}

	wg.Wait()
	close(results)
	close(errors)

	if len(errors) > 0 {
		return nil, <-errors
	}
	prog.finish()

	streams := make([]tcpStreamResult, 0, testReq.Parallel)
	uploads := make([]common.TestResult, 0, testReq.Parallel)
	for res := range results {
		streams = append(streams, res)
		uploads = append(uploads, res.Upload)
	}

	totalResult := aggregateTCPStreams(uploads, nil, common.DirectionUpload, common.TLSFastOpenTest, testReq.Size, testReq.Parallel, int64(dataSize))
	applyFastOpenAggregate(&totalResult, uploads)
	attachTCPDownload(&totalResult, streams, nil, common.TLSFastOpenTest, testReq.Size, testReq.Parallel)
	totalResult.MTUHint = testReq.MTUHint

	return &totalResult, nil
}

// runSingleTCPFastOpenTest runs one stream of a Fast Open run. stats are the
// run's shared counters and prog its reporter (nil when nobody listens),
// told when this stream's upload has completed.
func (c *Client) runSingleTCPFastOpenTest(connID int, testReq *common.TestRequest, data []byte, stats *tcpRunStats, prog *tcpProgress) (tcpStreamResult, error) {
	serverAddr := joinHostPort(testReq.ServerAddr, testReq.ServerTCPPort)

	conn, dial, err := c.dialTCPTestConn(c.baseContext(), testReq, false, true)
	connectTime := time.Since(dial.Start)

	if err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()
	defer closeOnCancel(c.baseContext(), conn)()

	fastOpenSuccessful := false

	iqlog.Debugf("Connection %d: Connected to %s (Connect Time: %v)",
		connID, serverAddr, connectTime)

	if testReq.BufferSize > 0 {
		bufSizeBytes := testReq.BufferSize * 1024
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			if err := tcpConn.SetWriteBuffer(bufSizeBytes); err != nil {
				iqlog.Warnf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
			}
		}
	}

	testParams := struct {
		Type             common.TestType `json:"type"`
		Size             common.TestSize `json:"size"`
		Parallel         int             `json:"parallel"`
		Duration         int             `json:"duration"`
		Buffer           int             `json:"buffer-size"`
		UseFastOpen      bool            `json:"use-fast-open"`
		MTUHint          int             `json:"mtu-hint"`
		Mode             string          `json:"mode,omitempty"`
		DownloadDuration int             `json:"download-duration,omitempty"`
	}{
		Type:        testReq.TestType,
		Size:        testReq.Size,
		Parallel:    testReq.Parallel,
		Duration:    testReq.Duration,
		Buffer:      testReq.BufferSize,
		UseFastOpen: true,
		MTUHint:     testReq.MTUHint,
	}

	if !testReq.OneWay {
		testParams.Mode = common.TCPBidirMode
		testParams.DownloadDuration = testReq.DownloadDurationSeconds()
	}

	paramBytes, err := json.Marshal(testParams)
	if err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to encode test parameters: %w", err)
	}
	paramBytes = append(paramBytes, '\n')
	if !dial.TLS {
		dial.SYNBytes = len(paramBytes)
	}
	if err := writeTestRequest(c.baseContext(), conn, dial, paramBytes); err != nil {
		return tcpStreamResult{}, err
	}

	dec := json.NewDecoder(conn)
	var ack map[string]string
	_ = conn.SetReadDeadline(time.Now().Add(dialTimeout))
	if err := dec.Decode(&ack); err != nil {
		return tcpStreamResult{}, ackReadError(dial, err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if ack["status"] != "ready" {
		return tcpStreamResult{}, fmt.Errorf("server not ready: %s", ack["status"])
	}
	dial.Ready = time.Now()
	dial.InitialSndWnd = initialSndWnd(conn)

	mss := tcpEffectiveMSS(c, conn)
	sendChunk := data
	if mss > 0 {
		aligned := common.AlignBytesToMSS(len(data), mss)
		switch {
		case aligned < len(data):
			sendChunk = data[:aligned]

		case aligned > len(data):
			extra := make([]byte, aligned-len(data))
			if _, err := rand.Read(extra); err == nil {
				sendChunk = append(data, extra...)
			}
		}
		if testReq.BufferSize > 0 {
			bufBytes := testReq.BufferSize * 1024
			ab := common.AlignBytesToMSS(bufBytes, mss)
			if ab > 0 {
				switch v := any(conn).(type) {
				case *net.TCPConn:
					_ = v.SetWriteBuffer(ab)
				case *tls.Conn:
					if tcpNet, ok := v.NetConn().(*net.TCPConn); ok {
						_ = tcpNet.SetWriteBuffer(ab)
					}
				}
			}
		}
	}

	sendBufferKB, sendBufferKnown := common.TCPSendBufferKB(conn)

	out, err := uploadTCPStream(c.baseContext(), conn, sendChunk, mss, testReq.Duration, stats)
	if err != nil {
		return tcpStreamResult{}, err
	}
	prog.uploadFinished()
	if out.stalled {
		iqlog.Warnf("Connection %d: write stalled for %v; stopping early", connID, writeTimeout)
	}
	iqlog.Debugf("Connection %d: Test completed, sent %d bytes", connID, out.bytesSent)

	_ = conn.SetReadDeadline(resultDeadline(out.sendStart, testReq.Duration))
	var result common.TestResult
	if err := dec.Decode(&result); err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to receive test result: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	applyClientWindow(&result, out, int64(len(data)))
	if sendBufferKnown {
		result.TCPSendBufferKB = sendBufferKB
		result.TCPSendBufferIsOSDefault = testReq.BufferSize <= 0
	}
	if retransmitStats := c.collectTCPRetransmissions(conn); retransmitStats != nil {
		retransmitStats.applyToTestResult(&result)
	}

	applyStreamDiag(&result, conn, connID, dial)
	fastOpenSuccessful = result.FastOpenSuccessful

	result.FastOpenDataSent = result.BytesSent
	result.TCPConnectTime = float64(connectTime) / float64(time.Millisecond)
	result.MTUHint = testReq.MTUHint
	if pmtu := tcpPathMTU(conn); pmtu > 0 {
		result.MTU = pmtu
	}
	iqlog.Debugf("Connection %d: Fast Open used: %v", connID, fastOpenSuccessful)

	res := tcpStreamResult{Upload: result}
	if !testReq.OneWay {
		dlCtx, dlCancel := context.WithCancel(c.baseContext())
		res.Download, res.DownloadErr = runTCPDownloadLeg(dlCtx, conn, dec, testReq, stats)
		dlCancel()
	}
	return res, nil
}

// runSingleTLSFastOpenTest is runSingleTCPFastOpenTest over TLS, with the
// same shared stats and reporter.
func (c *Client) runSingleTLSFastOpenTest(connID int, testReq *common.TestRequest, data []byte, stats *tcpRunStats, prog *tcpProgress) (tcpStreamResult, error) {
	port := testReq.ServerTLSPort
	if port <= 0 {
		port = testReq.ServerTCPPort
	}
	serverAddr := joinHostPort(testReq.ServerAddr, port)

	tlsConfig := &tls.Config{
		InsecureSkipVerify:     !c.tlsVerifyCert, //nolint:gosec // configurable; self-signed test servers are the default workflow
		ServerName:             stripBrackets(testReq.ServerAddr),
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: false,
		ClientSessionCache:     tls.NewLRUClientSessionCache(64),
	}

	ctx := c.baseContext()
	var conn *tls.Conn
	var dial tcpDialInfo
	var err error
	var sessionResumed bool
	var fastOpenSuccessful bool
	var connectTime time.Duration

	switch {
	case c.tlsSessionResume:
		first, firstDial, err := c.dialTCPTestConnWith(ctx, testReq, tlsConfig, true)
		firstConnectTime := time.Since(firstDial.Start)

		if err != nil {
			return tcpStreamResult{}, fmt.Errorf("failed to establish initial TLS connection: %w", err)
		}
		firstConn := first.(*tls.Conn)

		firstState := firstConn.ConnectionState()
		iqlog.Debugf("Connection %d: Initial TLS connection established (Version: %x, Connect Time: %v)",
			connID, firstState.Version, firstConnectTime)

		_ = firstConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = firstConn.Read(make([]byte, 1))
		firstConn.Close()

		var nc net.Conn
		nc, dial, err = c.dialTCPTestConnWith(ctx, testReq, tlsConfig, true)
		connectTime = time.Since(dial.Start)

		if err != nil {
			return tcpStreamResult{}, fmt.Errorf("failed to establish TLS connection with resumption: %w", err)
		}
		conn = nc.(*tls.Conn)

		tlsState := conn.ConnectionState()
		sessionResumed = tlsState.DidResume

		if c.verbose {
			resumeType := "1-RTT"
			switch {
			case sessionResumed && connectTime < 5*time.Millisecond:
				resumeType = "0-RTT (early data)"

			case sessionResumed:
				resumeType = "1-RTT (session resumed)"
			}
			iqlog.Debugf("Connection %d: TLS resumption test - %s (Session Resumed: %v, Connect Time: %v)",
				connID, resumeType, sessionResumed, connectTime)
		}

	default:
		var nc net.Conn
		nc, dial, err = c.dialTCPTestConnWith(ctx, testReq, tlsConfig, true)
		connectTime = time.Since(dial.Start)

		if err != nil {
			return tcpStreamResult{}, fmt.Errorf("failed to connect to server with TLS: %w", err)
		}
		conn = nc.(*tls.Conn)

		tlsState := conn.ConnectionState()
		sessionResumed = tlsState.DidResume
	}
	defer conn.Close()
	defer closeOnCancel(ctx, conn)()

	iqlog.Debugf("Connection %d: Connected to %s with TLS (Session Resumed: %v, Connect Time: %v)",
		connID, serverAddr, sessionResumed, connectTime)

	if testReq.BufferSize > 0 {
		bufSizeBytes := testReq.BufferSize * 1024
		if tcpConn := conn.NetConn(); tcpConn != nil {
			if tcpConnTyped, ok := tcpConn.(*net.TCPConn); ok {
				if err := tcpConnTyped.SetWriteBuffer(bufSizeBytes); err != nil {
					iqlog.Warnf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
				}
			}
		}
	}

	testParams := struct {
		Type             common.TestType `json:"type"`
		Size             common.TestSize `json:"size"`
		Parallel         int             `json:"parallel"`
		Duration         int             `json:"duration"`
		Buffer           int             `json:"buffer-size"`
		UseFastOpen      bool            `json:"use-fast-open"`
		MTUHint          int             `json:"mtu-hint"`
		Mode             string          `json:"mode,omitempty"`
		DownloadDuration int             `json:"download-duration,omitempty"`
	}{
		Type:        testReq.TestType,
		Size:        testReq.Size,
		Parallel:    testReq.Parallel,
		Duration:    testReq.Duration,
		Buffer:      testReq.BufferSize,
		UseFastOpen: true,
		MTUHint:     testReq.MTUHint,
	}

	if !testReq.OneWay {
		testParams.Mode = common.TCPBidirMode
		testParams.DownloadDuration = testReq.DownloadDurationSeconds()
	}

	paramBytes, err := json.Marshal(testParams)
	if err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to encode test parameters: %w", err)
	}
	paramBytes = append(paramBytes, '\n')
	if !dial.TLS {
		dial.SYNBytes = len(paramBytes)
	}
	if err := writeTestRequest(c.baseContext(), conn, dial, paramBytes); err != nil {
		return tcpStreamResult{}, err
	}

	dec := json.NewDecoder(conn)
	var ack map[string]string
	_ = conn.SetReadDeadline(time.Now().Add(dialTimeout))
	if err := dec.Decode(&ack); err != nil {
		return tcpStreamResult{}, ackReadError(dial, err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if ack["status"] != "ready" {
		return tcpStreamResult{}, fmt.Errorf("server not ready: %s", ack["status"])
	}
	dial.Ready = time.Now()
	dial.InitialSndWnd = initialSndWnd(conn)

	mss := tcpEffectiveMSS(c, conn)
	sendChunk := data
	if mss > 0 {
		aligned := common.AlignBytesToMSS(len(data), mss)
		switch {
		case aligned < len(data):
			sendChunk = data[:aligned]

		case aligned > len(data):
			extra := make([]byte, aligned-len(data))
			if _, err := rand.Read(extra); err == nil {
				sendChunk = append(data, extra...)
			}
		}
		if testReq.BufferSize > 0 {
			bufBytes := testReq.BufferSize * 1024
			ab := common.AlignBytesToMSS(bufBytes, mss)
			if ab > 0 {
				switch v := any(conn).(type) {
				case *net.TCPConn:
					_ = v.SetWriteBuffer(ab)
				case *tls.Conn:
					if tcpNet, ok := v.NetConn().(*net.TCPConn); ok {
						_ = tcpNet.SetWriteBuffer(ab)
					}
				}
			}
		}
	}

	sendBufferKB, sendBufferKnown := common.TCPSendBufferKB(conn)

	out, err := uploadTCPStream(c.baseContext(), conn, sendChunk, mss, testReq.Duration, stats)
	if err != nil {
		return tcpStreamResult{}, err
	}
	prog.uploadFinished()
	if out.stalled {
		iqlog.Warnf("Connection %d: write stalled for %v; stopping early", connID, writeTimeout)
	}
	iqlog.Debugf("Connection %d: Test completed, sent %d bytes", connID, out.bytesSent)

	_ = conn.SetReadDeadline(resultDeadline(out.sendStart, testReq.Duration))
	var result common.TestResult
	if err := dec.Decode(&result); err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to receive test result: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	applyClientWindow(&result, out, int64(len(data)))
	if sendBufferKnown {
		result.TCPSendBufferKB = sendBufferKB
		result.TCPSendBufferIsOSDefault = testReq.BufferSize <= 0
	}
	if retransmitStats := c.collectTCPRetransmissions(conn); retransmitStats != nil {
		retransmitStats.applyToTestResult(&result)
	}

	applyStreamDiag(&result, conn, connID, dial)
	fastOpenSuccessful = result.FastOpenSuccessful

	result.FastOpenDataSent = result.BytesSent
	result.TCPConnectTime = float64(connectTime) / float64(time.Millisecond)
	result.MTUHint = testReq.MTUHint
	if pmtu := tcpPathMTU(conn); pmtu > 0 {
		result.MTU = pmtu
	}
	iqlog.Debugf("Connection %d: Fast Open used: %v", connID, fastOpenSuccessful)

	res := tcpStreamResult{Upload: result}
	if !testReq.OneWay {
		dlCtx, dlCancel := context.WithCancel(c.baseContext())
		res.Download, res.DownloadErr = runTCPDownloadLeg(dlCtx, conn, dec, testReq, stats)
		dlCancel()
	}
	return res, nil
}

// runSingleTCPTestWithIntervals runs one stream of a parallel TCP run: the
// upload under ctx, then, unless the run is one-way, the download under
// downloadCtx on the same connection. The two contexts differ because an
// auto-mode plateau ends the upload early without touching the download.
// Bytes are accounted to the run's shared stats; prog, the run's reporter
// (nil when nobody listens), is told when this stream's upload has
// completed, so the upload leg closes once every stream's has.
func (c *Client) runSingleTCPTestWithIntervals(ctx, downloadCtx context.Context, connID int, testReq *common.TestRequest, data []byte, stats *tcpRunStats, prog *tcpProgress) (tcpStreamResult, error) {
	tfo := c.fastOpenDialEnabled(testReq)
	conn, dial, err := c.dialTCPTestConn(ctx, testReq, testReq.UseTLS, tfo)
	if err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()
	defer closeOnCancel(c.baseContext(), conn)()

	iqlog.Debugf("Connection %d: Connected to %s (Fast Open: %v, TLS: %v)", connID, conn.RemoteAddr(), tfo, testReq.UseTLS)

	if testReq.BufferSize > 0 {
		bufSizeBytes := testReq.BufferSize * 1024
		var tcpConn *net.TCPConn
		switch v := conn.(type) {
		case *net.TCPConn:
			tcpConn = v
		case *tls.Conn:
			var ok bool
			tcpConn, ok = v.NetConn().(*net.TCPConn)
			if !ok {
				iqlog.Warnf("Connection %d: Warning - unable to set buffer size, connection is not a TCP connection", connID)
			}
		}

		if tcpConn != nil {
			if err := tcpConn.SetWriteBuffer(bufSizeBytes); err != nil {
				iqlog.Warnf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
			}
		}
	}

	testParams := struct {
		Type             common.TestType `json:"type"`
		Size             common.TestSize `json:"size"`
		Parallel         int             `json:"parallel"`
		Duration         int             `json:"duration"`
		Buffer           int             `json:"buffer-size"`
		UseFastOpen      bool            `json:"use-fast-open,omitempty"`
		Mode             string          `json:"mode,omitempty"`
		DownloadDuration int             `json:"download-duration,omitempty"`
	}{
		Type:     testReq.TestType,
		Size:     testReq.Size,
		Parallel: testReq.Parallel,
		Duration: testReq.Duration,
		Buffer:   testReq.BufferSize,

		UseFastOpen: dial.FastOpen,
	}

	if !testReq.OneWay {
		testParams.Mode = common.TCPBidirMode
		testParams.DownloadDuration = testReq.DownloadDurationSeconds()
	}

	paramBytes, err := json.Marshal(testParams)
	if err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to encode test parameters: %w", err)
	}
	paramBytes = append(paramBytes, '\n')
	if !dial.TLS {
		dial.SYNBytes = len(paramBytes)
	}
	if err := writeTestRequest(ctx, conn, dial, paramBytes); err != nil {
		return tcpStreamResult{}, err
	}

	dec := json.NewDecoder(conn)
	var ack map[string]string
	_ = conn.SetReadDeadline(time.Now().Add(dialTimeout))
	if err := dec.Decode(&ack); err != nil {
		return tcpStreamResult{}, ackReadError(dial, err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if ack["status"] != "ready" {
		return tcpStreamResult{}, fmt.Errorf("server not ready: %s", ack["status"])
	}
	dial.Ready = time.Now()
	dial.InitialSndWnd = initialSndWnd(conn)
	mss := tcpEffectiveMSS(c, conn)
	sendChunk := data
	if mss > 0 {
		aligned := common.AlignBytesToMSS(len(data), mss)
		switch {
		case aligned < len(data):
			sendChunk = data[:aligned]

		case aligned > len(data):
			extra := make([]byte, aligned-len(data))
			if _, err := rand.Read(extra); err == nil {
				sendChunk = append(data, extra...)
			}
		}
		if testReq.BufferSize > 0 {
			bufBytes := testReq.BufferSize * 1024
			ab := common.AlignBytesToMSS(bufBytes, mss)
			if ab > 0 {
				switch v := any(conn).(type) {
				case *net.TCPConn:
					_ = v.SetWriteBuffer(ab)
				case *tls.Conn:
					if tcpNet, ok := v.NetConn().(*net.TCPConn); ok {
						_ = tcpNet.SetWriteBuffer(ab)
					}
				}
			}
		}
	}

	sendBufferKB, sendBufferKnown := common.TCPSendBufferKB(conn)

	out, err := uploadTCPStream(ctx, conn, sendChunk, mss, testReq.Duration, stats)
	if err != nil {
		return tcpStreamResult{}, err
	}
	if cause := context.Cause(ctx); errors.Is(cause, errSiblingStreamFailed) {
		return tcpStreamResult{}, cause
	}
	prog.uploadFinished()
	if out.stalled {
		iqlog.Warnf("Connection %d: write stalled for %v; stopping early", connID, writeTimeout)
	}
	iqlog.Debugf("Connection %d: Test completed, sent %d bytes", connID, out.bytesSent)

	_ = conn.SetReadDeadline(resultDeadline(out.sendStart, testReq.Duration))
	var result common.TestResult
	if err := dec.Decode(&result); err != nil {
		return tcpStreamResult{}, fmt.Errorf("failed to receive test result: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	applyClientWindow(&result, out, int64(len(data)))
	if sendBufferKnown {
		result.TCPSendBufferKB = sendBufferKB
		result.TCPSendBufferIsOSDefault = testReq.BufferSize <= 0
	}

	if retransmitStats := c.collectTCPRetransmissions(conn); retransmitStats != nil {
		retransmitStats.applyToTestResult(&result)
	}
	applyStreamDiag(&result, conn, connID, dial)

	res := tcpStreamResult{Upload: result}
	if !testReq.OneWay {
		res.Download, res.DownloadErr = runTCPDownloadLeg(downloadCtx, conn, dec, testReq, stats)
	}
	return res, nil
}

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunUDPTest(params common.UDPTestParams) (*common.TestResult, error) {
	return c.RunUDPTestWithProgress(params, nil, nil)
}

// RunUDPTestWithProgress measures UDP delivery and throughput with optional progress updates.
func (c *Client) RunUDPTestWithProgress(params common.UDPTestParams, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithUDPParams(params)

	return c.runUDPTestWithRequest(testReq, progressCallback, plateauCallback)
}

// TestRequest entry points
func (c *Client) RunUDPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	return c.runUDPTestWithRequest(testReq, progressCallback, plateauCallback)
}

func (c *Client) runUDPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (result *common.TestResult, err error) {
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

		result, err := c.runUDPTestSingleAddress(&addrTestReq, progressCallback, plateauCallback)

		if err != nil {
			lastErr = err
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error testing UDP on address %s: %v", addr, err)
			}
			continue
		}

		switch {
		case combinedResult == nil:
			combinedResult = result

		default:

			// Keep the higher-throughput result when both address families succeed.
			if result.MeanThroughput > combinedResult.MeanThroughput {
				combinedResult = result
			}
		}
	}

	if combinedResult == nil {
		return nil, fmt.Errorf("failed to run UDP test on any resolved address: %w", lastErr)
	}

	return combinedResult, nil
}

func (c *Client) runUDPTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	var packetSize int
	switch testReq.Size {
	case common.SmallTest:
		packetSize = 64
	case common.MediumTest:
		packetSize = 256
	case common.LargeTest:
		packetSize = 768
	default:
		return nil, fmt.Errorf("invalid test size: %s", testReq.Size)
	}

	if testReq.PayloadSize > 0 {
		packetSize = common.ClampUDPPacketSize(testReq.PayloadSize)
	}

	if fits := maxUDPPayloadForMTU(pathMTUFor(testReq), isIPv6Host(stripBrackets(testReq.ServerAddr))); fits > 0 && packetSize > fits {
		iqlog.Warnf("UDP payload %d bytes exceeds what the %d-byte path MTU carries unfragmented; using %d bytes instead (override with --udp-packet)", packetSize, pathMTUFor(testReq), fits)
		packetSize = fits
	}
	if testReq.Bandwidth <= 0 {
		return nil, fmt.Errorf("UDP bandwidth must be greater than 0 Mbps (got %d)", testReq.Bandwidth)
	}

	serverAddr := joinHostPort(testReq.ServerAddr, testReq.ServerUDPPort)
	network := udpNetworkFor(testReq.ServerAddr)

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	_ = common.SetUDPBuffers(conn)

	iqlog.Debugf("UDP: Connected to %s", serverAddr)

	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet[8:]); err != nil {
		iqlog.Errorf("Error generating random data: %v", err)
	}

	packetDelay := common.UDPPacketDelay(testReq.Bandwidth, packetSize)

	impairCfg, err := common.ParseImpairment(testReq.ImpairSpec)
	if err != nil {
		return nil, fmt.Errorf("invalid impairment spec: %w", err)
	}
	impair := newUDPImpairment(impairCfg, packetDelay, conn)
	defer impair.stop()

	bytesSent := int64(0)
	packetsSent := uint32(0)
	startTime := time.Now()
	lastProgressUpdate := startTime

	var intervalMetrics []common.IntervalMetric
	var intervalMutex sync.Mutex
	var lastIntervalTime time.Time = startTime
	var lastIntervalBytes int64 = 0
	var lastIntervalPackets uint32 = 0

	monitoringInterval := effectiveMonitoringInterval(testReq)

	ctx, cancel := context.WithTimeout(c.baseContext(), time.Duration(testReq.Duration)*time.Second)
	defer cancel()

	// The sampler runs for as long as the upload sends, past a plateau too:
	// the interval figures have to cover the time the mean does. It alone
	// appends to intervalMetrics, which is read once it has been stopped.
	intervalDone, samplerDone := make(chan struct{}), make(chan struct{})
	stopSampler := sync.OnceFunc(func() {
		close(intervalDone)
		<-samplerDone
	})
	defer stopSampler()

	go func() {
		defer close(samplerDone)
		intervalTicker := time.NewTicker(monitoringInterval)
		defer intervalTicker.Stop()

		plateauNotified := testReq.TestMode != "auto" || testReq.MaxTimeToPlateauSeconds <= 0
		for {
			select {
			case <-intervalDone:
				return
			case <-intervalTicker.C:
			}

			intervalMutex.Lock()
			now := time.Now()
			sentBytes, sentPackets := bytesSent, packetsSent
			intervalMutex.Unlock()

			if intervalDuration := now.Sub(lastIntervalTime).Seconds(); intervalDuration > 0 {
				intervalBytes := sentBytes - lastIntervalBytes
				intervalMetrics = append(intervalMetrics, common.IntervalMetric{
					Timestamp:   now,
					Throughput:  common.BytesToMbps(intervalBytes, intervalDuration),
					PacketsSent: int64(sentPackets - lastIntervalPackets),
					BytesSent:   intervalBytes,
				})
				lastIntervalTime, lastIntervalBytes, lastIntervalPackets = now, sentBytes, sentPackets
			}

			elapsed := now.Sub(startTime).Seconds()
			if plateauNotified || elapsed < float64(testReq.MaxTimeToPlateauSeconds) {
				continue
			}
			plateauNotified = true
			if plateauCallback != nil {
				plateauCallback(common.PlateauInfo{
					TestType:    common.UDPTest,
					TestSize:    testReq.Size,
					ElapsedTime: elapsed,
					CurrentRate: common.BytesToMbps(sentBytes, elapsed),
					Intervals:   append([]common.IntervalMetric(nil), intervalMetrics...),
				})
			}
			time.AfterFunc(time.Duration(testReq.RunAfterPlateauSeconds)*time.Second, cancel)
		}
	}()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.UDPTest,
			TestSize:    testReq.Size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	ticker := time.NewTicker(packetDelay)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():

			stopSampler()
			totalBytes, totalPackets := bytesSent, packetsSent

			iqlog.Debugf("UDP: Test completed, sent %d packets (%d bytes)", totalPackets, totalBytes)

			if progressCallback != nil {
				progressCallback(common.TestProgress{
					TestType:    common.UDPTest,
					TestSize:    testReq.Size,
					Progress:    100.0,
					ElapsedTime: time.Since(startTime).Seconds(),
					PacketsSent: int64(totalPackets),
					BytesSent:   totalBytes,
					Status:      "finishing",
				})
			}

			sendEnd := time.Now()

			impair.stop()

			controlPacket := common.NewUDPControlPacket(totalPackets, 0xFFFFFFFF)

			// Retry the end-of-test exchange on the measured lossy UDP path. The
			// server caches and resends its result for repeated control packets.
			var result common.TestResult
			result.RequestSize = int64(packetSize)
			if err := exchangeUDPControlContext(c.baseContext(), conn, controlPacket, &result); err != nil {
				return nil, err
			}

			elapsed := sendEnd.Sub(startTime).Seconds()
			if elapsed > 0 {
				result.StartTime = startTime
				result.EndTime = sendEnd
				result.Duration = elapsed
			}

			result.Size = testReq.Size
			result.BytesSent = totalBytes
			result.PacketsSent = int64(totalPackets)

			result.IntervalMetrics = intervalMetrics

			receivedMbps := common.BytesToMbps(result.BytesReceived, result.Duration)

			switch {
			case len(intervalMetrics) > 0:
				minThroughput, _, maxThroughput, _, _, _ := common.CalculateIntervalStatistics(intervalMetrics)
				median := medianIntervalThroughput(intervalMetrics)

				if result.BytesReceived > 0 && totalBytes > 0 {
					delivered := float64(result.BytesReceived) / float64(totalBytes)
					minThroughput *= delivered
					maxThroughput *= delivered
					median *= delivered
				}
				result.MinThroughput = minThroughput
				result.MaxThroughput = maxThroughput
				result.MedianThroughput = median
				result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)

			default:
				result.MinThroughput = receivedMbps
				result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
				result.MedianThroughput = receivedMbps
				result.MaxThroughput = receivedMbps
			}

			result.Direction = common.DirectionUpload
			if !testReq.OneWay {
				downloadCtx, downloadCancel := context.WithCancel(c.baseContext())
				down, derr := c.runUDPDownloadLeg(downloadCtx, conn, testReq, packetSize, progressCallback)
				downloadCancel()
				switch {
				case derr != nil:
					result.DownloadError = derr.Error()

				default:
					result.Download = down
				}
			}

			return &result, nil

		case <-ticker.C:

			due := common.UDPPacketsDue(time.Since(startTime), packetDelay, packetsSent)
			for i := 0; i < due; i++ {
				common.StampUDPDataPacket(packet, packetsSent)

				n, err := impair.send(conn, packet)
				if err != nil {
					if common.IsUDPSendBackpressure(err) {
						time.Sleep(common.UDPSendBackoff)
						break
					}
					return nil, fmt.Errorf("failed to send packet: %w", err)
				}

				intervalMutex.Lock()
				bytesSent += int64(n)
				packetsSent++
				intervalMutex.Unlock()
			}

			if progressCallback != nil && time.Since(lastProgressUpdate) > 100*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := 0.0
				if testReq.Duration > 0 {
					progress = (elapsed / float64(testReq.Duration)) * 100.0
					if progress > 100.0 {
						progress = 100.0
					}
				}
				intervalMutex.Lock()
				sentBytes := bytesSent
				sentPackets := packetsSent
				intervalMutex.Unlock()
				currentRate := common.BytesToMbps(sentBytes, elapsed)

				progressCallback(common.TestProgress{
					TestType:    common.UDPTest,
					TestSize:    testReq.Size,
					Progress:    progress,
					ElapsedTime: elapsed,
					CurrentRate: currentRate,
					PacketsSent: int64(sentPackets),
					BytesSent:   sentBytes,
					Status:      "running",
				})
				lastProgressUpdate = time.Now()
			}
		}
	}
}

// DiscoverMTU runs the path-MTU probe sequence.
func (c *Client) DiscoverMTU() (int, error) {
	return c.DiscoverMTUWithHint(0)
}

// DiscoverMTUWithHint probes the path MTU in bytes, using the supplied hint to guide the search.
func (c *Client) DiscoverMTUWithHint(mtuHint int) (int, error) {
	return c.DiscoverMTUWithHintAndProgress(mtuHint, nil)
}

// DiscoverMTUWithProgress runs path MTU discovery with the default hint and an optional progress callback.
func (c *Client) DiscoverMTUWithProgress(progressCallback common.ProgressCallback) (int, error) {
	return c.DiscoverMTUWithHintAndProgress(0, progressCallback)
}

// DiscoverMTUWithHintAndProgress probes the path MTU in bytes. A nil callback disables progress updates.
func (c *Client) DiscoverMTUWithHintAndProgress(mtuHint int, progressCallback common.ProgressCallback) (int, error) {
	startTime := time.Now()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.MTUTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return 0, err
	}

	var maxMTU int
	var lastErr error

	for i, addr := range addresses {
		if progressCallback != nil {
			progress := (float64(i) / float64(len(addresses))) * 90.0
			elapsed := time.Since(startTime).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.MTUTest,
				Progress:    progress,
				ElapsedTime: elapsed,
				Status:      "running",
			})
		}

		mtu, err := c.discoverMTUSingleAddressWithHint(addr, mtuHint)

		if err != nil {
			lastErr = err
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error discovering MTU on address %s: %v", addr, err)
			}
			continue
		}

		// Use the smallest MTU across the resolved paths.
		if maxMTU == 0 || mtu < maxMTU {
			maxMTU = mtu
		}
	}

	if maxMTU == 0 {
		if progressCallback != nil {
			elapsed := time.Since(startTime).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.MTUTest,
				Progress:    100.0,
				ElapsedTime: elapsed,
				Status:      "failed",
			})
		}
		if lastErr != nil {
			return 0, lastErr
		}
		return 0, fmt.Errorf("failed to discover MTU on any resolved address")
	}

	if progressCallback != nil {
		elapsed := time.Since(startTime).Seconds()
		progressCallback(common.TestProgress{
			TestType:    common.MTUTest,
			Progress:    100.0,
			ElapsedTime: elapsed,
			Status:      "completed",
		})
	}

	return maxMTU, nil
}

// udpIPHeaderLen is the IP and UDP header bytes a datagram to target adds
// to its payload: 28 over IPv4, 48 over IPv6.
func udpIPHeaderLen(target string) int {
	if ip := net.ParseIP(target); ip != nil && ip.To4() == nil {
		return 48
	}
	return 28
}

// minProbeMTU is the smallest MTU the discovery probes (the IPv4 minimum
// reassembly size); maxProbeMTU is the largest representable IP datagram.
const (
	minProbeMTU = 576
	maxProbeMTU = 65535
)

func (c *Client) discoverMTUSingleAddressWithHint(addr string, mtuHint int) (int, error) {
	routeTarget := stripBrackets(addr)
	if net.ParseIP(routeTarget) == nil {
		if ips, err := net.LookupIP(routeTarget); err == nil && len(ips) > 0 {
			routeTarget = ips[0].String()
		}
	}
	interfaceMTU, err := c.getRouteAwareMTU(routeTarget)
	if err != nil {
		iqlog.Warnf("Could not determine route-aware interface MTU, using default: %v", err)
		interfaceMTU = 1500
	}

	searchMTU := interfaceMTU
	hostCap := 0
	if d := hostMaxUDPDatagram(); d > 0 {
		hostCap = d + udpIPHeaderLen(routeTarget)
		if hostCap < searchMTU {
			searchMTU = hostCap
		}
	}

	if mtuHint <= 0 || mtuHint > searchMTU {
		mtuHint = searchMTU
	}

	timeout := mtuProbeTimeout
	probe := func(mtu int) (bool, error) {
		var lastErr error
		for attempt := 0; attempt < mtuProbeAttempts; attempt++ {
			ok, _, err := c.testMTUWithTimeout(addr, mtu, timeout)
			if ok || err == nil {
				return ok, nil
			}
			if !errors.Is(err, errProbeTimeout) {
				return false, err
			}
			lastErr = err
		}
		return false, lastErr
	}

	// Check reachability with the smallest size before searching the range. No
	// response indicates an unreachable UDP port. Its RTT also determines the
	// remaining probe timeouts, keeping black-holed probes bounded to a few
	// RTTs.
	var baselineRTT time.Duration
	baselineRTT, err = c.probeUDPReachability(addr)
	if err != nil {
		return 0, err
	}
	timeout = adaptiveProbeTimeout(baselineRTT)

	optimalMTU, err := searchPathMTU(probe, minProbeMTU, mtuHint, searchMTU)
	if err != nil {
		return 0, err
	}
	if optimalMTU == hostCap && hostCap < interfaceMTU {
		iqlog.Warnf("MTU discovery to %s stopped at %d bytes: this host sends no UDP datagram over %d bytes (sysctl net.inet.udp.maxdgram), so the path MTU is at least %d, up to the interface MTU %d; raise net.inet.udp.maxdgram to measure further", addr, optimalMTU, hostCap-udpIPHeaderLen(routeTarget), optimalMTU, interfaceMTU)
	}

	iqlog.Debugf("Binary search found optimal MTU: %d (hint was %d)", optimalMTU, mtuHint)

	return optimalMTU, nil
}

// CheckUDPReachability requires a reply from the measurement server before
// scheduling UDP throughput. DialUDP alone cannot detect a filtered port.
// The stateless MTU probe does not start a throughput session on the server.
func (c *Client) CheckUDPReachability() error {
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return err
	}
	var lastErr error
	for _, addr := range addresses {
		switch _, err := c.probeUDPReachability(addr); {
		case err == nil:
			return nil

		default:
			lastErr = err
		}
		if c.baseContext().Err() != nil {
			return context.Cause(c.baseContext())
		}
	}
	return fmt.Errorf("no reachable UDP test endpoint: %w", lastErr)
}

func (c *Client) probeUDPReachability(addr string) (time.Duration, error) {
	var baselineErr error
	for attempt := 0; attempt < mtuProbeAttempts; attempt++ {
		ok, rtt, err := c.testMTUWithTimeout(addr, minProbeMTU, mtuProbeTimeout)
		if ok {
			return rtt, nil
		}
		baselineErr = err
		if err == nil {
			baselineErr = fmt.Errorf("MTU %d probe was not acknowledged", minProbeMTU)
		}
		if !errors.Is(err, errProbeTimeout) {
			break
		}
	}
	return 0, fmt.Errorf("server UDP port %d on %s is unreachable (no reply to a %d-byte probe): %w", c.serverUDPPort, addr, minProbeMTU, baselineErr)
}

// errProbeTimeout marks an MTU probe whose reply did not arrive in time; the
// caller retries such probes before treating the size as too large.
var errProbeTimeout = errors.New("probe reply timed out")

// mtuProbeTimeout bounds one probe's reply wait; mtuProbeAttempts is how
// many times a timed-out probe is repeated before the size counts as failed.
const (
	mtuProbeTimeout  = 1500 * time.Millisecond
	mtuProbeAttempts = 3
	// minAdaptiveProbeTimeout is the floor of the RTT-derived probe timeout.
	minAdaptiveProbeTimeout = 200 * time.Millisecond
)

// adaptiveProbeTimeout derives the per-probe reply timeout from a measured
// round-trip time: four RTTs, never below minAdaptiveProbeTimeout and never
// above mtuProbeTimeout.
func adaptiveProbeTimeout(rtt time.Duration) time.Duration {
	timeout := 4 * rtt
	if timeout < minAdaptiveProbeTimeout {
		timeout = minAdaptiveProbeTimeout
	}
	if timeout > mtuProbeTimeout {
		timeout = mtuProbeTimeout
	}
	return timeout
}

// mtuProbe reports whether a datagram sized for the given MTU traverses the
// path unfragmented. It must be monotone: if mtu succeeds, every smaller MTU
// succeeds too.
type mtuProbe func(mtu int) (bool, error)

// searchPathMTU returns the largest MTU in [minMTU, maxMTU] for which probe
// succeeds, probing startMTU first. It returns an error if none succeeds or
// probing is unavailable, such as when Don't-Fragment cannot be set.
func searchPathMTU(probe mtuProbe, minMTU, startMTU, maxMTU int) (int, error) {
	if maxMTU > maxProbeMTU {
		maxMTU = maxProbeMTU
	}
	if minMTU < minProbeMTU {
		minMTU = minProbeMTU
	}
	if minMTU > maxMTU {
		return 0, fmt.Errorf("no working MTU found in range %d-%d", minMTU, maxMTU)
	}
	if startMTU <= 0 || startMTU > maxMTU {
		startMTU = maxMTU
	}
	if startMTU < minMTU {
		startMTU = minMTU
	}

	lo, hi := minMTU, maxMTU
	best := 0
	current := startMTU
	for lo <= hi {
		ok, err := probe(current)
		iqlog.Debugf("Testing MTU %d: success:%v, err: %v", current, ok, err)

		if err != nil && !errors.Is(err, errProbeTimeout) {
			return 0, err
		}
		switch {
		case ok:
			best = current
			lo = current + 1

		default:
			hi = current - 1
		}
		current = (lo + hi) / 2
	}
	if best == 0 {
		return 0, fmt.Errorf("no working MTU found in range %d-%d", minMTU, maxMTU)
	}
	return best, nil
}

// interfaceMTULimit is the upper bound an interface's MTU sets for
// discovery. Windows reports its loopback MTU as 0xFFFFFFFF ("no limit"),
// which net.Interface carries as -1; discovery searched 576 to -1 and
// found nothing. A non-positive MTU is the IP maximum.
func interfaceMTULimit(mtu int) int {
	if mtu <= 0 || mtu > maxProbeMTU {
		return maxProbeMTU
	}
	return mtu
}

func (c *Client) getRouteAwareMTU(targetAddr string) (int, error) {
	ip := net.ParseIP(targetAddr)
	if ip == nil {
		return 0, fmt.Errorf("invalid target address: %s", targetAddr)
	}

	r, err := netroute.New()
	switch {
	case err == nil:
		iface, _, _, err := r.Route(ip)
		if err == nil && iface != nil {
			iqlog.Debugf("Found route to %s via interface %s (MTU: %d)", targetAddr, iface.Name, iface.MTU)
			return interfaceMTULimit(iface.MTU), nil
		}
		if err != nil {
			iqlog.Warnf("Routing table lookup failed for %s: %v", targetAddr, err)
		}

	default:
		iqlog.Debugf("Failed to initialize routing table: %v", err)
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		return 0, fmt.Errorf("failed to get network interfaces: %w", err)
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ipnet.Contains(ip) {
					iqlog.Debugf("Found %s in subnet %s on interface %s (MTU: %d)", targetAddr, ipnet.String(), iface.Name, iface.MTU)
					return interfaceMTULimit(iface.MTU), nil
				}
			}
		}
	}

	iqlog.Warnf("No specific route or subnet found for %s, using default MTU 1500", targetAddr)
	return 1500, nil
}

// mtuProbePayloadSize returns the UDP payload size for an IP packet of
// exactly mtu bytes: subtract the IP header (20 bytes for IPv4, 40 for
// IPv6) and the eight-byte UDP header.
func mtuProbePayloadSize(mtu int, network string) int {
	if network == "udp6" {
		return mtu - 48
	}
	return mtu - 28
}

// testMTU sends a Don't-Fragment probe sized for mtuSize to targetAddr
// and reports whether the server acknowledges it. DF prevents local
// fragmentation from hiding a path MTU limit.
func (c *Client) testMTU(targetAddr string, mtuSize int) (bool, error) {
	ok, _, err := c.testMTUWithTimeout(targetAddr, mtuSize, mtuProbeTimeout)
	return ok, err
}

// testMTUWithTimeout is testMTU with an explicit reply timeout; it also
// returns the probe's round-trip time when it was acknowledged.
func (c *Client) testMTUWithTimeout(targetAddr string, mtuSize int, timeout time.Duration) (bool, time.Duration, error) {
	ctx := c.baseContext()
	if ctx.Err() != nil {
		return false, 0, context.Cause(ctx)
	}
	serverAddr := joinHostPort(targetAddr, c.serverUDPPort)
	network := udpNetworkFor(targetAddr)

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return false, 0, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return false, 0, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := setDontFragment(conn, network); err != nil {
		return false, 0, fmt.Errorf("failed to enable Don't-Fragment for MTU probe: %w", err)
	}

	packetSize := mtuProbePayloadSize(mtuSize, network)
	if packetSize < 8 {
		return false, 0, fmt.Errorf("MTU %d is too small to carry a probe header", mtuSize)
	}
	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet); err != nil {
		iqlog.Errorf("Error generating random data: %v", err)
	}

	binary.BigEndian.PutUint32(packet[0:4], 0)
	binary.BigEndian.PutUint32(packet[4:8], common.FlagUDPMTUProbe)

	sent := time.Now()
	_, err = conn.Write(packet)
	if err != nil {
		if isMessageTooLong(err) {
			return false, 0, nil
		}
		return false, 0, fmt.Errorf("failed to send MTU (%d) test packet: %w", mtuSize, err)
	}

	if err := conn.SetReadDeadline(sent.Add(timeout)); err != nil {
		iqlog.Errorf("Error setting read deadline: %v", err)
	}
	responseBuffer := make([]byte, 64)
	n, _, err := conn.ReadFromUDP(responseBuffer)

	if err != nil {
		if ctx.Err() != nil {
			return false, 0, context.Cause(ctx)
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return false, 0, fmt.Errorf("MTU (%d) probe: %w", mtuSize, errProbeTimeout)
		}

		if isMessageTooLong(err) {
			return false, 0, nil
		}
		return false, 0, fmt.Errorf("failed to receive MTU (%d) test response: %w", mtuSize, err)
	}

	if n >= 4 {
		status := binary.BigEndian.Uint32(responseBuffer[0:4])
		return status == 1, time.Since(sent), nil
	}

	return false, 0, nil
}

func isIPv4Address(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.To4() != nil
}

// applyLatencyStatistics fills latency and jitter fields from per-request
// observations. Compute jitter between consecutive observations before
// sorting samples for distribution statistics.
func applyLatencyStatistics(result *common.TestResult, latencies []float64) {
	if len(latencies) == 0 {
		return
	}
	result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(latencies)
	if len(latencies) >= 2 {
		result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(latencies)
	}
}

// medianIntervalThroughput returns the median of the per-interval throughput
// samples (0 when there are none).
func medianIntervalThroughput(intervals []common.IntervalMetric) float64 {
	values := make([]float64, 0, len(intervals))
	for _, iv := range intervals {
		if iv.Throughput > 0 {
			values = append(values, iv.Throughput)
		}
	}
	if len(values) == 0 {
		return 0
	}
	_, _, median, _ := common.CalculateStatistics(values)
	return median
}

// Default Fast Open payload sizes for requests without an explicit size.
// A nonzero payload ensures the send loop transfers measurable data.
const (
	defaultSmallPayload  = 1024
	defaultMediumPayload = 64 * 1024
	defaultLargePayload  = 1024 * 1024
)

func fastOpenPayloadSize(testReq *common.TestRequest) (int, error) {
	if testReq.PayloadSize > 0 {
		return testReq.PayloadSize, nil
	}
	switch testReq.Size {
	case common.SmallTest:
		return defaultSmallPayload, nil
	case common.MediumTest:
		return defaultMediumPayload, nil
	case common.LargeTest:
		return defaultLargePayload, nil
	default:
		return 0, fmt.Errorf("invalid test size: %s", testReq.Size)
	}
}

// maxTCPPayloadSize bounds the send buffer a TCP test allocates from a
// caller-supplied payload size. An unbounded value from the API reached
// make([]byte, n) before any connection attempt and could take the whole
// process down with a fatal out-of-memory.
const maxTCPPayloadSize = 64 << 20

// dialTimeout bounds connection setup; writeTimeout bounds a single data
// write to a stalled peer.
const (
	dialTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
)

// resultDeadline bounds how long a client waits for the server's end-of-test
// result: the server reports when its own duration elapses, so allow the
// full duration plus a grace period.
func resultDeadline(start time.Time, durationSec int) time.Time {
	if durationSec < 0 {
		durationSec = 0
	}
	return start.Add(time.Duration(durationSec)*time.Second + 15*time.Second)
}

// burstInterGap separates consecutive bursts of a QoS run.
const burstInterGap = time.Millisecond

// burstEchoIdle is how long the burst receiver keeps listening after the
// last echo once every packet has been sent; burstEchoWait bounds the whole
// wait for echoes after sending finishes.
const (
	burstEchoIdle = 1 * time.Second
	burstEchoWait = 3 * time.Second
)

// IPv4/IPv6 and UDP header sizes, subtracted from the path MTU to get the
// largest UDP payload that travels unfragmented.
const (
	ipv4HeaderBytes = 20
	ipv6HeaderBytes = 40
	udpHeaderBytes  = 8
)

// pathMTUFor reports the path MTU the request knows about: the measured one
// if MTU discovery ran, otherwise the hint, otherwise 0 for "unknown".
func pathMTUFor(testReq *common.TestRequest) int {
	if testReq.MTU > 0 {
		return testReq.MTU
	}
	return testReq.MTUHint
}

// maxUDPPayloadForMTU is the largest UDP payload that fits in mtu without
// IP fragmentation. It returns 0 when the MTU is unknown or too small to
// carry any payload, meaning "no constraint to apply".
func maxUDPPayloadForMTU(mtu int, ipv6 bool) int {
	if mtu <= 0 {
		return 0
	}
	overhead := ipv4HeaderBytes + udpHeaderBytes
	if ipv6 {
		overhead = ipv6HeaderBytes + udpHeaderBytes
	}
	if mtu <= overhead+common.MinUDPPacketSize {
		return 0
	}
	return mtu - overhead
}

// udpControlAttempts / udpControlTimeout govern the end-of-test control
// exchange over the (lossy) UDP path under test.
const (
	udpControlAttempts = 3
	udpControlTimeout  = 2 * time.Second
)

// exchangeUDPControl sends one control packet per attempt and retries
// when its result is lost. The server caches the session result so retries
// are idempotent. Late burst echoes and other non-JSON datagrams are drained
// within the same attempt, without sending additional control packets.
func exchangeUDPControl(conn *net.UDPConn, controlPacket []byte, result *common.TestResult) error {
	return exchangeUDPControlContext(context.Background(), conn, controlPacket, result)
}

// The caller owns this test socket. Closing it on caller cancellation
// interrupts the reply wait without allowing retries to extend the run.
func exchangeUDPControlContext(ctx context.Context, conn *net.UDPConn, controlPacket []byte, result *common.TestResult) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	stopCancellation := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancellation()
	resultBuffer := make([]byte, 65536)
	var lastErr error
	for attempt := 0; attempt < udpControlAttempts; attempt++ {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if _, err := conn.Write(controlPacket); err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return fmt.Errorf("failed to send control packet: %w", err)
		}

		deadline := time.Now().Add(udpControlTimeout)
		for {
			if err := conn.SetReadDeadline(deadline); err != nil {
				iqlog.Errorf("Error setting read deadline: %v", err)
			}
			n, _, err := conn.ReadFromUDP(resultBuffer)
			if err != nil {
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				lastErr = err
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return fmt.Errorf("failed to receive test result: %w", err)
			}
			if err := json.Unmarshal(resultBuffer[:n], result); err != nil {
				lastErr = err
				continue
			}
			return nil
		}
	}
	return fmt.Errorf("failed to receive test result after %d attempts: %w", udpControlAttempts, lastErr)
}

// stripBrackets returns host without surrounding IPv6 literal brackets.
func stripBrackets(host string) string {
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// udpNetworkFor returns "udp6" for an IPv6 literal (bracketed or not) and
// "udp4" otherwise.
func udpNetworkFor(host string) string {
	if isIPv6Host(stripBrackets(host)) {
		return "udp6"
	}
	return "udp4"
}

// effectiveMonitoringInterval returns the interval-metrics sampling period,
// clamped to at least one second: a zero or negative value panics in
// time.NewTicker and would stall auto-mode convergence.
func effectiveMonitoringInterval(testReq *common.TestRequest) time.Duration {
	if testReq.MonitoringInterval <= 0 {
		return time.Second
	}
	return time.Duration(testReq.MonitoringInterval) * time.Second
}

// isMessageTooLong reports whether a send failed because the datagram exceeds
// the MTU (EMSGSIZE), which with Don't-Fragment set is the kernel telling us
// the probe cannot traverse the path.
func isMessageTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}

// joinHostPort formats host:port correctly for IPv6 literals, tolerating
// inputs that are already bracketed (e.g. "[2001:db8::1]").
func joinHostPort(host string, port int) string {
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// isExpectedIPv6Failure identifies missing IPv6 connectivity for an IPv6
// literal. The same errno for IPv4 or a hostname remains a test failure.
func isExpectedIPv6Failure(addr string, err error) bool {
	return isIPv6Host(stripBrackets(addr)) && isIPv6ConnectionError(err)
}

func isIPv6ConnectionError(err error) bool {
	errorMsg := err.Error()
	return strings.Contains(errorMsg, "network is unreachable") ||
		strings.Contains(errorMsg, "no route to host") ||
		strings.Contains(errorMsg, "cannot assign requested address") ||
		strings.Contains(errorMsg, "address family not supported by protocol") ||
		strings.Contains(errorMsg, "no suitable IPv6 address found")
}

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunMSSClampTest(params common.MSSClampTestParams) (*common.TestResult, error) {
	return c.RunMSSClampTestWithProgress(params, nil)
}

// RunMSSClampTestWithProgress runs the TCP MSS probe with optional progress updates.
func (c *Client) RunMSSClampTestWithProgress(params common.MSSClampTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithMSSClampParams(params)

	return c.runMSSClampTestWithRequest(testReq, progressCallback)
}

// TestRequest entry points
func (c *Client) RunMSSClampTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	return c.runMSSClampTestWithRequest(testReq, progressCallback)
}

func (c *Client) runMSSClampTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.MSSClampTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	if testReq.Verbose {
		fmt.Printf("Starting MSS clamping detection test (Original MSS: %d, Max TTL: %d)\n", testReq.OriginalMSS, testReq.MaxTTL)
	}

	startTime := time.Now()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.MSSClampTest,
			Progress:    50.0,
			ElapsedTime: time.Since(startTime).Seconds(),
			Status:      "running",
		})
	}

	params := common.MSSClampTestParams{
		OriginalMSS: testReq.OriginalMSS,
		MaxTTL:      testReq.MaxTTL,
	}

	result, err := c.runMSSClampTestImpl(params)
	if err != nil {
		if progressCallback != nil {
			progressCallback(common.TestProgress{
				TestType:    common.MSSClampTest,
				Progress:    100.0,
				ElapsedTime: 0.0,
				Status:      "failed",
			})
		}
		return nil, fmt.Errorf("MSS clamping detection failed: %w", err)
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.MSSClampTest,
			Progress:    100.0,
			ElapsedTime: result.Duration,
			Status:      "completed",
		})
	}

	if testReq.Verbose {
		switch {
		case result.MSSClampDetected:
			fmt.Printf("MSS clamping detected at hop %d\n", result.MSSClampHop)

		default:
			fmt.Printf("No MSS clamping detected\n")
		}
	}

	return result, nil
}

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunDNSTest(params common.DNSTestParams) (*common.TestResult, error) {
	return c.RunDNSTestWithProgress(params, nil)
}

// RunDNSTestWithProgress times DNS queries for the requested record. The progress callback is optional.
func (c *Client) RunDNSTestWithProgress(params common.DNSTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithDNSParams(params)

	return c.runDNSTestWithRequest(testReq, progressCallback)
}

// TestRequest entry points
func (c *Client) RunDNSTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	return c.runDNSTestWithRequest(testReq, progressCallback)
}

// Bounds on request-count parameters: channels and goroutines are sized
// from them, so an unbounded API value could exhaust memory.
const (
	maxQueryCount = 100_000
	maxParallel   = 1_000
)

func validateQueryCounts(queries, serial, parallel int) error {
	if queries < 0 || queries > maxQueryCount {
		return fmt.Errorf("queries must be between 0 and %d", maxQueryCount)
	}
	if serial < 0 || serial > maxQueryCount {
		return fmt.Errorf("serial must be between 0 and %d", maxQueryCount)
	}
	if parallel < 0 || parallel > maxParallel {
		return fmt.Errorf("parallel must be between 0 and %d", maxParallel)
	}
	return nil
}

func (c *Client) runDNSTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	ctx := c.baseContext()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	if err := validateQueryCounts(testReq.Queries, testReq.Serial, testReq.Parallel); err != nil {
		return nil, err
	}

	recordType := strings.ToUpper(strings.TrimSpace(testReq.RecordType))
	if recordType == "" {
		recordType = "A"
	}
	switch recordType {
	case "A", "AAAA", "CNAME", "MX", "TXT", "NS":
	default:
		return nil, fmt.Errorf("unsupported DNS record type %q (supported: A, AAAA, CNAME, MX, TXT, NS)", testReq.RecordType)
	}
	recordName := dnsQueryName(testReq.DNSServerIP, testReq.RecordName)
	startTime := time.Now()

	var latencies []float64
	var errors []error
	successCount := 0

	if testReq.Verbose {
		fmt.Printf("Running DNS test: %d queries (%d serial, %d parallel) for %s %s against %s:%d\n",
			testReq.Queries, testReq.Serial, testReq.Parallel, testReq.RecordType, testReq.RecordName, testReq.DNSServerIP, testReq.DNSServerPort)
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.DNSTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	for i := 0; i < testReq.Serial && i < testReq.Queries; i++ {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		queryStart := time.Now()
		err := c.performDNSQuery(testReq, recordType, recordName)
		queryDuration := time.Since(queryStart)

		switch {
		case err != nil:
			errors = append(errors, err)
			if testReq.Verbose {
				fmt.Printf("Serial query %d failed: %v\n", i+1, err)
			}

		default:
			latencies = append(latencies, float64(queryDuration.Nanoseconds())/1000000)
			successCount++
			if testReq.Verbose {
				fmt.Printf("Serial query %d: %.2fms\n", i+1, float64(queryDuration.Nanoseconds())/1000000)
			}
		}

		if progressCallback != nil {
			completedQueries := i + 1
			progress := (float64(completedQueries) / float64(testReq.Queries)) * 100.0
			elapsed := time.Since(startTime).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.DNSTest,
				Progress:    progress,
				ElapsedTime: elapsed,
				PacketsSent: int64(completedQueries),
				Status:      "running",
			})
		}
	}

	remaining := testReq.Queries - testReq.Serial
	if remaining > 0 {
		var wg sync.WaitGroup
		resultsChan := make(chan float64, remaining)
		errorsChan := make(chan error, remaining)

		batchSize := testReq.Parallel
		if batchSize < 1 {
			batchSize = 1
		}
		for i := 0; i < remaining; i += batchSize {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			batchEnd := i + batchSize
			if batchEnd > remaining {
				batchEnd = remaining
			}

			for j := i; j < batchEnd; j++ {
				wg.Add(1)
				go func(queryNum int) {
					defer wg.Done()
					queryStart := time.Now()
					err := c.performDNSQuery(testReq, recordType, recordName)
					queryDuration := time.Since(queryStart)

					switch {
					case err != nil:
						errorsChan <- err
						if testReq.Verbose {
							fmt.Printf("Parallel query %d failed: %v\n", queryNum+testReq.Serial+1, err)
						}

					default:
						latency := float64(queryDuration.Nanoseconds()) / 1000000
						resultsChan <- latency
						if testReq.Verbose {
							fmt.Printf("Parallel query %d: %.2fms\n", queryNum+testReq.Serial+1, latency)
						}
					}

					if progressCallback != nil {
						completedQueries := testReq.Serial + queryNum + 1
						progress := (float64(completedQueries) / float64(testReq.Queries)) * 100.0
						elapsed := time.Since(startTime).Seconds()
						progressCallback(common.TestProgress{
							TestType:    common.DNSTest,
							Progress:    progress,
							ElapsedTime: elapsed,
							PacketsSent: int64(completedQueries),
							Status:      "running",
						})
					}
				}(j)
			}
			wg.Wait()
		}

		close(resultsChan)
		close(errorsChan)

		for latency := range resultsChan {
			latencies = append(latencies, latency)
			successCount++
		}

		for err := range errorsChan {
			errors = append(errors, err)
		}
		_ = errors
	}

	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	endTime := time.Now()
	duration := endTime.Sub(startTime).Seconds()

	result := &common.TestResult{
		Type:      common.DNSTest,
		StartTime: startTime,
		EndTime:   endTime,
		Duration:  duration,
	}

	applyLatencyStatistics(result, latencies)

	result.PacketsSent = int64(testReq.Queries)
	result.PacketsReceived = int64(successCount)
	if testReq.Queries > 0 {
		result.PacketLoss = float64(testReq.Queries-successCount) / float64(testReq.Queries) * 100
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.DNSTest,
			Progress:    100.0,
			ElapsedTime: duration,
			PacketsSent: int64(testReq.Queries),
			Status:      "completed",
		})
	}

	return result, nil
}

// dnsQueryTimeout bounds a single DNS query.
const dnsQueryTimeout = 5 * time.Second

// dnsQueryName makes the record name absolute when a specific DNS server is
// being measured. The Go resolver otherwise applies the local resolv.conf
// search list and ndots to an unrooted name, so one timed "query" became
// several sequential exchanges with the target (four for www.google.com in
// a Kubernetes pod with ndots:5), inflating latency and query counts.
func dnsQueryName(serverIP, name string) string {
	if serverIP == "" || name == "" || strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// dnsResolver sends every query to the configured DNS server and port,
// independently of the operating system's resolver configuration.
func dnsResolver(serverIP string, serverPort int) *net.Resolver {
	if serverIP == "" {
		d := net.DefaultResolver
		return &net.Resolver{PreferGo: d.PreferGo, StrictErrors: d.StrictErrors, Dial: d.Dial}
	}
	if serverPort <= 0 {
		serverPort = 53
	}
	target := joinHostPort(serverIP, serverPort)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: dnsQueryTimeout}
			return d.DialContext(ctx, network, target)
		},
	}
}

func (c *Client) performDNSQuery(testReq *common.TestRequest, recordType string, recordName string) error {
	ctx, cancel := context.WithTimeout(c.baseContext(), dnsQueryTimeout)
	defer cancel()
	r := dnsResolver(testReq.DNSServerIP, testReq.DNSServerPort)
	switch strings.ToUpper(recordType) {
	case "A":
		_, err := r.LookupIP(ctx, "ip4", recordName)
		return err
	case "AAAA":
		_, err := r.LookupIP(ctx, "ip6", recordName)
		return err
	case "CNAME":
		_, err := r.LookupCNAME(ctx, recordName)
		return err
	case "MX":
		_, err := r.LookupMX(ctx, recordName)
		return err
	case "TXT":
		_, err := r.LookupTXT(ctx, recordName)
		return err
	case "NS":
		_, err := r.LookupNS(ctx, recordName)
		return err
	default:
		return fmt.Errorf("unsupported DNS record type: %s", recordType)
	}
}

type httpRequestResult struct {
	TotalTime        float64
	DNSLookupTime    float64
	TCPConnectTime   float64
	TLSHandshakeTime float64
	StatusCode       int
	ResponseSize     int64
	RequestSize      int64
	Error            error
}

// httpClientTimeout bounds one HTTP request including its body.
const httpClientTimeout = 30 * time.Second

// newHTTPTestClient returns a client private to one test run. Each sample
// uses a cold connection so its phase times cover DNS, connect, TLS and the
// exchange. Private transports isolate parallel requests and trace hooks.
func newHTTPTestClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	return &http.Client{Transport: transport, Timeout: httpClientTimeout}
}

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunHTTPTest(params common.HTTPTestParams) (*common.TestResult, error) {
	return c.RunHTTPTestWithProgress(params, nil)
}

// RunHTTPTestWithProgress times HTTP requests to the configured URL. The progress callback is optional.
func (c *Client) RunHTTPTestWithProgress(params common.HTTPTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithHTTPParams(params)

	return c.runHTTPTestWithRequest(testReq, progressCallback)
}

// TestRequest entry points
func (c *Client) RunHTTPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	return c.runHTTPTestWithRequest(testReq, progressCallback)
}

func (c *Client) runHTTPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	ctx := c.baseContext()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	if err := validateQueryCounts(testReq.Queries, testReq.Serial, testReq.Parallel); err != nil {
		return nil, err
	}
	startTime := time.Now()

	var latencies []float64
	var errors []error
	var httpResults []*httpRequestResult
	successCount := 0

	if testReq.Verbose {
		fmt.Printf("Running HTTP test: %d requests (%d serial, %d parallel) %s %s\n",
			testReq.Queries, testReq.Serial, testReq.Parallel, testReq.Method, testReq.URL)
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.HTTPTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	var payload []byte
	switch {
	case testReq.PayloadFile != "":
		var err error
		payload, err = os.ReadFile(testReq.PayloadFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read payload file: %w", err)
		}

	case testReq.Payload != "":
		payload = []byte(testReq.Payload)
	}

	client := newHTTPTestClient()
	defer client.CloseIdleConnections()

	for i := 0; i < testReq.Serial && i < testReq.Queries; i++ {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		result := c.performHTTPRequest(client, testReq.Method, testReq.URL, payload)

		switch {
		case result.Error != nil:
			errors = append(errors, result.Error)
			if testReq.Verbose {
				fmt.Printf("Serial request %d failed: %v\n", i+1, result.Error)
			}

		default:
			latencies = append(latencies, result.TotalTime)
			httpResults = append(httpResults, result)
			successCount++
			if testReq.Verbose {
				fmt.Printf("Serial request %d: %.2fms (status: %d)\n", i+1, result.TotalTime, result.StatusCode)
			}
		}

		if progressCallback != nil {
			completedRequests := i + 1
			progress := (float64(completedRequests) / float64(testReq.Queries)) * 100.0
			elapsed := time.Since(startTime).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.HTTPTest,
				Progress:    progress,
				ElapsedTime: elapsed,
				PacketsSent: int64(completedRequests),
				Status:      "running",
			})
		}
	}

	remaining := testReq.Queries - testReq.Serial
	if remaining > 0 {
		var wg sync.WaitGroup
		resultsChan := make(chan *httpRequestResult, remaining)
		errorsChan := make(chan error, remaining)

		batchSize := testReq.Parallel
		if batchSize < 1 {
			batchSize = 1
		}
		for i := 0; i < remaining; i += batchSize {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			batchEnd := i + batchSize
			if batchEnd > remaining {
				batchEnd = remaining
			}

			for j := i; j < batchEnd; j++ {
				wg.Add(1)
				go func(queryNum int) {
					defer wg.Done()
					result := c.performHTTPRequest(client, testReq.Method, testReq.URL, payload)

					switch {
					case result.Error != nil:
						errorsChan <- result.Error
						if testReq.Verbose {
							fmt.Printf("Parallel request %d failed: %v\n", queryNum+testReq.Serial+1, result.Error)
						}

					default:
						resultsChan <- result
						if testReq.Verbose {
							fmt.Printf("Parallel request %d: %.2fms (status: %d)\n", queryNum+testReq.Serial+1, result.TotalTime, result.StatusCode)
						}
					}

					if progressCallback != nil {
						completedRequests := testReq.Serial + queryNum + 1
						progress := (float64(completedRequests) / float64(testReq.Queries)) * 100.0
						elapsed := time.Since(startTime).Seconds()
						progressCallback(common.TestProgress{
							TestType:    common.HTTPTest,
							Progress:    progress,
							ElapsedTime: elapsed,
							PacketsSent: int64(completedRequests),
							Status:      "running",
						})
					}
				}(j)
			}
			wg.Wait()
		}

		close(resultsChan)
		close(errorsChan)

		for result := range resultsChan {
			latencies = append(latencies, result.TotalTime)
			httpResults = append(httpResults, result)
			successCount++
		}

		for err := range errorsChan {
			errors = append(errors, err)
		}
		_ = errors
	}

	endTime := time.Now()
	duration := endTime.Sub(startTime).Seconds()

	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	result := &common.TestResult{
		Type:      common.HTTPTest,
		StartTime: startTime,
		EndTime:   endTime,
		Duration:  duration,
	}

	applyLatencyStatistics(result, latencies)

	if len(httpResults) > 0 {
		var dnsLookupTimes, tcpConnectTimes, tlsHandshakeTimes []float64
		var statusCodes []int
		var responseSizes, requestSizes []int64

		for _, httpRes := range httpResults {
			if httpRes.DNSLookupTime > 0 {
				dnsLookupTimes = append(dnsLookupTimes, httpRes.DNSLookupTime)
			}
			if httpRes.TCPConnectTime > 0 {
				tcpConnectTimes = append(tcpConnectTimes, httpRes.TCPConnectTime)
			}
			if httpRes.TLSHandshakeTime > 0 {
				tlsHandshakeTimes = append(tlsHandshakeTimes, httpRes.TLSHandshakeTime)
			}
			statusCodes = append(statusCodes, httpRes.StatusCode)
			responseSizes = append(responseSizes, httpRes.ResponseSize)
			requestSizes = append(requestSizes, httpRes.RequestSize)
		}

		if len(dnsLookupTimes) > 0 {
			sum := 0.0
			for _, t := range dnsLookupTimes {
				sum += t
			}
			result.DNSLookupTime = sum / float64(len(dnsLookupTimes))
		}

		if len(tcpConnectTimes) > 0 {
			sum := 0.0
			for _, t := range tcpConnectTimes {
				sum += t
			}
			result.TCPConnectTime = sum / float64(len(tcpConnectTimes))
		}

		if len(tlsHandshakeTimes) > 0 {
			sum := 0.0
			for _, t := range tlsHandshakeTimes {
				sum += t
			}
			result.TLSHandshakeTime = sum / float64(len(tlsHandshakeTimes))
		}

		if len(statusCodes) > 0 {
			statusCodeMap := make(map[int]int)
			for _, code := range statusCodes {
				statusCodeMap[code]++
			}

			var mostCommonCode int
			var maxCount int
			for code, count := range statusCodeMap {
				if count > maxCount {
					maxCount = count
					mostCommonCode = code
				}
			}
			result.HTTPStatusCode = mostCommonCode
		}

		if len(responseSizes) > 0 {
			var totalResponseSize int64
			for _, size := range responseSizes {
				totalResponseSize += size
			}
			result.ResponseSize = totalResponseSize / int64(len(responseSizes))
		}

		if len(requestSizes) > 0 {
			var totalRequestSize int64
			for _, size := range requestSizes {
				totalRequestSize += size
			}
			result.RequestSize = totalRequestSize / int64(len(requestSizes))
		}

		// Average per-request transfer rates over complete transactions.
		var rateSum float64
		var rated int
		for _, httpRes := range httpResults {
			if httpRes.TotalTime > 0 {
				rateSum += common.BytesToMbps(httpRes.ResponseSize+httpRes.RequestSize, httpRes.TotalTime/1000)
				rated++
			}
			result.BytesSent += httpRes.RequestSize
			result.BytesReceived += httpRes.ResponseSize
		}
		if rated > 0 {
			result.MeanThroughput = rateSum / float64(rated)
		}
	}

	result.PacketsSent = int64(testReq.Queries)
	result.PacketsReceived = int64(successCount)
	if testReq.Queries > 0 {
		result.PacketLoss = float64(testReq.Queries-successCount) / float64(testReq.Queries) * 100
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.HTTPTest,
			Progress:    100.0,
			ElapsedTime: duration,
			PacketsSent: int64(testReq.Queries),
			Status:      "completed",
		})
	}

	return result, nil
}

func (c *Client) performHTTPRequest(client *http.Client, method, url string, payload []byte) *httpRequestResult {
	result := &httpRequestResult{}

	// httptrace hooks may run concurrently on transport goroutines, including
	// after request completion. Keep timings under a lock, snapshot them into
	// the result once, and ignore subsequent hooks.
	var (
		traceMu                      sync.Mutex
		traceDone                    bool
		dnsStart, tcpStart, tlsStart time.Time
		dnsMs, tcpMs, tlsMs          float64
		reused                       bool
	)
	mark := func(start *time.Time) {
		traceMu.Lock()
		if !traceDone {
			*start = time.Now()
		}
		traceMu.Unlock()
	}
	measure := func(start *time.Time, dst *float64) {
		traceMu.Lock()
		if !traceDone && !start.IsZero() {
			*dst = float64(time.Since(*start).Nanoseconds()) / 1000000
		}
		traceMu.Unlock()
	}

	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { mark(&dnsStart) },
		DNSDone:           func(httptrace.DNSDoneInfo) { measure(&dnsStart, &dnsMs) },
		ConnectStart:      func(string, string) { mark(&tcpStart) },
		ConnectDone:       func(string, string, error) { measure(&tcpStart, &tcpMs) },
		TLSHandshakeStart: func() { mark(&tlsStart) },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { measure(&tlsStart, &tlsMs) },
		GotConn: func(info httptrace.GotConnInfo) {
			traceMu.Lock()
			if !traceDone {
				reused = info.Reused
			}
			traceMu.Unlock()
		},
	}

	var req *http.Request
	var err error

	switch {
	case len(payload) > 0:

		req, err = http.NewRequestWithContext(c.baseContext(), method, url, bytes.NewReader(payload))
		result.RequestSize = int64(len(payload))

	default:
		req, err = http.NewRequestWithContext(c.baseContext(), method, url, nil)
		result.RequestSize = 0
	}

	if err != nil {
		result.Error = err
		return result
	}

	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	if len(payload) > 0 {
		req.Header.Set("Content-Type", "application/octet-stream")
	}

	snapshot := func() {
		traceMu.Lock()
		traceDone = true
		result.DNSLookupTime = dnsMs
		if !reused {
			result.TCPConnectTime = tcpMs
			result.TLSHandshakeTime = tlsMs
		}
		traceMu.Unlock()
	}

	requestStart := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		result.TotalTime = float64(time.Since(requestStart).Nanoseconds()) / 1000000
		snapshot()
		result.Error = err
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode

	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPResponseBodyBytes))

	result.TotalTime = float64(time.Since(requestStart).Nanoseconds()) / 1000000
	snapshot()
	if err != nil {
		result.Error = err
		return result
	}

	result.ResponseSize = n

	if resp.StatusCode >= http.StatusBadRequest {
		result.Error = fmt.Errorf("server returned HTTP %s", resp.Status)
	}

	return result
}

// maxHTTPResponseBodyBytes caps how much of a response body is read into
// memory so a huge (or malicious) response cannot exhaust client memory.
var maxHTTPResponseBodyBytes int64 = 100 * 1024 * 1024

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunQoSTest(params common.QoSTestParams) (*common.TestResult, error) {
	return c.RunQoSTestWithProgress(params, nil)
}

// RunQoSTestWithProgress measures DSCP handling on the UDP path with optional progress updates.
func (c *Client) RunQoSTestWithProgress(params common.QoSTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithQoSParams(params)

	return c.runQoSTestWithRequest(testReq, progressCallback)
}

// TestRequest entry points
func (c *Client) RunQoSTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	return c.runQoSTestWithRequest(testReq, progressCallback)
}

func (c *Client) runQoSTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	startTime := time.Now()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.QoSTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	var lastErr error

	perAddress := make(map[string]interface{})
	headlineAddr := ""

	for i, addr := range addresses {
		if progressCallback != nil {
			progress := (float64(i) / float64(len(addresses))) * 90.0
			elapsed := time.Since(startTime).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.QoSTest,
				Progress:    progress,
				ElapsedTime: elapsed,
				Status:      "running",
			})
		}

		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		result, err := c.runQoSTestSingleAddress(&addrTestReq)

		if err != nil {
			lastErr = err
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error running QoS test on address %s: %v", addr, err)
			}
			continue
		}

		result.Address = addr
		perAddress[addr] = result.QoSResults
		switch {
		case combinedResult == nil:
			combinedResult = result
			headlineAddr = addr

		default:
			if qosAllMatched(combinedResult) && !qosAllMatched(result) {
				combinedResult.QoSResults = result.QoSResults
				combinedResult.MeanThroughput = result.MeanThroughput
				headlineAddr = addr
			}
			combinedResult.BytesSent += result.BytesSent
			combinedResult.BytesReceived += result.BytesReceived
			combinedResult.PacketsSent += result.PacketsSent
			combinedResult.PacketsReceived += result.PacketsReceived

			if result.Duration > combinedResult.Duration {
				combinedResult.Duration = result.Duration
			}
		}
	}

	if combinedResult != nil && len(perAddress) > 1 {
		merged := make(map[string]interface{}, len(combinedResult.QoSResults)+2)
		for k, v := range combinedResult.QoSResults {
			merged[k] = v
		}
		merged["per_address"] = perAddress
		merged["headline_address"] = headlineAddr
		combinedResult.QoSResults = merged
		combinedResult.Address = headlineAddr
	}

	if combinedResult == nil {
		if progressCallback != nil {
			elapsed := time.Since(startTime).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.QoSTest,
				Progress:    100.0,
				ElapsedTime: elapsed,
				Status:      "failed",
			})
		}
		return nil, fmt.Errorf("QoS test failed on all addresses: %v", lastErr)
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.QoSTest,
			Progress:    100.0,
			ElapsedTime: combinedResult.Duration,
			Status:      "completed",
		})
	}

	return combinedResult, nil
}

func (c *Client) runQoSTestSingleAddress(testReq *common.TestRequest) (*common.TestResult, error) {
	switch testReq.Mode {
	case "disabled":
		return nil, fmt.Errorf("QoS testing is disabled")
	case "default":
		return c.runQoSDefaultMode(testReq)
	case "specific":
		return c.runQoSSpecificMode(testReq)
	case "full":
		return c.runQoSFullMode(testReq)
	default:
		return nil, fmt.Errorf("invalid QoS mode: %s", testReq.Mode)
	}
}

func (c *Client) runQoSDefaultMode(testReq *common.TestRequest) (*common.TestResult, error) {
	result := &common.TestResult{
		Type:       common.QoSTest,
		StartTime:  time.Now(),
		QoSResults: make(map[string]interface{}),
	}

	switch {
	case testReq.NumDSCPPackets > 0:
		burstRes, err := c.runQoSBurst(testReq, qoSDSCPValues(testReq.AllDSCP))
		if err != nil {
			return nil, fmt.Errorf("QoS burst run failed: %w", err)
		}
		result.QoSResults["burst"] = burstRes
		applyBurstAggregates(result, burstRes)

	default:

		dscpValues := common.MajorDSCPValues
		qosResults := make(map[string]interface{})
		succeeded := 0
		var lastErr error

		for _, dscp := range dscpValues {
			testResult, err := c.runSingleQoSTest(testReq, dscp)
			if err != nil {
				lastErr = err
				iqlog.Debugf("QoS test failed for DSCP %d: %v", dscp, err)
				continue
			}
			succeeded++

			qosResults[fmt.Sprintf("dscp_%d", dscp)] = map[string]interface{}{
				"dscp_sent":       testResult.DSCPSent,
				"dscp_received":   testResult.DSCPReceived,
				"dscp_remarked":   testResult.DSCPRemarked,
				"dscp_not_marked": testResult.DSCPNotMarked,
				"throughput":      testResult.MeanThroughput,
				"packet_loss":     testResult.PacketLoss,
			}

			result.BytesSent += testResult.BytesSent
			result.BytesReceived += testResult.BytesReceived
			result.PacketsSent += testResult.PacketsSent
			result.PacketsReceived += testResult.PacketsReceived
		}

		if succeeded == 0 {
			return nil, fmt.Errorf("QoS test failed for every DSCP value: %w", lastErr)
		}

		result.QoSResults = qosResults

		result.DSCPSent = -1
		result.DSCPReceived = -1
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

	if result.BytesSent > 0 {
		result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
	}

	return result, nil
}

func (c *Client) runQoSSpecificMode(testReq *common.TestRequest) (*common.TestResult, error) {
	if testReq.DSCP < 0 || testReq.DSCP > 63 {
		return nil, fmt.Errorf("invalid DSCP value %d: must be between 0 and 63", testReq.DSCP)
	}

	result := &common.TestResult{
		Type:       common.QoSTest,
		StartTime:  time.Now(),
		QoSResults: make(map[string]interface{}),
	}

	switch {
	case testReq.NumDSCPPackets > 0:
		burstRes, err := c.runQoSBurst(testReq, []int{testReq.DSCP})
		if err != nil {
			return nil, fmt.Errorf("QoS burst run failed: %w", err)
		}
		result.QoSResults["burst"] = burstRes
		applyBurstAggregates(result, burstRes)

	default:

		testResult, err := c.runSingleQoSTest(testReq, testReq.DSCP)
		if err != nil {
			return nil, err
		}
		return testResult, nil
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

	return result, nil
}

// qosAllMatched reports whether a QoS result's burst report found every
// DSCP value delivered unchanged; results without a burst report count as
// matched so they never displace one that found remarking.
func qosAllMatched(result *common.TestResult) bool {
	burst, ok := result.QoSResults["burst"].(map[string]interface{})
	if !ok {
		return true
	}
	matched, ok := burst["all_matched"].(bool)
	return !ok || matched
}

// qoSDSCPValues selects the DSCP value set for QoS burst testing: all 64
// values when allDSCP is set, otherwise the 21 standard PHB values.
func qoSDSCPValues(allDSCP bool) []int {
	if allDSCP {
		return common.AllDSCPValues
	}
	return common.StandardPHBDSCPValues
}

// computeAllMatched reports whether every DSCP value in dscpValues has a
// matching stat whose Matched count equals the true send count, with no
// remarked or unknown packets. A missing stat for any sent value, an empty
// dscpValues, or an absent match slice yields false.
func computeAllMatched(dscpValues []int, sentPerDSCP map[int]int, match []common.DSCPMatchStat) bool {
	if len(dscpValues) == 0 {
		return false
	}
	stats := make(map[int]common.DSCPMatchStat, len(match))
	for _, m := range match {
		stats[m.DSCP] = m
	}
	for _, dv := range dscpValues {
		st, ok := stats[dv]
		if !ok {
			return false
		}
		if st.Matched != sentPerDSCP[dv] || st.Remarked != 0 || st.Unknown != 0 {
			return false
		}
	}
	return true
}

// applyBurstAggregates surfaces the burst test's packet and byte counters
// onto the top-level result so the display can render real totals instead of
// zeros. QoSResults values may arrive as float64 after a JSON round trip, so
// each key is coerced defensively via the encode/decode idiom used for
// dscp_match; a missing key leaves the counter at zero. Because one burst run
// covers many DSCP values, no single DSCP value is claimed: DSCPSent and
// DSCPReceived are set to -1 (the renderers skip negative DSCP rows) and
// DSCPRemarked is cleared. MeanThroughput is computed by the caller.
func applyBurstAggregates(result *common.TestResult, burstRes map[string]interface{}) {
	if result == nil || burstRes == nil {
		return
	}
	result.PacketsSent = int64(burstInt(burstRes["packets_sent"]))
	result.PacketsReceived = int64(burstInt(burstRes["packets_received"]))
	result.BytesSent = int64(burstInt(burstRes["bytes_sent"]))
	result.BytesReceived = int64(burstInt(burstRes["bytes_received"]))
	result.DSCPSent = -1
	result.DSCPReceived = -1
	result.DSCPRemarked = false
}

// burstInt coerces a QoSResults entry to int. Burst counters are ints
// in-process but may surface as float64 (or another JSON number form) after a
// decode; a typed int is taken directly, anything else goes through the
// encode/decode round trip, and a nil or non-numeric entry yields 0.
func burstInt(v interface{}) int {
	if n, ok := v.(int); ok {
		return n
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	var n int
	if err := json.Unmarshal(encoded, &n); err != nil {
		return 0
	}
	return n
}

// runQoSBurst sends NumDSCPPackets bursts, each carrying one packet per value
// in dscpValues, and returns the burst aggregates and per-DSCP match report.
func (c *Client) runQoSBurst(testReq *common.TestRequest, dscpValues []int) (map[string]interface{}, error) {
	if len(dscpValues) == 0 {
		return nil, fmt.Errorf("no DSCP values to test")
	}
	N := testReq.NumDSCPPackets
	if N <= 0 {
		N = 8
	}

	if maxBursts := common.MaxQoSBurstPackets / len(dscpValues); N > maxBursts {
		iqlog.Warnf("QoS burst: num-dscp-packets %d exceeds the %d-packet session limit for %d DSCP values; using %d bursts", N, common.MaxQoSBurstPackets, len(dscpValues), maxBursts)
		N = maxBursts
	}

	serverAddr := joinHostPort(testReq.ServerAddr, testReq.ServerUDPPort)
	network := udpNetworkFor(testReq.ServerAddr)
	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}
	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(1024 * 1024)
	_ = conn.SetWriteBuffer(1024 * 1024)

	var sentCount int
	sentPerDSCP := make(map[int]int, len(dscpValues))

	markFailed := 0
	refused := make(map[int]bool)
	var totalToSend int = N * len(dscpValues)
	uniq := uint64(time.Now().UnixNano())
	var echoedMu sync.Mutex
	var echoed []common.PacketInfo
	var recvBytes int

	_ = conn.SetReadDeadline(time.Now().Add(0))
	senderDone := make(chan struct{})
	doneRecv := make(chan struct{})
	go func() {
		defer close(doneRecv)
		buf := make([]byte, 2048)
		recvSeqPerBurst := make(map[int]int)
		lastArrival := time.Now()
		for {
			_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					echoedMu.Lock()
					done := len(echoed) >= totalToSend
					echoedMu.Unlock()
					if done {
						return
					}
					select {
					case <-senderDone:

						if time.Since(lastArrival) >= burstEchoIdle {
							return
						}
						continue
					default:
						continue
					}
				}
				return
			}
			lastArrival = time.Now()
			if n >= 24 {
				seq := int(binary.BigEndian.Uint32(buf[0:4]))
				flags := binary.BigEndian.Uint32(buf[4:8])
				if flags&common.FlagQoSBurst == 0 {
					continue
				}
				burstIdx := int(binary.BigEndian.Uint32(buf[8:12]))
				dscpVal := int(binary.BigEndian.Uint32(buf[12:16]))
				id := binary.BigEndian.Uint64(buf[16:24])
				echoedMu.Lock()
				recvSeq := recvSeqPerBurst[burstIdx]
				recvSeqPerBurst[burstIdx] = recvSeq + 1
				recvBytes += n
				echoed = append(echoed, common.PacketInfo{
					ID:         id,
					DSCP:       dscpVal,
					BurstIndex: burstIdx,
					SendSeq:    seq,
					RecvSeq:    recvSeq,
				})
				done := len(echoed) >= totalToSend
				echoedMu.Unlock()
				if done {
					return
				}
			}
		}
	}()

	header := make([]byte, 24)
	for b := 0; b < N; b++ {
		for i, dv := range dscpValues {
			seq := i
			uniq++
			binary.BigEndian.PutUint32(header[0:4], uint32(seq))
			binary.BigEndian.PutUint32(header[4:8], common.FlagQoSBurst)
			binary.BigEndian.PutUint32(header[8:12], uint32(b))
			binary.BigEndian.PutUint32(header[12:16], uint32(dv))
			binary.BigEndian.PutUint64(header[16:24], uniq)
			if markErr := c.setDSCP(conn, dv, network); markErr != nil {
				if markFailed == 0 {
					iqlog.Warnf("QoS burst: could not mark packets with DSCP %d (%v); values that fail are reported as not marked", dv, markErr)
				}
				markFailed++
				refused[dv] = true
			}
			_, err := conn.Write(header)
			if err != nil {
				close(senderDone)
				return nil, fmt.Errorf("failed to send burst packet: %w", err)
			}
			sentPerDSCP[dv]++
			sentCount++
		}

		if b < N-1 {
			time.Sleep(burstInterGap)
		}
	}
	close(senderDone)

	timeout := time.After(burstEchoWait)
	select {
	case <-doneRecv:
	case <-timeout:
		_ = conn.SetReadDeadline(time.Now())
		<-doneRecv
	}

	echoedMu.Lock()
	echoedSnapshot := append([]common.PacketInfo(nil), echoed...)
	echoCount := len(echoed)
	recvBytesTotal := recvBytes
	echoedMu.Unlock()

	control := common.NewUDPControlPacket(uint32(sentCount), 0)

	if err := c.setDSCP(conn, 0, network); err != nil {
		iqlog.Warnf("QoS burst: could not reset DSCP before the control packet: %v", err)
	}

	// Drain late burst echoes and retry a lost control datagram; the server
	// caches its result. Publish the exchange outcome explicitly: a missing
	// reply is a transport failure, not evidence of unsupported server
	// features.
	var serverQoS map[string]interface{}
	var serverResult common.TestResult
	serverReport := common.ServerReportUnavailable
	switch err := exchangeUDPControlContext(c.baseContext(), conn, control, &serverResult); {
	case err != nil:
		iqlog.Debugf("QoS burst: no server result: %v", err)

	case serverResult.QoSResults != nil:
		serverQoS = serverResult.QoSResults
		serverReport = common.ServerReportMissingMatch

	default:

		serverReport = common.ServerReportMissingMatch
	}

	sum := common.AnalyzeOrdering(echoedSnapshot)
	clientOrder := map[string]int{
		"total":              sum.Total,
		"out_of_order":       sum.OutOfOrder,
		"priority_scheduled": sum.PriorityScheduled,
		"misordered":         sum.Misordered,
	}

	out := make(map[string]interface{})
	out["ordering_client"] = clientOrder
	if serverQoS != nil {
		if v, ok := serverQoS["ordering_server"]; ok {
			out["ordering_server"] = v
		}
	}

	allMatched := false
	if serverQoS != nil {
		if raw, ok := serverQoS["dscp_match"]; ok {
			var stats []common.DSCPMatchStat
			switch typed, ok := raw.([]common.DSCPMatchStat); {
			case ok:
				stats = typed

			default:
				var rows []common.DSCPMatchCompactRow
				switch typedRows, ok := raw.([]common.DSCPMatchCompactRow); {
				case ok:
					rows = typedRows

				default:
					encoded, encErr := json.Marshal(raw)
					switch {
					case encErr != nil:
						iqlog.Debugf("QoS burst: ignoring malformed dscp_match payload: %v", encErr)

					default:
						if err := json.Unmarshal(encoded, &rows); err != nil {
							rows = nil
							iqlog.Debugf("QoS burst: ignoring malformed dscp_match payload: %v", err)
						}
					}
				}
				stats = common.DecodeDSCPMatch(rows)
			}
			if len(stats) > 0 {
				for i := range stats {
					stats[i].Sent = sentPerDSCP[stats[i].DSCP]
				}
				if attributeUnmarked(stats, refused, dscpMayBeIgnored) {
					iqlog.Warnf("QoS burst: none of the DSCP values asked for arrived. This system ignores the DSCP a program sets, so the packets left unmarked and the result says nothing about the path; run the test from Linux, macOS or FreeBSD")
				}
				out["dscp_match"] = stats
				allMatched = computeAllMatched(dscpValues, sentPerDSCP, stats)
				serverReport = common.ServerReportOK
			}
		}
	}

	out["server_report"] = serverReport
	out["all_matched"] = allMatched

	if echoCount == 0 {
		return nil, fmt.Errorf("no burst packets were echoed by the server (%d sent)", sentCount)
	}

	if markFailed > 0 {
		out["marking_failed"] = markFailed
	}

	out["packets_sent"] = sentCount
	out["packets_received"] = echoCount
	out["bytes_sent"] = sentCount * 24
	out["bytes_received"] = recvBytesTotal
	return out, nil
}

func (c *Client) runQoSFullMode(testReq *common.TestRequest) (*common.TestResult, error) {
	result := &common.TestResult{
		Type:       common.QoSTest,
		StartTime:  time.Now(),
		QoSResults: make(map[string]interface{}),
	}

	switch {
	case testReq.NumDSCPPackets > 0:
		burstRes, err := c.runQoSBurst(testReq, qoSDSCPValues(testReq.AllDSCP))
		if err != nil {
			return nil, fmt.Errorf("QoS burst run failed: %w", err)
		}
		result.QoSResults["burst"] = burstRes
		applyBurstAggregates(result, burstRes)

	default:

		dscpValues := common.MajorDSCPValues
		qosResults := make(map[string]interface{})
		succeeded := 0
		var lastErr error

		for _, dscp := range dscpValues {
			testResult, err := c.runSingleQoSTest(testReq, dscp)
			if err != nil {
				lastErr = err
				iqlog.Debugf("QoS test failed for DSCP %d: %v", dscp, err)
				continue
			}
			succeeded++

			qosResults[fmt.Sprintf("dscp_%d", dscp)] = map[string]interface{}{
				"dscp_sent":       testResult.DSCPSent,
				"dscp_received":   testResult.DSCPReceived,
				"dscp_remarked":   testResult.DSCPRemarked,
				"dscp_not_marked": testResult.DSCPNotMarked,
				"throughput":      testResult.MeanThroughput,
				"packet_loss":     testResult.PacketLoss,
				"latency":         testResult.MeanLatency,
				"jitter":          testResult.MeanJitter,
			}

			result.BytesSent += testResult.BytesSent
			result.BytesReceived += testResult.BytesReceived
			result.PacketsSent += testResult.PacketsSent
			result.PacketsReceived += testResult.PacketsReceived
		}

		if succeeded == 0 {
			return nil, fmt.Errorf("QoS test failed for every DSCP value: %w", lastErr)
		}

		result.QoSResults = qosResults

		result.DSCPSent = -1
		result.DSCPReceived = -1
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

	if result.BytesSent > 0 {
		result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
	}

	return result, nil
}

// runSingleQoSTest streams marked UDP packets for testReq.Duration seconds at
// testReq.Bandwidth Mbps with the given DSCP to the request's server address.
func (c *Client) runSingleQoSTest(testReq *common.TestRequest, dscp int) (*common.TestResult, error) {
	if dscp < 0 || dscp > 63 {
		return nil, fmt.Errorf("invalid DSCP value %d: must be between 0 and 63", dscp)
	}
	duration := testReq.Duration
	bandwidth := testReq.Bandwidth
	if bandwidth <= 0 {
		return nil, fmt.Errorf("QoS bandwidth must be greater than 0 Mbps (got %d)", bandwidth)
	}

	packetSize := 1000
	serverAddr := joinHostPort(testReq.ServerAddr, testReq.ServerUDPPort)
	network := udpNetworkFor(testReq.ServerAddr)

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	markErr := c.setDSCP(conn, dscp, network)
	if markErr != nil {
		iqlog.Warnf("QoS: could not mark packets with DSCP %d: %v", dscp, markErr)
	}
	marked := markErr == nil && (dscp == 0 || !dscpMayBeIgnored)

	iqlog.Debugf("QoS: Connected to %s with DSCP %d", serverAddr, dscp)

	result := &common.TestResult{
		Type:         common.QoSTest,
		StartTime:    time.Now(),
		DSCPSent:     dscp,
		DSCPReceived: -1,
		DSCPRemarked: false,
	}

	packet := make([]byte, packetSize)
	if _, err := rand.Read(packet[8:]); err != nil {
		iqlog.Errorf("Error generating random data: %v", err)
	}

	packetDelay := common.UDPPacketDelay(bandwidth, packetSize)

	bytesSent := int64(0)
	packetsSent := uint32(0)

	ctx, cancel := context.WithTimeout(c.baseContext(), time.Duration(duration)*time.Second)
	defer cancel()

	ticker := time.NewTicker(packetDelay)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			iqlog.Debugf("QoS: Test completed, sent %d packets (%d bytes) with DSCP %d", packetsSent, bytesSent, dscp)

			result.EndTime = time.Now()
			result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

			controlPacket := common.NewUDPControlPacket(packetsSent, uint32(dscp))

			var serverResult common.TestResult
			if err := exchangeUDPControlContext(c.baseContext(), conn, controlPacket, &serverResult); err != nil {
				return nil, err
			}

			result.BytesSent = bytesSent
			result.PacketsSent = int64(packetsSent)
			result.BytesReceived = serverResult.BytesReceived
			result.PacketsReceived = serverResult.PacketsReceived
			result.DSCPReceived = serverResult.DSCPReceived

			result.DSCPRemarked, result.DSCPNotMarked = dscpOutcome(dscp, result.DSCPReceived, marked)

			if result.PacketsSent > 0 {
				result.PacketLoss = float64(result.PacketsSent-result.PacketsReceived) / float64(result.PacketsSent) * 100
			}

			receivedMbps := common.BytesToMbps(result.BytesReceived, result.Duration)
			result.MinThroughput = receivedMbps
			result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
			result.MedianThroughput = receivedMbps
			result.MaxThroughput = receivedMbps

			return result, nil

		case <-ticker.C:

			due := common.UDPPacketsDue(time.Since(result.StartTime), packetDelay, packetsSent)
			for i := 0; i < due; i++ {
				common.StampUDPDataPacket(packet, packetsSent)

				n, err := conn.Write(packet)
				if err != nil {
					return nil, fmt.Errorf("failed to send packet: %w", err)
				}

				bytesSent += int64(n)
				packetsSent++
			}
		}
	}
}

// StartPCAPCapture captures the test traffic to outputFile, headers only
// unless --pcap-full-packets is set.
func (c *Client) StartPCAPCapture(outputFile string, enabledTests []common.TestType) error {
	return c.startPCAP(outputFile, nil, enabledTests, c.pcapSnapLen())
}

// StartPCAPRing starts a rotating capture within rot's byte budget.
// The CLI pins segments for problems and investigations. Headers-only
// capture is the default to limit copying and I/O while measuring traffic;
// --pcap-full-packets retains complete payloads.
func (c *Client) StartPCAPRing(rot pcap.RotationConfig, enabledTests []common.TestType) error {
	return c.startPCAP("", &rot, enabledTests, c.pcapSnapLen())
}

// pcapSnapLen is the snapshot length of every client capture: headers only
// unless --pcap-full-packets is set (see pcap.SnapLenFor).
func (c *Client) pcapSnapLen() int {
	full := false
	if fc, ok := c.config.(common.PCAPFullPacketsConfig); ok {
		full = fc.RequestPCAPFullPackets()
	}
	return pcap.SnapLenFor(full)
}

// PinPCAPCapture keeps the rotating capture's segments with packets between
// from and to (see pcap.PacketCapture.Pin). It does nothing without a
// rotating capture.
func (c *Client) PinPCAPCapture(from, to time.Time, class pcap.PinClass, reason string) {
	if c.pcapCapture != nil {
		c.pcapCapture.Pin(from, to, class, reason, "")
	}
}

// SyncPCAPCapture flushes the running capture and returns its files (see
// pcap.PacketCapture.Sync); nil without a capture.
func (c *Client) SyncPCAPCapture() ([]string, error) {
	if c.pcapCapture == nil {
		return nil, nil
	}
	return c.pcapCapture.Sync()
}

// PCAPRingSummary describes the last rotating capture once StopPCAPCapture
// has returned (nil for a single-file capture or none).
func (c *Client) PCAPRingSummary() *pcap.RingSummary {
	return c.lastPCAPRing
}

// captureConfig is what startPCAP captures with.
func (c *Client) captureConfig(outputFile string, rot *pcap.RotationConfig, enabledTests []common.TestType, snapLen int) pcap.CaptureConfig {
	// The real config exposes these through the Request* adapters (its
	// cfggo accessors are func-typed fields, not methods); the method-shaped
	// assertions remain for test doubles. Asserting only the method shape
	// meant --pcap-filter, --pcap-buffer-size and --pcap-max-size were
	// silently ignored.
	var customFilter string
	var bufferSize = 10000
	var maxSize int64 = 100 * 1024 * 1024
	if rc, ok := c.config.(common.RequestConfig); ok {
		customFilter = rc.RequestPCAPFilter()
		if v := rc.RequestPCAPBufferSize(); v > 0 {
			bufferSize = v
		}
		if v := rc.RequestPCAPMaxSize(); v > 0 {
			maxSize = v
		}
	}
	if configWithPCAP, ok := c.config.(interface{ PCAPFilter() string }); ok {
		customFilter = configWithPCAP.PCAPFilter()
	}
	if configWithBuffer, ok := c.config.(interface{ PCAPBufferSize() int }); ok {
		bufferSize = configWithBuffer.PCAPBufferSize()
	}
	if configWithMaxSize, ok := c.config.(interface{ PCAPMaxSize() int64 }); ok {
		maxSize = configWithMaxSize.PCAPMaxSize()
	}

	filter := customFilter
	if filter == "" {
		filter = c.captureFilter(enabledTests)
	}

	return pcap.CaptureConfig{
		OutputFile:     outputFile,
		Filter:         filter,
		RingBufferSize: bufferSize,
		MaxFileSize:    maxSize,
		Peer:           c.capturePeer(customFilter, enabledTests),
		Rotation:       rot,
		SnapLen:        snapLen,
	}
}

// capturePeer is the host a capture of enabledTests follows: the netsplain
// server, or the DNS server when that is all that is tested. It is "" for a
// --pcap-filter that asks for loopback traffic, which then gets it.
func (c *Client) capturePeer(customFilter string, enabledTests []common.TestType) string {
	if pcap.FilterNeedsLoopback(customFilter) {
		return ""
	}
	onlyDNS := len(enabledTests) > 0 && !slices.ContainsFunc(enabledTests, func(t common.TestType) bool { return t != common.DNSTest })
	if onlyDNS && c.dnsServerIP != "" {
		return c.dnsServerIP
	}
	return c.serverAddr
}

func (c *Client) startPCAP(outputFile string, rot *pcap.RotationConfig, enabledTests []common.TestType, snapLen int) error {
	if c.pcapCapture != nil {
		return fmt.Errorf("PCAP capture already active")
	}

	config := c.captureConfig(outputFile, rot, enabledTests, snapLen)
	where := outputFile
	if rot != nil {
		where = filepath.Join(rot.Dir, rot.Prefix+"*.pcap")
	}

	liveCapture, err := pcap.NewLiveCapture(config)
	if err != nil {
		return fmt.Errorf("failed to create PCAP capture: %w", err)
	}

	if err := liveCapture.StartLiveCapture(); err != nil {
		return fmt.Errorf("failed to start PCAP capture: %w", err)
	}

	c.pcapCapture = liveCapture
	c.lastPCAPRing = nil

	deviceName := liveCapture.DeviceName()
	if deviceName == "" {
		deviceName = "unknown"
	}
	iqlog.Infof("Started PCAP capture to %s on %s (%d bytes per packet) with filter: %s", where, deviceName, snapLen, config.Filter)

	return nil
}

// captureFilter covers every enabled test's server ports, including
// MP-QUIC, the configured DNS endpoint and TLS when selected.
func (c *Client) captureFilter(enabledTests []common.TestType) string {
	tests := make([]string, 0, len(enabledTests)+1)
	for _, test := range enabledTests {
		tests = append(tests, string(test))
		if test == common.TCPTest || test == common.TCPFastOpenTest {
			tests = append(tests, "tls")
		}
	}
	opts := pcap.FilterOptions{
		TCPPort: c.serverTCPPort, TLSPort: c.serverTLSPort, UDPPort: c.serverUDPPort, QUICPort: c.serverQUICPort,
		DNSPort: c.dnsServerPort, DNSServerAddr: c.dnsServerIP,
		ServerAddr: c.serverAddr, EnabledTests: tests,
	}
	switch mc, ok := c.config.(common.MPQUICConfig); {
	case ok:
		opts.MPQUICPort = mc.RequestMPQUIC().WithDefaults(true).Port

	default:
		opts.MPQUICPort = common.DefaultMPQUICPort
	}
	return pcap.GenerateCaptureFilter(opts)
}

// StopPCAPCapture stops the client capture. It also succeeds when no capture was started.
func (c *Client) StopPCAPCapture() error {
	if c.pcapCapture == nil {
		return nil
	}

	capture := c.pcapCapture
	c.pcapCapture = nil

	err := capture.StopLiveCapture()
	c.lastPCAPRing = capture.RingSummary()
	if err != nil {
		return fmt.Errorf("failed to stop PCAP capture: %w", err)
	}

	packetCount, fileSize := capture.GetStats()
	iqlog.Infof("Stopped PCAP capture: %d packets, %d bytes written", packetCount, fileSize)

	return nil
}

// IsPCAPActive reports whether the client is currently capturing packets.
func (c *Client) IsPCAPActive() bool {
	return c.pcapCapture != nil && c.pcapCapture.IsActive()
}

// RunTestsWithRequest executes one or more tests based on the TestRequest configuration
// fastOpenDisabledByConfig reports whether the client configuration turns TCP
// Fast Open off (--use-tcp-fast-open=false). Both the real config (via
// common.FastOpenConfig; its accessors are func-typed fields that cannot
// satisfy a method interface) and method-shaped test doubles are honoured.
func (c *Client) fastOpenDisabledByConfig() bool {
	if cfg, ok := c.config.(common.FastOpenConfig); ok && !cfg.RequestUseTCPFastOpen() {
		return true
	}
	if cfg, ok := c.config.(interface{ UseTCPFastOpen() bool }); ok && !cfg.UseTCPFastOpen() {
		return true
	}
	return false
}

// fastOpenProbeTimeout bounds the startup TCP Fast Open probe (two short
// connections) for one address.
const fastOpenProbeTimeout = 6 * time.Second

// detectAndCacheTFO reports whether the dedicated Fast Open tests can use
// TFO against testReq's server: not disabled, supported here, and the
// startup probe (probeFastOpen, cached per address) saw the second
// connection's SYN data accepted. Where the kernel reports it (Linux
// TCP_INFO) that verdict is authoritative; a plain listener that never
// grants a cookie is not reported as capable.
func (c *Client) detectAndCacheTFO(ctx context.Context, testReq *common.TestRequest) bool {
	detected := false
	if !c.fastOpenDisabledByConfig() && isTCPFastOpenSupported() {
		ctxLocal, cancel := context.WithTimeout(ctx, fastOpenProbeTimeout)
		detected = c.probeFastOpen(ctxLocal, testReq.ServerAddr, testReq.ServerTCPPort).Usable
		cancel()
	}
	c.detectedTFOMu.Lock()
	c.detectedTFOEnabled = detected
	c.detectedTFOMu.Unlock()
	return detected
}

func (c *Client) RunTestsWithRequest(testReq *common.TestRequest) (*common.MultiTestResults, error) {
	startTime := time.Now()
	results := &common.MultiTestResults{
		ServerAddress: testReq.ServerAddr,
		StartTime:     startTime,
		Results:       make(map[common.TestType]common.TestResult),
		Errors:        make(map[common.TestType]string),
	}

	ctx, cancel := context.WithTimeout(c.baseContext(), 5*time.Second)
	defer cancel()

	testTypes := testReq.GetTestTypes()
	if len(testTypes) == 0 {
		return nil, fmt.Errorf("no test types specified")
	}

	wantsTCP := false
	for _, tt := range testTypes {
		switch tt {
		case common.TCPTest, common.TCPFastOpenTest, common.TLSFastOpenTest:
			wantsTCP = true
		}
	}

	var tfoAvailable bool
	if wantsTCP {
		tfoAvailable = c.detectAndCacheTFO(ctx, testReq)

		configDisabled := c.fastOpenDisabledByConfig()
		platformUnsupported := !isTCPFastOpenSupported()

		switch {
		case platformUnsupported:
			fmt.Println("Startup: TCP Fast Open unsupported on this platform")
		case configDisabled:
			fmt.Println("Startup: TCP Fast Open disabled by configuration (--use-tcp-fast-open=false)")
		case tfoAvailable:
			fmt.Println("Startup: TCP Fast Open available; will be used for TCP connections")
		default:
			fmt.Println("Startup: TCP Fast Open not available for this server; will not be used")
		}
	}

	for _, testType := range testTypes {
		singleTestReq := testReq.ForTestType(testType)
		if !tfoAvailable && singleTestReq.TestType == common.TCPTest {
			singleTestReq.UseFastOpen = false
		}

		var result *common.TestResult
		var err error

		switch testType {
		case common.TCPTest:
			result, err = c.runTCPTestWithRequest(singleTestReq, nil, nil)
		case common.TCPFastOpenTest, common.TLSFastOpenTest:

			singleTestReq.TestType = common.TCPTest
			singleTestReq.UseFastOpen = true
			if testType == common.TLSFastOpenTest {
				singleTestReq.UseTLS = true
			}
			result, err = c.runTCPTestWithRequest(singleTestReq, nil, nil)
			if err == nil && result != nil && result.FastOpenAttempted {
				result.SetType(testType)
			}
		case common.UDPTest:
			result, err = c.runUDPTestWithRequest(singleTestReq, nil, nil)
		case common.QUICTest:
			result, err = c.runQUICTestWithRequest(singleTestReq, nil)
		case common.MPQUICTest:
			result, err = c.runMPQUICTestWithRequest(singleTestReq, nil)
		case common.DNSTest:
			result, err = c.runDNSTestWithRequest(singleTestReq, nil)
		case common.HTTPTest:
			result, err = c.runHTTPTestWithRequest(singleTestReq, nil)
		case common.BufferbloatTest:
			result, err = c.runBufferbloatTestWithRequest(singleTestReq, nil)
		case common.QoSTest:
			result, err = c.runQoSTestWithRequest(singleTestReq, nil)
		case common.MSSClampTest:
			result, err = c.runMSSClampTestWithRequest(singleTestReq, nil)
		default:
			err = fmt.Errorf("unsupported test type: %s", testType)
		}

		switch {
		case err != nil:
			results.Errors[testType] = err.Error()

		case result != nil:
			results.Results[testType] = *result
		}
	}

	if testReq.Investigate != common.InvestigateOff {
		problems, invs := c.RunInvestigations(c.baseContext(), InvestigationOptions{
			Mode:    testReq.Investigate,
			Address: testReq.ServerAddr,
			Results: resultsInTypeOrder(results.Results),
		})
		results.Problems = problems
		if results.Problems == nil {
			results.Problems = []common.DetectedProblem{}
		}
		results.Investigations = invs
	}

	results.EndTime = time.Now()
	return results, nil
}

// resultsInTypeOrder returns a results map's values sorted by test type, so
// the detector sees the same order on every run.
func resultsInTypeOrder(m map[common.TestType]common.TestResult) []common.TestResult {
	types := make([]string, 0, len(m))
	for t := range m {
		types = append(types, string(t))
	}
	sort.Strings(types)
	out := make([]common.TestResult, 0, len(types))
	for _, t := range types {
		out = append(out, m[common.TestType(t)])
	}
	return out
}

// RunSingleTestWithRequest executes a single test based on the TestRequest configuration
func (c *Client) RunSingleTestWithRequest(testReq *common.TestRequest) (*common.TestResult, error) {
	switch testReq.TestType {
	case common.TCPTest:
		return c.runTCPTestWithRequest(testReq, nil, nil)
	case common.UDPTest:
		return c.runUDPTestWithRequest(testReq, nil, nil)
	case common.QUICTest:
		return c.runQUICTestWithRequest(testReq, nil)
	case common.MPQUICTest:
		return c.runMPQUICTestWithRequest(testReq, nil)
	case common.DNSTest:
		return c.runDNSTestWithRequest(testReq, nil)
	case common.HTTPTest:
		return c.runHTTPTestWithRequest(testReq, nil)
	case common.BufferbloatTest:
		return c.runBufferbloatTestWithRequest(testReq, nil)
	case common.QoSTest:
		return c.runQoSTestWithRequest(testReq, nil)
	case common.MSSClampTest:
		return c.runMSSClampTestWithRequest(testReq, nil)
	default:
		return nil, fmt.Errorf("unsupported test type: %s", testReq.TestType)
	}
}

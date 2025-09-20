package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/libp2p/go-netroute"
)

// Client holds the configuration and state for measurement requests.
type Client struct {
	serverAddr       string
	serverTCPPort    int
	serverUDPPort    int
	serverQUICPort   int
	serverDNSPort    int
	dnsServer        string
	verbose          bool
	useTLS           bool
	useIPv6          bool
	tlsVerifyCert    bool
	tlsSessionResume bool
	config           interface{}
	pcapCapture      *pcap.LiveCapture
}

// NewClient constructs a client for the configured measurement endpoint.
func NewClient(serverAddr string, serverTCPPort int, serverUDPPort int, serverQUICPort int, serverDNSPort int, dnsServer string, verbose bool, useTLS bool, useIPv6 bool, tlsVerifyCert bool, tlsSessionResume bool, config interface{}) *Client {
	return &Client{
		serverAddr:       serverAddr,
		serverTCPPort:    serverTCPPort,
		serverUDPPort:    serverUDPPort,
		serverQUICPort:   serverQUICPort,
		serverDNSPort:    serverDNSPort,
		dnsServer:        dnsServer,
		verbose:          verbose,
		useTLS:           useTLS,
		useIPv6:          useIPv6,
		tlsVerifyCert:    tlsVerifyCert,
		tlsSessionResume: tlsSessionResume,
		config:           config,
	}
}

func (c *Client) resolveAddresses(host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}

	if !c.useIPv6 {
		return []string{host}, nil
	}

	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve hostname %s: %w", host, err)
	}

	var ipv4Addrs, ipv6Addrs []string
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		switch {
		case ip.To4() != nil:
			ipv4Addrs = append(ipv4Addrs, addr)

		default:
			ipv6Addrs = append(ipv6Addrs, addr)
		}
	}

	return append(ipv4Addrs, ipv6Addrs...), nil
}

// RunTCPTest measures TCP transfer performance for the requested test settings.
func (c *Client) RunTCPTest(params common.TCPTestParams) (*common.TestResult, error) {
	return c.RunTCPTestWithProgress(params, nil)
}

// RunTCPTestWithProgress measures TCP throughput. Pass a nil progress callback for a result without progress updates.
func (c *Client) RunTCPTestWithProgress(params common.TCPTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		var result *common.TestResult
		var err error

		switch {
		case params.UseFastOpen:
			switch {
			case c.useTLS:
				result, err = c.runTLSFastOpenTestSingleAddress(params.Size, params.PayloadSize, params.Parallel, params.Duration, params.BufferSize, params.MTUHint)

			default:
				result, err = c.runTCPFastOpenTestSingleAddress(params.Size, params.PayloadSize, params.Parallel, params.Duration, params.BufferSize, params.MTUHint)
			}

		default:
			result, err = c.runTCPTestSingleAddress(params.Size, params.Parallel, params.Duration, params.BufferSize, progressCallback)
		}

		c.serverAddr = originalAddr

		if err != nil {
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error testing address %s: %v", addr, err)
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
		return nil, fmt.Errorf("failed to run TCP test on any resolved address")
	}

	return combinedResult, nil
}

func (c *Client) runTCPTestSingleAddress(size common.TestSize, parallel int, duration int, bufferSize int, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, parallel)
	errors := make(chan error, parallel)

	monitoringInterval := 1
	if c.config != nil {
		if configWithInterval, ok := c.config.(interface{ MonitoringInterval() int }); ok {
			monitoringInterval = configWithInterval.MonitoringInterval()
		}
	}

	var intervalMutex sync.Mutex
	var intervalMetrics []common.IntervalMetric
	var totalBytesSent int64
	var totalPacketsSent int64

	var dataSize int
	switch size {
	case common.SmallTest:
		dataSize = 1 * 1024
	case common.MediumTest:
		dataSize = 64 * 1024
	case common.LargeTest:
		dataSize = 1024 * 1024
	default:
		return nil, fmt.Errorf("invalid test size: %s", size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	startTime := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	samplerDone := make(chan struct{})
	defer func() { cancel(); <-samplerDone }()
	go func() {
		defer close(samplerDone)
		ticker := time.NewTicker(time.Duration(monitoringInterval) * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				intervalMutex.Lock()
				currentTime := time.Now()
				elapsed := currentTime.Sub(startTime).Seconds()
				currentThroughput := common.BytesToMbps(totalBytesSent, elapsed)

				intervalMetrics = append(intervalMetrics, common.IntervalMetric{
					Timestamp:   currentTime,
					Throughput:  currentThroughput,
					PacketsSent: totalPacketsSent,
					BytesSent:   totalBytesSent,
				})
				intervalMutex.Unlock()
			}
		}
	}()

	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTCPTestWithIntervals(connID, common.TCPTest, size, parallel, duration, bufferSize, data, progressCallback, &intervalMutex, &totalBytesSent, &totalPacketsSent)
			if err != nil {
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

	var totalResult common.TestResult
	var throughputs []float64
	var latencies []float64
	var ttfbs []float64

	for result := range results {
		if totalResult.StartTime.IsZero() || result.StartTime.Before(totalResult.StartTime) {
			totalResult.StartTime = result.StartTime
		}
		if totalResult.EndTime.IsZero() || result.EndTime.After(totalResult.EndTime) {
			totalResult.EndTime = result.EndTime
		}
		totalResult.BytesSent += result.BytesSent
		totalResult.BytesReceived += result.BytesReceived

		throughputs = append(throughputs, result.MeanThroughput)
		if result.MeanLatency > 0 {
			latencies = append(latencies, result.MeanLatency)
		}
		if result.TimeToFirstByte > 0 {
			ttfbs = append(ttfbs, result.TimeToFirstByte)
		}
	}

	totalResult.Type = common.TCPTest
	totalResult.Size = size
	totalResult.Parallel = parallel
	totalResult.Duration = totalResult.EndTime.Sub(totalResult.StartTime).Seconds()

	intervalMutex.Lock()
	totalResult.IntervalMetrics = intervalMetrics
	intervalMutex.Unlock()

	switch {
	case len(intervalMetrics) > 0:
		minThroughput, _, maxThroughput, _, _, _ := common.CalculateIntervalStatistics(intervalMetrics)
		totalResult.MinThroughput = minThroughput
		totalResult.MaxThroughput = maxThroughput
		totalResult.MeanThroughput = common.BytesToMbps(totalResult.BytesSent, totalResult.Duration)

	case len(throughputs) > 0:
		totalResult.MinThroughput, totalResult.MeanThroughput, totalResult.MedianThroughput, totalResult.MaxThroughput = common.CalculateStatistics(throughputs)
	}

	if len(latencies) > 0 {
		totalResult.MinLatency, totalResult.MeanLatency, totalResult.MedianLatency, totalResult.MaxLatency = common.CalculateStatistics(latencies)
	}

	if len(ttfbs) > 0 {
		_, totalResult.TimeToFirstByte, _, _ = common.CalculateStatistics(ttfbs)
	}

	if totalResult.Duration > 0 {
		totalResult.MeanThroughput = common.BytesToMbps(totalResult.BytesSent, totalResult.Duration)
		if len(totalResult.IntervalMetrics) == 0 {
			totalResult.MinThroughput = totalResult.MeanThroughput
			totalResult.MedianThroughput = totalResult.MeanThroughput
			totalResult.MaxThroughput = totalResult.MeanThroughput
		}
	}
	return &totalResult, nil
}

func (c *Client) runTCPFastOpenTestSingleAddress(size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, mtuHint int) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, parallel)
	errors := make(chan error, parallel)

	var dataSize int
	switch size {
	case common.SmallTest:
		dataSize = payloadSize
	case common.MediumTest:
		dataSize = payloadSize
	case common.LargeTest:
		dataSize = payloadSize
	default:
		return nil, fmt.Errorf("invalid test size: %s", size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTCPFastOpenTest(connID, common.TCPFastOpenTest, size, parallel, duration, bufferSize, data, mtuHint)
			if err != nil {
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

	var totalResult common.TestResult
	var throughputs []float64
	var latencies []float64
	var ttfbs []float64
	var fastOpenSuccessCount int

	for result := range results {
		if totalResult.StartTime.IsZero() || result.StartTime.Before(totalResult.StartTime) {
			totalResult.StartTime = result.StartTime
		}
		if totalResult.EndTime.IsZero() || result.EndTime.After(totalResult.EndTime) {
			totalResult.EndTime = result.EndTime
		}
		totalResult.BytesSent += result.BytesSent
		totalResult.BytesReceived += result.BytesReceived
		totalResult.FastOpenDataSent += result.FastOpenDataSent

		throughputs = append(throughputs, result.MeanThroughput)
		if result.MeanLatency > 0 {
			latencies = append(latencies, result.MeanLatency)
		}
		if result.TimeToFirstByte > 0 {
			ttfbs = append(ttfbs, result.TimeToFirstByte)
		}
		if result.FastOpenSuccessful {
			fastOpenSuccessCount++
		}
	}

	totalResult.Type = common.TCPFastOpenTest
	totalResult.Size = size
	totalResult.Parallel = parallel
	totalResult.Duration = totalResult.EndTime.Sub(totalResult.StartTime).Seconds()
	totalResult.FastOpenSuccessful = fastOpenSuccessCount > 0
	totalResult.MTUHint = mtuHint

	if len(throughputs) > 0 {
		totalResult.MinThroughput, totalResult.MeanThroughput, totalResult.MedianThroughput, totalResult.MaxThroughput = common.CalculateStatistics(throughputs)
	}

	if len(latencies) > 0 {
		totalResult.MinLatency, totalResult.MeanLatency, totalResult.MedianLatency, totalResult.MaxLatency = common.CalculateStatistics(latencies)
	}

	if len(ttfbs) > 0 {
		_, totalResult.TimeToFirstByte, _, _ = common.CalculateStatistics(ttfbs)
	}

	return &totalResult, nil
}

func (c *Client) RunTCPFastOpenMTUTest(params common.TCPTestParams) (*common.TestResult, error) {
	mtuSizes := []int{1400, 1450, 1500}

	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var bestResult *common.TestResult

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		for _, mtuSize := range mtuSizes {
			if c.verbose {
				log.Printf("Testing TCP Fast Open with MTU size: %d bytes", mtuSize)
			}

			var result *common.TestResult
			switch {
			case c.useTLS:
				result, err = c.runTLSFastOpenTestSingleAddress(params.Size, params.PayloadSize, params.Parallel, params.Duration, params.BufferSize, mtuSize)

			default:
				result, err = c.runTCPFastOpenTestSingleAddress(params.Size, params.PayloadSize, params.Parallel, params.Duration, params.BufferSize, mtuSize)
			}

			if err != nil {
				if c.verbose {
					log.Printf("TCP Fast Open test failed at MTU %d: %v", mtuSize, err)
				}
				continue
			}

			result.MTU = mtuSize
			result.MTUHint = mtuSize

			if bestResult == nil || result.FastOpenSuccessful {
				bestResult = result
			}

			if c.verbose {
				successRate := "failed"
				if result.FastOpenSuccessful {
					successRate = "successful"
				}
				log.Printf("TCP Fast Open at MTU %d: %s (TTFB: %.2fms, Throughput: %.2f Mbps)",
					mtuSize, successRate, result.TimeToFirstByte, result.MeanThroughput)
			}
		}

		c.serverAddr = originalAddr
	}

	if bestResult == nil {
		return nil, fmt.Errorf("TCP Fast Open failed at all MTU sizes")
	}

	if bestResult.FastOpenSuccessful {
		optimalMTU, err := c.binarySearchFastOpenMTU(params, 1400, 1500)
		if err == nil && optimalMTU > bestResult.MTU {
			bestResult.MTU = optimalMTU
			bestResult.MTUHint = optimalMTU
		}
	}

	return bestResult, nil
}

func (c *Client) binarySearchFastOpenMTU(params common.TCPTestParams, minMTU, maxMTU int) (int, error) {
	lastSuccessful := minMTU

	for minMTU <= maxMTU {
		testMTU := (minMTU + maxMTU) / 2

		var result *common.TestResult
		var err error

		switch {
		case c.useTLS:
			result, err = c.runTLSFastOpenTestSingleAddress(params.Size, params.PayloadSize, 1, 5, params.BufferSize, testMTU)

		default:
			result, err = c.runTCPFastOpenTestSingleAddress(params.Size, params.PayloadSize, 1, 5, params.BufferSize, testMTU)
		}

		switch {
		case err != nil || !result.FastOpenSuccessful:
			maxMTU = testMTU - 1

		default:
			lastSuccessful = testMTU
			minMTU = testMTU + 1
		}

		if c.verbose {
			status := "failed"
			if err == nil && result.FastOpenSuccessful {
				status = "successful"
			}
			log.Printf("Binary search Fast Open MTU %d: %s", testMTU, status)
		}
	}

	return lastSuccessful, nil
}

func (c *Client) runTLSFastOpenTestSingleAddress(size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, mtuHint int) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, parallel)
	errors := make(chan error, parallel)

	var dataSize int
	switch size {
	case common.SmallTest:
		dataSize = payloadSize
	case common.MediumTest:
		dataSize = payloadSize
	case common.LargeTest:
		dataSize = payloadSize
	default:
		return nil, fmt.Errorf("invalid test size: %s", size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTLSFastOpenTest(connID, common.TLSFastOpenTest, size, parallel, duration, bufferSize, data, mtuHint)
			if err != nil {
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

	var totalResult common.TestResult
	var throughputs []float64
	var latencies []float64
	var ttfbs []float64
	var fastOpenSuccessCount int

	for result := range results {
		if totalResult.StartTime.IsZero() || result.StartTime.Before(totalResult.StartTime) {
			totalResult.StartTime = result.StartTime
		}
		if totalResult.EndTime.IsZero() || result.EndTime.After(totalResult.EndTime) {
			totalResult.EndTime = result.EndTime
		}
		totalResult.BytesSent += result.BytesSent
		totalResult.BytesReceived += result.BytesReceived
		totalResult.FastOpenDataSent += result.FastOpenDataSent

		throughputs = append(throughputs, result.MeanThroughput)
		if result.MeanLatency > 0 {
			latencies = append(latencies, result.MeanLatency)
		}
		if result.TimeToFirstByte > 0 {
			ttfbs = append(ttfbs, result.TimeToFirstByte)
		}
		if result.FastOpenSuccessful {
			fastOpenSuccessCount++
		}
	}

	totalResult.Type = common.TLSFastOpenTest
	totalResult.Size = size
	totalResult.Parallel = parallel
	totalResult.Duration = totalResult.EndTime.Sub(totalResult.StartTime).Seconds()
	totalResult.FastOpenSuccessful = fastOpenSuccessCount > 0
	totalResult.MTUHint = mtuHint

	if len(throughputs) > 0 {
		totalResult.MinThroughput, totalResult.MeanThroughput, totalResult.MedianThroughput, totalResult.MaxThroughput = common.CalculateStatistics(throughputs)
	}

	if len(latencies) > 0 {
		totalResult.MinLatency, totalResult.MeanLatency, totalResult.MedianLatency, totalResult.MaxLatency = common.CalculateStatistics(latencies)
	}

	if len(ttfbs) > 0 {
		_, totalResult.TimeToFirstByte, _, _ = common.CalculateStatistics(ttfbs)
	}

	return &totalResult, nil
}

func (c *Client) runSingleTCPFastOpenTest(connID int, testType common.TestType, size common.TestSize, parallel int, duration int, bufferSize int, data []byte, mtuHint int) (*common.TestResult, error) {
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverTCPPort))

	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
	}
	setupTCPFastOpenDialer(dialer)

	startTime := time.Now()
	conn, err := dialer.Dial("tcp", serverAddr)
	connectTime := time.Since(startTime)

	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	fastOpenSuccessful := false
	if tcpInfo, err := getTCPInfo(conn); err == nil && tcpInfo != nil {
		fastOpenSuccessful = connectTime < 5*time.Millisecond
		if supported, ok := tcpInfo["fast_open_supported"].(bool); ok && supported {
			fastOpenSuccessful = true
		}
	}

	if c.verbose {
		log.Printf("Connection %d: Connected to %s (Fast Open: %v, Connect Time: %v)",
			connID, serverAddr, fastOpenSuccessful, connectTime)
	}

	if bufferSize > 0 {
		bufSizeBytes := bufferSize * 1024 // Convert KB to bytes
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			if err := tcpConn.SetWriteBuffer(bufSizeBytes); err != nil {
				log.Printf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
			}
		}
	}

	testParams := struct {
		Type        common.TestType `json:"type"`
		Size        common.TestSize `json:"size"`
		Parallel    int             `json:"parallel"`
		Duration    int             `json:"duration"`
		Buffer      int             `json:"buffer_size"`
		UseFastOpen bool            `json:"use_fast_open"`
		MTUHint     int             `json:"mtu_hint"`
	}{
		Type:        testType,
		Size:        size,
		Parallel:    parallel,
		Duration:    duration,
		Buffer:      bufferSize,
		UseFastOpen: true,
		MTUHint:     mtuHint,
	}

	if err := json.NewEncoder(conn).Encode(testParams); err != nil {
		return nil, fmt.Errorf("failed to send test parameters: %w", err)
	}

	var ack map[string]string
	if err := json.NewDecoder(conn).Decode(&ack); err != nil {
		return nil, fmt.Errorf("failed to receive server acknowledgment: %w", err)
	}

	if ack["status"] != "ready" {
		return nil, fmt.Errorf("server not ready: %s", ack["status"])
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	dataCtx, dataCancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second-200*time.Millisecond)
	defer dataCancel()

	bytesSent := int64(0)
	dataSendingComplete := false
	firstByteTime := time.Time{}

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("Connection %d: Test completed, sent %d bytes", connID, bytesSent)
			}

			var result common.TestResult
			if err := json.NewDecoder(conn).Decode(&result); err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			result.BytesSent = bytesSent
			throughput := common.BytesToMbps(bytesSent, result.Duration)
			result.MinThroughput = throughput
			result.MeanThroughput = throughput
			result.MedianThroughput = throughput
			result.MaxThroughput = throughput
			result.FastOpenSuccessful = fastOpenSuccessful
			result.FastOpenDataSent = bytesSent
			result.TCPConnectTime = connectTime.Seconds()
			result.MTUHint = mtuHint

			if !firstByteTime.IsZero() {
				result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000 // Convert to milliseconds
			}

			return &result, nil

		case <-dataCtx.Done():
			if !dataSendingComplete {
				dataSendingComplete = true
				if c.verbose {
					log.Printf("Connection %d: Stopped sending data, waiting for result", connID)
				}
			}
			time.Sleep(10 * time.Millisecond)

		default:
			switch {
			case !dataSendingComplete:
				n, err := conn.Write(data)
				if err != nil {
					return nil, fmt.Errorf("failed to send data: %w", err)
				}
				bytesSent += int64(n)

				if firstByteTime.IsZero() && bytesSent > 0 {
					firstByteTime = time.Now()
				}

			default:
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}

func (c *Client) runSingleTLSFastOpenTest(connID int, testType common.TestType, size common.TestSize, parallel int, duration int, bufferSize int, data []byte, mtuHint int) (*common.TestResult, error) {
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverTCPPort))

	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
	}
	setupTCPFastOpenDialer(dialer)

	tlsConfig := &tls.Config{
		InsecureSkipVerify:     !c.tlsVerifyCert,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: false,
		ClientSessionCache:     tls.NewLRUClientSessionCache(64),
	}

	var conn *tls.Conn
	var err error
	var sessionResumed bool
	var fastOpenSuccessful bool
	var connectTime time.Duration
	var startTime time.Time

	switch {
	case c.tlsSessionResume:
		startTime = time.Now()
		conn, err = tls.DialWithDialer(dialer, "tcp", serverAddr, tlsConfig)
		firstConnectTime := time.Since(startTime)

		if err != nil {
			return nil, fmt.Errorf("failed to establish initial TLS connection: %w", err)
		}

		firstState := conn.ConnectionState()
		if c.verbose {
			log.Printf("Connection %d: Initial TLS connection established (Version: %x, Connect Time: %v)",
				connID, firstState.Version, firstConnectTime)
		}

		conn.Close()

		startTime = time.Now()
		conn, err = tls.DialWithDialer(dialer, "tcp", serverAddr, tlsConfig)
		connectTime = time.Since(startTime)

		if err != nil {
			return nil, fmt.Errorf("failed to establish TLS connection with resumption: %w", err)
		}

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
			log.Printf("Connection %d: TLS resumption test - %s (Session Resumed: %v, Connect Time: %v)",
				connID, resumeType, sessionResumed, connectTime)
		}

	default:
		startTime = time.Now()
		conn, err = tls.DialWithDialer(dialer, "tcp", serverAddr, tlsConfig)
		connectTime = time.Since(startTime)

		if err != nil {
			return nil, fmt.Errorf("failed to connect to server with TLS: %w", err)
		}

		tlsState := conn.ConnectionState()
		sessionResumed = tlsState.DidResume
	}
	defer conn.Close()

	if tcpConn := conn.NetConn(); tcpConn != nil {
		if tcpInfo, err := getTCPInfo(tcpConn); err == nil && tcpInfo != nil {
			fastOpenSuccessful = connectTime < 10*time.Millisecond
			if supported, ok := tcpInfo["fast_open_supported"].(bool); ok && supported {
				fastOpenSuccessful = true
			}
		}
	}

	if c.verbose {
		log.Printf("Connection %d: Connected to %s with TLS Fast Open (Fast Open: %v, Session Resumed: %v, Connect Time: %v)",
			connID, serverAddr, fastOpenSuccessful, sessionResumed, connectTime)
	}

	if bufferSize > 0 {
		bufSizeBytes := bufferSize * 1024 // Convert KB to bytes
		if tcpConn := conn.NetConn(); tcpConn != nil {
			if tcpConnTyped, ok := tcpConn.(*net.TCPConn); ok {
				if err := tcpConnTyped.SetWriteBuffer(bufSizeBytes); err != nil {
					log.Printf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
				}
			}
		}
	}

	testParams := struct {
		Type        common.TestType `json:"type"`
		Size        common.TestSize `json:"size"`
		Parallel    int             `json:"parallel"`
		Duration    int             `json:"duration"`
		Buffer      int             `json:"buffer_size"`
		UseFastOpen bool            `json:"use_fast_open"`
		MTUHint     int             `json:"mtu_hint"`
	}{
		Type:        testType,
		Size:        size,
		Parallel:    parallel,
		Duration:    duration,
		Buffer:      bufferSize,
		UseFastOpen: true,
		MTUHint:     mtuHint,
	}

	if err := json.NewEncoder(conn).Encode(testParams); err != nil {
		return nil, fmt.Errorf("failed to send test parameters: %w", err)
	}

	var ack map[string]string
	if err := json.NewDecoder(conn).Decode(&ack); err != nil {
		return nil, fmt.Errorf("failed to receive server acknowledgment: %w", err)
	}

	if ack["status"] != "ready" {
		return nil, fmt.Errorf("server not ready: %s", ack["status"])
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	dataCtx, dataCancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second-200*time.Millisecond)
	defer dataCancel()

	bytesSent := int64(0)
	dataSendingComplete := false
	firstByteTime := time.Time{}

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("Connection %d: Test completed, sent %d bytes", connID, bytesSent)
			}

			var result common.TestResult
			if err := json.NewDecoder(conn).Decode(&result); err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			result.BytesSent = bytesSent
			throughput := common.BytesToMbps(bytesSent, result.Duration)
			result.MinThroughput = throughput
			result.MeanThroughput = throughput
			result.MedianThroughput = throughput
			result.MaxThroughput = throughput
			result.FastOpenSuccessful = fastOpenSuccessful
			result.FastOpenDataSent = bytesSent
			result.TCPConnectTime = connectTime.Seconds()
			result.MTUHint = mtuHint

			if !firstByteTime.IsZero() {
				result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000 // Convert to milliseconds
			}

			return &result, nil

		case <-dataCtx.Done():
			if !dataSendingComplete {
				dataSendingComplete = true
				if c.verbose {
					log.Printf("Connection %d: Stopped sending data, waiting for result", connID)
				}
			}
			time.Sleep(10 * time.Millisecond)

		default:
			switch {
			case !dataSendingComplete:
				n, err := conn.Write(data)
				if err != nil {
					return nil, fmt.Errorf("failed to send data: %w", err)
				}
				bytesSent += int64(n)

				if firstByteTime.IsZero() && bytesSent > 0 {
					firstByteTime = time.Now()
				}

			default:
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}

func (c *Client) runSingleTCPTestWithIntervals(connID int, testType common.TestType, size common.TestSize, parallel int, duration int, bufferSize int, data []byte, progressCallback common.ProgressCallback, intervalMutex *sync.Mutex, totalBytesSent *int64, totalPacketsSent *int64) (*common.TestResult, error) {
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverTCPPort))
	var conn net.Conn
	var err error

	switch {
	case c.useTLS:
		tlsConfig := &tls.Config{
			InsecureSkipVerify: true,
		}
		conn, err = tls.Dial("tcp", serverAddr, tlsConfig)

	default:
		conn, err = net.Dial("tcp", serverAddr)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if c.verbose {
		log.Printf("Connection %d: Connected to %s", connID, serverAddr)
	}

	if bufferSize > 0 {
		bufSizeBytes := bufferSize * 1024 // Convert KB to bytes
		var tcpConn *net.TCPConn
		switch v := conn.(type) {
		case *net.TCPConn:
			tcpConn = v
		case *tls.Conn:
			var ok bool
			tcpConn, ok = v.NetConn().(*net.TCPConn)
			if !ok {
				log.Printf("Connection %d: Warning - unable to set buffer size, connection is not a TCP connection", connID)
			}
		}

		if tcpConn != nil {
			if err := tcpConn.SetWriteBuffer(bufSizeBytes); err != nil {
				log.Printf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
			}
		}
	}

	testParams := struct {
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Parallel int             `json:"parallel"`
		Duration int             `json:"duration"`
		Buffer   int             `json:"buffer_size"`
	}{
		Type:     testType,
		Size:     size,
		Parallel: parallel,
		Duration: duration,
		Buffer:   bufferSize,
	}

	if err := encodeUploadRequest(conn, testParams); err != nil {
		return nil, fmt.Errorf("failed to send test parameters: %w", err)
	}

	var ack map[string]string
	if err := json.NewDecoder(conn).Decode(&ack); err != nil {
		return nil, fmt.Errorf("failed to receive server acknowledgment: %w", err)
	}

	if ack["status"] != "ready" {
		return nil, fmt.Errorf("server not ready: %s", ack["status"])
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	dataCtx, dataCancel := context.WithTimeout(context.Background(), uploadDataDuration(duration, ack))
	defer dataCancel()

	bytesSent := int64(0)
	dataSendingComplete := false
	startTime := time.Now()
	lastProgressUpdate := startTime

	if progressCallback != nil && connID == 0 { // Only update progress from first connection
		progressCallback(common.TestProgress{
			TestType:    testType,
			TestSize:    size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("Connection %d: Test completed, sent %d bytes", connID, bytesSent)
			}

			if progressCallback != nil && connID == 0 { // Only update progress from first connection
				progressCallback(common.TestProgress{
					TestType:    testType,
					TestSize:    size,
					Progress:    100.0,
					ElapsedTime: time.Since(startTime).Seconds(),
					BytesSent:   bytesSent,
					Status:      "finishing",
				})
			}

			if ack["upload-eof"] == "true" {
				// Send EOF on the upload side while keeping the result stream readable.
				if half, ok := conn.(interface{ CloseWrite() error }); ok {
					if err := half.CloseWrite(); err != nil {
						return nil, err
					}
				}
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			var result common.TestResult
			if err := json.NewDecoder(conn).Decode(&result); err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			result.BytesSent = bytesSent
			throughput := common.BytesToMbps(bytesSent, result.Duration)
			result.MinThroughput = throughput
			result.MeanThroughput = throughput
			result.MedianThroughput = throughput
			result.MaxThroughput = throughput

			if retransmitStats := c.collectTCPRetransmissions(conn); retransmitStats != nil {
				retransmitStats.applyToTestResult(&result)
			}

			return &result, nil

		case <-dataCtx.Done():
			if !dataSendingComplete {
				dataSendingComplete = true
				if c.verbose {
					log.Printf("Connection %d: Stopped sending data, waiting for result", connID)
				}
			}
			time.Sleep(10 * time.Millisecond)

		default:
			switch {
			case !dataSendingComplete:
				n, err := conn.Write(data)
				if err != nil {
					return nil, fmt.Errorf("failed to send data: %w", err)
				}
				bytesSent += int64(n)

				intervalMutex.Lock()
				*totalBytesSent += int64(n)
				*totalPacketsSent++
				intervalMutex.Unlock()

				if time.Since(lastProgressUpdate) >= 100*time.Millisecond {
					if progressCallback != nil && connID == 0 { // Only update progress from first connection
						elapsed := time.Since(startTime).Seconds()
						progress := (elapsed / float64(duration)) * 100
						if progress > 100 {
							progress = 100
						}

						progressCallback(common.TestProgress{
							TestType:    testType,
							TestSize:    size,
							Progress:    progress,
							ElapsedTime: elapsed,
							BytesSent:   bytesSent,
							Status:      "running",
						})
					}
					lastProgressUpdate = time.Now()
				}

			default:
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}

// RunUDPTest measures UDP transfer and packet-delivery performance.
func (c *Client) RunUDPTest(params common.UDPTestParams) (*common.TestResult, error) {
	return c.RunUDPTestWithProgress(params, nil)
}

// RunUDPTestWithProgress measures UDP delivery and throughput with optional progress updates.
func (c *Client) RunUDPTestWithProgress(params common.UDPTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		result, err := c.runUDPTestSingleAddress(params.Size, params.Duration, params.Bandwidth, progressCallback)

		c.serverAddr = originalAddr

		if err != nil {
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error testing UDP on address %s: %v", addr, err)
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
		return nil, fmt.Errorf("failed to run UDP test on any resolved address")
	}

	return combinedResult, nil
}

func (c *Client) runUDPTestSingleAddress(size common.TestSize, duration int, bandwidth int, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	var packetSize int
	switch size {
	case common.SmallTest:
		packetSize = 64
	case common.MediumTest:
		packetSize = 512
	case common.LargeTest:
		packetSize = 1400
	default:
		return nil, fmt.Errorf("invalid test size: %s", size)
	}

	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

	var network string
	ip := net.ParseIP(c.serverAddr)
	switch {
	case ip != nil && ip.To4() == nil:
		network = "udp6"

	default:
		network = "udp4"
	}

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if c.verbose {
		log.Printf("UDP: Connected to %s", serverAddr)
	}

	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet[8:]); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	bitsPerSecond := bandwidth * 1000000 // Convert Mbps to bps
	bitsPerPacket := packetSize * 8
	packetsPerSecond := bitsPerSecond / bitsPerPacket

	if packetsPerSecond < 10 {
		packetsPerSecond = 10
	}

	packetDelay := time.Second / time.Duration(packetsPerSecond)

	bytesSent := int64(0)
	packetsSent := uint32(0)
	startTime := time.Now()
	lastProgressUpdate := startTime

	var intervalMetrics []common.IntervalMetric
	var intervalMutex sync.Mutex
	var lastIntervalTime time.Time = startTime
	var lastIntervalBytes int64 = 0
	var lastIntervalPackets uint32 = 0

	monitoringInterval := 1 * time.Second
	if c.config != nil {
		if configWithInterval, ok := c.config.(interface{ MonitoringInterval() int }); ok {
			monitoringInterval = time.Duration(configWithInterval.MonitoringInterval()) * time.Second
		}
	}

	intervalDone := make(chan bool)
	go func() {
		intervalTicker := time.NewTicker(monitoringInterval)
		defer intervalTicker.Stop()

		for {
			select {
			case <-intervalDone:
				return
			case <-intervalTicker.C:
				intervalMutex.Lock()
				now := time.Now()
				intervalDuration := now.Sub(lastIntervalTime).Seconds()

				if intervalDuration > 0 {
					intervalBytes := bytesSent - lastIntervalBytes
					intervalPackets := packetsSent - lastIntervalPackets
					intervalThroughput := common.BytesToMbps(intervalBytes, intervalDuration)

					metric := common.IntervalMetric{
						Timestamp:   now,
						Throughput:  intervalThroughput,
						PacketsSent: int64(intervalPackets),
						BytesSent:   intervalBytes,
					}
					intervalMetrics = append(intervalMetrics, metric)

					lastIntervalTime = now
					lastIntervalBytes = bytesSent
					lastIntervalPackets = packetsSent
				}
				intervalMutex.Unlock()
			}
		}
	}()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.UDPTest,
			TestSize:    size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	ticker := time.NewTicker(packetDelay)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():

			close(intervalDone)

			if c.verbose {
				log.Printf("UDP: Test completed, sent %d packets (%d bytes)", packetsSent, bytesSent)
			}

			if progressCallback != nil {
				progressCallback(common.TestProgress{
					TestType:    common.UDPTest,
					TestSize:    size,
					Progress:    100.0,
					ElapsedTime: time.Since(startTime).Seconds(),
					PacketsSent: int64(packetsSent),
					BytesSent:   bytesSent,
					Status:      "finishing",
				})
			}

			controlPacket := make([]byte, 12)
			binary.BigEndian.PutUint32(controlPacket[0:4], packetsSent)  // Sequence number
			binary.BigEndian.PutUint32(controlPacket[4:8], 1)            // Flag bit 0 set (control packet)
			binary.BigEndian.PutUint32(controlPacket[8:12], packetsSent) // Total packets sent

			_, err := conn.Write(controlPacket)
			if err != nil {
				return nil, fmt.Errorf("failed to send control packet: %w", err)
			}

			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				log.Printf("Error setting read deadline: %v", err)
			}
			resultBuffer := make([]byte, 4096)
			n, _, err := conn.ReadFromUDP(resultBuffer)
			if err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			var result common.TestResult
			if err := json.Unmarshal(resultBuffer[:n], &result); err != nil {
				return nil, fmt.Errorf("failed to parse test result: %w", err)
			}

			result.Size = size
			result.BytesSent = bytesSent
			result.PacketsSent = int64(packetsSent)

			intervalMutex.Lock()
			result.IntervalMetrics = intervalMetrics
			intervalMutex.Unlock()

			receivedMbps := common.BytesToMbps(result.BytesReceived, result.Duration)

			switch {
			case len(intervalMetrics) > 0:
				minThroughput, _, maxThroughput, _, _, _ := common.CalculateIntervalStatistics(intervalMetrics)
				result.MinThroughput = minThroughput
				result.MaxThroughput = maxThroughput
				result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)

			default:
				result.MinThroughput = receivedMbps
				result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
				result.MedianThroughput = receivedMbps
				result.MaxThroughput = receivedMbps
			}

			return &result, nil

		case <-ticker.C:
			binary.BigEndian.PutUint32(packet[0:4], packetsSent)
			binary.BigEndian.PutUint32(packet[4:8], 0) // Regular data packet

			n, err := conn.Write(packet)
			if err != nil {
				return nil, fmt.Errorf("failed to send packet: %w", err)
			}

			bytesSent += int64(n)
			packetsSent++

			if progressCallback != nil && time.Since(lastProgressUpdate) > 100*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := (elapsed / float64(duration)) * 100.0
				if progress > 100.0 {
					progress = 100.0
				}
				currentRate := common.BytesToMbps(bytesSent, elapsed)

				progressCallback(common.TestProgress{
					TestType:    common.UDPTest,
					TestSize:    size,
					Progress:    progress,
					ElapsedTime: elapsed,
					CurrentRate: currentRate,
					PacketsSent: int64(packetsSent),
					BytesSent:   bytesSent,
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

		originalAddr := c.serverAddr
		c.serverAddr = addr

		mtu, err := c.discoverMTUSingleAddressWithHint(mtuHint)

		c.serverAddr = originalAddr

		if err != nil {
			lastErr = err
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error discovering MTU on address %s: %v", addr, err)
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

func (c *Client) discoverMTUSingleAddressWithHint(mtuHint int) (int, error) {
	interfaceMTU, err := c.getRouteAwareMTU(c.serverAddr)
	if err != nil {
		if c.verbose {
			log.Printf("Could not determine route-aware interface MTU, using default: %v", err)
		}
		interfaceMTU = 1500
	}

	if mtuHint <= 0 {
		mtuHint = interfaceMTU
	}
	switch {
	case mtuHint > 65535:
		mtuHint = 65535

	case mtuHint <= 0:
		mtuHint = 576
	}

	optimalMTU, err := c.binarySearchMTU(576, mtuHint, interfaceMTU)
	if err != nil {
		return 0, err
	}

	if c.verbose {
		log.Printf("Binary search found optimal MTU: %d (hint was %d)", optimalMTU, mtuHint)
	}

	return optimalMTU, nil
}

func (c *Client) binarySearchMTU(minMTU, startMTU, maxMTU int) (int, error) {
	if startMTU >= 65536 {
		startMTU = 65535
	}
	if maxMTU >= 65536 {
		maxMTU = 65535
	}

	origMinMTU := minMTU
	origMaxMTU := maxMTU
	if minMTU <= 576 {
		minMTU = 66
	}
	if startMTU == 0 {
		startMTU = maxMTU
	}

	currentMTU := startMTU
	var lastMTU int
	for minMTU <= maxMTU {
		var err error
		success, err := c.testMTU(currentMTU)
		if c.verbose {
			log.Printf("Testing MTU %d: success:%v, err: %v", currentMTU, success, err)
		}

		switch {
		case success:
			minMTU = currentMTU + 1
			if lastMTU == currentMTU || currentMTU == maxMTU {
				return currentMTU, nil
			}

		default:
			maxMTU = currentMTU - 1
		}
		lastMTU = currentMTU
		currentMTU = (minMTU + maxMTU) / 2
		if currentMTU < 576 {
			currentMTU = 576

		}
		if lastMTU == currentMTU {
			return 0, fmt.Errorf("no working MTU found in range %d-%d", origMinMTU, origMaxMTU)
		}
	}
	if maxMTU < minMTU || maxMTU < 576 {
		return 0, fmt.Errorf("no working MTU found in the range %d-%d", origMinMTU, origMaxMTU)
	}

	return maxMTU, nil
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
			if c.verbose {
				log.Printf("Found route to %s via interface %s (MTU: %d)", targetAddr, iface.Name, iface.MTU)
			}
			return iface.MTU, nil
		}
		if c.verbose && err != nil {
			log.Printf("Routing table lookup failed for %s: %v", targetAddr, err)
		}

	case c.verbose:
		log.Printf("Failed to initialize routing table: %v", err)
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
					if c.verbose {
						log.Printf("Found %s in subnet %s on interface %s (MTU: %d)", targetAddr, ipnet.String(), iface.Name, iface.MTU)
					}
					return iface.MTU, nil
				}
			}
		}
	}

	if c.verbose {
		log.Printf("No specific route or subnet found for %s, using default MTU 1500", targetAddr)
	}
	return 1500, nil
}

func (c *Client) testMTU(mtuSize int) (bool, error) {
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

	var network string
	ip := net.ParseIP(c.serverAddr)
	switch {
	case ip != nil && ip.To4() == nil:
		network = "udp6"

	default:
		network = "udp4"
	}

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return false, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return false, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	packetSize := mtuSize - 28
	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	binary.BigEndian.PutUint32(packet[0:4], 0)
	// Flag 2 asks the receiver to acknowledge an MTU probe.
	binary.BigEndian.PutUint32(packet[4:8], 2)

	_, err = conn.Write(packet)
	if err != nil {
		return false, fmt.Errorf("failed to send MTU (%d) test packet: %w", mtuSize, err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		log.Printf("Error setting read deadline: %v", err)
	}
	responseBuffer := make([]byte, 64)
	n, _, err := conn.ReadFromUDP(responseBuffer)

	if err != nil {
		return false, fmt.Errorf("failed to receive MTU (%d) test response: %w", mtuSize, err)
	}

	if n >= 4 {
		status := binary.BigEndian.Uint32(responseBuffer[0:4])
		return status == 1, nil // 1 means success
	}

	return false, nil
}

func isIPv4Address(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.To4() != nil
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
	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.MSSClampTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	if c.verbose {
		fmt.Printf("Starting MSS clamping detection test (Original MSS: %d, Max TTL: %d)\n", params.OriginalMSS, params.MaxTTL)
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

	if c.verbose {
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
	startTime := time.Now()

	var latencies []float64
	var errors []error
	successCount := 0

	if c.verbose {
		fmt.Printf("Running DNS test: %d queries (%d serial, %d parallel) for %s %s against %s:%d\n",
			params.Queries, params.Serial, params.Parallel, params.RecordType, params.RecordName, c.dnsServer, c.serverDNSPort)
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.DNSTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	for i := 0; i < params.Serial && i < params.Queries; i++ {
		queryStart := time.Now()
		err := c.performDNSQuery(params.RecordType, params.RecordName)
		queryDuration := time.Since(queryStart)

		switch {
		case err != nil:
			errors = append(errors, err)
			if c.verbose {
				fmt.Printf("Serial query %d failed: %v\n", i+1, err)
			}

		default:
			latencies = append(latencies, float64(queryDuration.Nanoseconds())/1000000)
			successCount++
			if c.verbose {
				fmt.Printf("Serial query %d: %.2fms\n", i+1, float64(queryDuration.Nanoseconds())/1000000)
			}
		}

		if progressCallback != nil {
			completedQueries := i + 1
			progress := (float64(completedQueries) / float64(params.Queries)) * 100.0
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

	remaining := params.Queries - params.Serial
	if remaining > 0 {
		var wg sync.WaitGroup
		resultsChan := make(chan float64, remaining)
		errorsChan := make(chan error, remaining)

		batchSize := params.Parallel
		for i := 0; i < remaining; i += batchSize {
			batchEnd := i + batchSize
			if batchEnd > remaining {
				batchEnd = remaining
			}

			for j := i; j < batchEnd; j++ {
				wg.Add(1)
				go func(queryNum int) {
					defer wg.Done()
					queryStart := time.Now()
					err := c.performDNSQuery(params.RecordType, params.RecordName)
					queryDuration := time.Since(queryStart)

					switch {
					case err != nil:
						errorsChan <- err
						if c.verbose {
							fmt.Printf("Parallel query %d failed: %v\n", queryNum+params.Serial+1, err)
						}

					default:
						latency := float64(queryDuration.Nanoseconds()) / 1000000
						resultsChan <- latency
						if c.verbose {
							fmt.Printf("Parallel query %d: %.2fms\n", queryNum+params.Serial+1, latency)
						}
					}

					if progressCallback != nil {
						completedQueries := params.Serial + queryNum + 1
						progress := (float64(completedQueries) / float64(params.Queries)) * 100.0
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

	endTime := time.Now()
	duration := endTime.Sub(startTime).Seconds()

	result := &common.TestResult{
		Type:      common.DNSTest,
		StartTime: startTime,
		EndTime:   endTime,
		Duration:  duration,
	}

	if len(latencies) > 0 {
		sort.Float64s(latencies)
		result.MinLatency = latencies[0]
		result.MaxLatency = latencies[len(latencies)-1]

		sum := 0.0
		for _, lat := range latencies {
			sum += lat
		}
		result.MeanLatency = sum / float64(len(latencies))

		switch {
		case len(latencies)%2 == 0:
			result.MedianLatency = (latencies[len(latencies)/2-1] + latencies[len(latencies)/2]) / 2

		default:
			result.MedianLatency = latencies[len(latencies)/2]
		}

		if len(latencies) > 1 {
			var jitters []float64
			for i := 1; i < len(latencies); i++ {
				jitter := math.Abs(latencies[i] - latencies[i-1])
				jitters = append(jitters, jitter)
			}

			if len(jitters) > 0 {
				sort.Float64s(jitters)
				result.MinJitter = jitters[0]
				result.MaxJitter = jitters[len(jitters)-1]

				jitterSum := 0.0
				for _, jit := range jitters {
					jitterSum += jit
				}
				result.MeanJitter = jitterSum / float64(len(jitters))

				switch {
				case len(jitters)%2 == 0:
					result.MedianJitter = (jitters[len(jitters)/2-1] + jitters[len(jitters)/2]) / 2

				default:
					result.MedianJitter = jitters[len(jitters)/2]
				}

				p95Index := int(float64(len(jitters)) * 0.95)
				if p95Index >= len(jitters) {
					p95Index = len(jitters) - 1
				}
				result.JitterP95 = jitters[p95Index]

				p99Index := int(float64(len(jitters)) * 0.99)
				if p99Index >= len(jitters) {
					p99Index = len(jitters) - 1
				}
				result.JitterP99 = jitters[p99Index]
			}
		}
	}

	result.PacketsSent = int64(params.Queries)
	result.PacketsReceived = int64(successCount)
	if params.Queries > 0 {
		result.PacketLoss = float64(params.Queries-successCount) / float64(params.Queries) * 100
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.DNSTest,
			Progress:    100.0,
			ElapsedTime: duration,
			PacketsSent: int64(params.Queries),
			Status:      "completed",
		})
	}

	return result, nil
}

func (c *Client) performDNSQuery(recordType string, recordName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(c.dnsServer, fmt.Sprintf("%d", c.serverDNSPort)))
	}}

	switch strings.ToUpper(recordType) {
	case "A":
		_, err := resolver.LookupIP(ctx, "ip4", recordName)
		return err
	case "AAAA":
		_, err := resolver.LookupIP(ctx, "ip6", recordName)
		return err
	case "CNAME":
		_, err := resolver.LookupCNAME(ctx, recordName)
		return err
	case "MX":
		_, err := resolver.LookupMX(ctx, recordName)
		return err
	case "TXT":
		_, err := resolver.LookupTXT(ctx, recordName)
		return err
	case "NS":
		_, err := resolver.LookupNS(ctx, recordName)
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

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunHTTPTest(params common.HTTPTestParams) (*common.TestResult, error) {
	return c.RunHTTPTestWithProgress(params, nil)
}

// RunHTTPTestWithProgress times HTTP requests to the configured URL. The progress callback is optional.
func (c *Client) RunHTTPTestWithProgress(params common.HTTPTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	startTime := time.Now()

	var latencies []float64
	var errors []error
	var httpResults []*httpRequestResult
	successCount := 0

	if c.verbose {
		fmt.Printf("Running HTTP test: %d requests (%d serial, %d parallel) %s %s\n",
			params.Queries, params.Serial, params.Parallel, params.Method, params.URL)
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
	case params.PayloadFile != "":
		var err error
		payload, err = os.ReadFile(params.PayloadFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read payload file: %w", err)
		}

	case params.Payload != "":
		payload = []byte(params.Payload)
	}

	for i := 0; i < params.Serial && i < params.Queries; i++ {
		result := c.performHTTPRequest(params.Method, params.URL, payload)

		switch {
		case result.Error != nil:
			errors = append(errors, result.Error)
			if c.verbose {
				fmt.Printf("Serial request %d failed: %v\n", i+1, result.Error)
			}

		default:
			latencies = append(latencies, result.TotalTime)
			httpResults = append(httpResults, result)
			successCount++
			if c.verbose {
				fmt.Printf("Serial request %d: %.2fms (status: %d)\n", i+1, result.TotalTime, result.StatusCode)
			}
		}

		if progressCallback != nil {
			completedRequests := i + 1
			progress := (float64(completedRequests) / float64(params.Queries)) * 100.0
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

	remaining := params.Queries - params.Serial
	if remaining > 0 {
		var wg sync.WaitGroup
		resultsChan := make(chan *httpRequestResult, remaining)
		errorsChan := make(chan error, remaining)

		batchSize := params.Parallel
		for i := 0; i < remaining; i += batchSize {
			batchEnd := i + batchSize
			if batchEnd > remaining {
				batchEnd = remaining
			}

			for j := i; j < batchEnd; j++ {
				wg.Add(1)
				go func(queryNum int) {
					defer wg.Done()
					result := c.performHTTPRequest(params.Method, params.URL, payload)

					switch {
					case result.Error != nil:
						errorsChan <- result.Error
						if c.verbose {
							fmt.Printf("Parallel request %d failed: %v\n", queryNum+params.Serial+1, result.Error)
						}

					default:
						resultsChan <- result
						if c.verbose {
							fmt.Printf("Parallel request %d: %.2fms (status: %d)\n", queryNum+params.Serial+1, result.TotalTime, result.StatusCode)
						}
					}

					if progressCallback != nil {
						completedRequests := params.Serial + queryNum + 1
						progress := (float64(completedRequests) / float64(params.Queries)) * 100.0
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

	result := &common.TestResult{
		Type:      common.HTTPTest,
		StartTime: startTime,
		EndTime:   endTime,
		Duration:  duration,
	}

	if len(latencies) > 0 {
		sort.Float64s(latencies)
		result.MinLatency = latencies[0]
		result.MaxLatency = latencies[len(latencies)-1]

		sum := 0.0
		for _, lat := range latencies {
			sum += lat
		}
		result.MeanLatency = sum / float64(len(latencies))

		switch {
		case len(latencies)%2 == 0:
			result.MedianLatency = (latencies[len(latencies)/2-1] + latencies[len(latencies)/2]) / 2

		default:
			result.MedianLatency = latencies[len(latencies)/2]
		}

		if len(latencies) > 1 {
			var jitters []float64
			for i := 1; i < len(latencies); i++ {
				jitter := math.Abs(latencies[i] - latencies[i-1])
				jitters = append(jitters, jitter)
			}

			if len(jitters) > 0 {
				sort.Float64s(jitters)
				result.MinJitter = jitters[0]
				result.MaxJitter = jitters[len(jitters)-1]

				jitterSum := 0.0
				for _, jit := range jitters {
					jitterSum += jit
				}
				result.MeanJitter = jitterSum / float64(len(jitters))

				switch {
				case len(jitters)%2 == 0:
					result.MedianJitter = (jitters[len(jitters)/2-1] + jitters[len(jitters)/2]) / 2

				default:
					result.MedianJitter = jitters[len(jitters)/2]
				}

				p95Index := int(float64(len(jitters)) * 0.95)
				if p95Index >= len(jitters) {
					p95Index = len(jitters) - 1
				}
				result.JitterP95 = jitters[p95Index]

				p99Index := int(float64(len(jitters)) * 0.99)
				if p99Index >= len(jitters) {
					p99Index = len(jitters) - 1
				}
				result.JitterP99 = jitters[p99Index]
			}
		}
	}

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
	}

	result.PacketsSent = int64(params.Queries)
	result.PacketsReceived = int64(successCount)
	if params.Queries > 0 {
		result.PacketLoss = float64(params.Queries-successCount) / float64(params.Queries) * 100
	}

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.HTTPTest,
			Progress:    100.0,
			ElapsedTime: duration,
			PacketsSent: int64(params.Queries),
			Status:      "completed",
		})
	}

	return result, nil
}

func (c *Client) performHTTPRequest(method, url string, payload []byte) *httpRequestResult {
	result := &httpRequestResult{}

	var dnsStart, dnsEnd time.Time
	var tcpStart, tcpEnd time.Time
	var tlsStart, tlsEnd time.Time
	var requestStart time.Time

	trace := &httptrace.ClientTrace{
		DNSStart: func(info httptrace.DNSStartInfo) {
			dnsStart = time.Now()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			dnsEnd = time.Now()
			if !dnsStart.IsZero() {
				result.DNSLookupTime = float64(dnsEnd.Sub(dnsStart).Nanoseconds()) / 1000000
			}
		},
		ConnectStart: func(network, addr string) {
			tcpStart = time.Now()
		},
		ConnectDone: func(network, addr string, err error) {
			tcpEnd = time.Now()
			if !tcpStart.IsZero() {
				result.TCPConnectTime = float64(tcpEnd.Sub(tcpStart).Nanoseconds()) / 1000000
			}
		},
		TLSHandshakeStart: func() {
			tlsStart = time.Now()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			tlsEnd = time.Now()
			if !tlsStart.IsZero() {
				result.TLSHandshakeTime = float64(tlsEnd.Sub(tlsStart).Nanoseconds()) / 1000000
			}
		},
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
	}

	var req *http.Request
	var err error

	switch {
	case len(payload) > 0:
		req, err = http.NewRequest(method, url, strings.NewReader(string(payload)))
		result.RequestSize = int64(len(payload))

	default:
		req, err = http.NewRequest(method, url, nil)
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

	requestStart = time.Now()
	resp, err := client.Do(req)
	requestEnd := time.Now()

	result.TotalTime = float64(requestEnd.Sub(requestStart).Nanoseconds()) / 1000000

	if err != nil {
		result.Error = err
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		result.Error = err
		return result
	}

	result.ResponseSize = int64(len(body))

	return result
}

// Convenience wrappers for protocol-specific parameter structs
func (c *Client) RunQoSTest(params common.QoSTestParams) (*common.TestResult, error) {
	return c.RunQoSTestWithProgress(params, nil)
}

// RunQoSTestWithProgress measures DSCP handling on the UDP path with optional progress updates.
func (c *Client) RunQoSTestWithProgress(params common.QoSTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	startTime := time.Now()

	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.QoSTest,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "starting",
		})
	}

	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	var lastErr error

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

		originalAddr := c.serverAddr
		c.serverAddr = addr

		result, err := c.runQoSTestSingleAddress(params)

		c.serverAddr = originalAddr

		if err != nil {
			lastErr = err
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error running QoS test on address %s: %v", addr, err)
			}
			continue
		}

		switch {
		case combinedResult == nil:
			combinedResult = result

		default:
			combinedResult.BytesSent += result.BytesSent
			combinedResult.BytesReceived += result.BytesReceived
			combinedResult.PacketsSent += result.PacketsSent
			combinedResult.PacketsReceived += result.PacketsReceived

			if result.Duration > combinedResult.Duration {
				combinedResult.Duration = result.Duration
			}
		}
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

func (c *Client) runQoSTestSingleAddress(params common.QoSTestParams) (*common.TestResult, error) {
	switch params.Mode {
	case "disabled":
		return nil, fmt.Errorf("QoS testing is disabled")
	case "default":
		return c.runQoSDefaultMode(params)
	case "specific":
		return c.runQoSSpecificMode(params)
	case "full":
		return c.runQoSFullMode(params)
	default:
		return nil, fmt.Errorf("invalid QoS mode: %s", params.Mode)
	}
}

func (c *Client) runQoSDefaultMode(params common.QoSTestParams) (*common.TestResult, error) {
	dscpValues := []int{0, 8, 16, 24, 32, 40, 46, 48} // CS0, CS1, CS2, CS3, CS4, CS5, EF, CS6

	result := &common.TestResult{
		Type:       common.QoSTest,
		StartTime:  time.Now(),
		QoSResults: make(map[string]interface{}),
	}

	qosResults := make(map[string]interface{})

	for _, dscp := range dscpValues {
		testResult, err := c.runSingleQoSTest(dscp, 5, 10)
		if err != nil {
			if c.verbose {
				log.Printf("QoS test failed for DSCP %d: %v", dscp, err)
			}
			continue
		}

		qosResults[fmt.Sprintf("dscp_%d", dscp)] = map[string]interface{}{
			"dscp_sent":     testResult.DSCPSent,
			"dscp_received": testResult.DSCPReceived,
			"dscp_remarked": testResult.DSCPRemarked,
			"throughput":    testResult.MeanThroughput,
			"packet_loss":   testResult.PacketLoss,
		}

		result.BytesSent += testResult.BytesSent
		result.BytesReceived += testResult.BytesReceived
		result.PacketsSent += testResult.PacketsSent
		result.PacketsReceived += testResult.PacketsReceived
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()
	result.QoSResults = qosResults

	if result.BytesSent > 0 {
		result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
	}

	return result, nil
}

func (c *Client) runQoSSpecificMode(params common.QoSTestParams) (*common.TestResult, error) {
	return c.runSingleQoSTest(params.DSCP, params.Duration, params.Bandwidth)
}

func (c *Client) runQoSFullMode(params common.QoSTestParams) (*common.TestResult, error) {
	dscpValues := []int{0, 8, 16, 24, 32, 40, 46, 48} // CS0, CS1, CS2, CS3, CS4, CS5, EF, CS6

	result := &common.TestResult{
		Type:       common.QoSTest,
		StartTime:  time.Now(),
		QoSResults: make(map[string]interface{}),
	}

	qosResults := make(map[string]interface{})

	for _, dscp := range dscpValues {
		testResult, err := c.runSingleQoSTest(dscp, params.Duration, params.Bandwidth)
		if err != nil {
			if c.verbose {
				log.Printf("QoS test failed for DSCP %d: %v", dscp, err)
			}
			continue
		}

		qosResults[fmt.Sprintf("dscp_%d", dscp)] = map[string]interface{}{
			"dscp_sent":     testResult.DSCPSent,
			"dscp_received": testResult.DSCPReceived,
			"dscp_remarked": testResult.DSCPRemarked,
			"throughput":    testResult.MeanThroughput,
			"packet_loss":   testResult.PacketLoss,
			"latency":       testResult.MeanLatency,
			"jitter":        testResult.MeanJitter,
		}

		result.BytesSent += testResult.BytesSent
		result.BytesReceived += testResult.BytesReceived
		result.PacketsSent += testResult.PacketsSent
		result.PacketsReceived += testResult.PacketsReceived
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()
	result.QoSResults = qosResults

	if result.BytesSent > 0 {
		result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
	}

	return result, nil
}

func (c *Client) runSingleQoSTest(dscp int, duration int, bandwidth int) (*common.TestResult, error) {
	packetSize := 1400
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

	var network string
	ip := net.ParseIP(c.serverAddr)
	switch {
	case ip != nil && ip.To4() == nil:
		network = "udp6"

	default:
		network = "udp4"
	}

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if err := c.setDSCP(conn, dscp, network); err != nil {
		if c.verbose {
			log.Printf("Warning: Failed to set DSCP value %d: %v", dscp, err)
		}
	}

	if c.verbose {
		log.Printf("QoS: Connected to %s with DSCP %d", serverAddr, dscp)
	}

	result := &common.TestResult{
		Type:         common.QoSTest,
		StartTime:    time.Now(),
		DSCPSent:     dscp,
		DSCPReceived: -1,
		DSCPRemarked: false,
	}

	packet := make([]byte, packetSize)
	if _, err := rand.Read(packet[8:]); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	bitsPerSecond := bandwidth * 1000000 // Convert Mbps to bps
	bitsPerPacket := packetSize * 8
	packetsPerSecond := bitsPerSecond / bitsPerPacket

	if packetsPerSecond < 10 {
		packetsPerSecond = 10
	}

	packetDelay := time.Second / time.Duration(packetsPerSecond)

	bytesSent := int64(0)
	packetsSent := uint32(0)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	ticker := time.NewTicker(packetDelay)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("QoS: Test completed, sent %d packets (%d bytes) with DSCP %d", packetsSent, bytesSent, dscp)
			}

			controlPacket := make([]byte, 16)
			binary.BigEndian.PutUint32(controlPacket[0:4], packetsSent)  // Sequence number
			binary.BigEndian.PutUint32(controlPacket[4:8], 1)            // Flag bit 0 set (control packet)
			binary.BigEndian.PutUint32(controlPacket[8:12], packetsSent) // Total packets sent
			binary.BigEndian.PutUint32(controlPacket[12:16], uint32(dscp))

			_, err := conn.Write(controlPacket)
			if err != nil {
				return nil, fmt.Errorf("failed to send control packet: %w", err)
			}

			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				log.Printf("Error setting read deadline: %v", err)
			}

			resultBuffer := make([]byte, 4096)
			n, _, err := conn.ReadFromUDP(resultBuffer)
			if err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			var serverResult common.TestResult
			if err := json.Unmarshal(resultBuffer[:n], &serverResult); err != nil {
				return nil, fmt.Errorf("failed to parse test result: %w", err)
			}

			result.EndTime = time.Now()
			result.Duration = result.EndTime.Sub(result.StartTime).Seconds()
			result.BytesSent = bytesSent
			result.PacketsSent = int64(packetsSent)
			result.BytesReceived = serverResult.BytesReceived
			result.PacketsReceived = serverResult.PacketsReceived
			result.DSCPReceived = serverResult.DSCPReceived
			result.DSCPRemarked = (result.DSCPSent != result.DSCPReceived)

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
			binary.BigEndian.PutUint32(packet[0:4], packetsSent)
			binary.BigEndian.PutUint32(packet[4:8], 0) // Regular data packet

			n, err := conn.Write(packet)
			if err != nil {
				return nil, fmt.Errorf("failed to send packet: %w", err)
			}

			bytesSent += int64(n)
			packetsSent++
		}
	}
}

func (c *Client) StartPCAPCapture(outputFile string, enabledTests []common.TestType) error {
	if c.pcapCapture != nil {
		return fmt.Errorf("PCAP capture already active")
	}

	var customFilter string
	if configWithPCAP, ok := c.config.(interface{ PCAPFilter() string }); ok {
		customFilter = configWithPCAP.PCAPFilter()
	}

	var bufferSize int = 10000
	if configWithBuffer, ok := c.config.(interface{ PCAPBufferSize() int }); ok {
		bufferSize = configWithBuffer.PCAPBufferSize()
	}

	var maxSize int64 = 100 * 1024 * 1024
	if configWithMaxSize, ok := c.config.(interface{ PCAPMaxSize() int64 }); ok {
		maxSize = configWithMaxSize.PCAPMaxSize()
	}

	filter := customFilter
	if filter == "" {
		enabledTestStrings := make([]string, len(enabledTests))
		for i, test := range enabledTests {
			enabledTestStrings[i] = string(test)
		}
		filter = pcap.GenerateAutoFilter(c.serverTCPPort, c.serverUDPPort, c.serverQUICPort, c.serverAddr, enabledTestStrings)
	}

	config := pcap.CaptureConfig{
		OutputFile:     outputFile,
		Filter:         filter,
		RingBufferSize: bufferSize,
		MaxFileSize:    maxSize,
	}

	liveCapture, err := pcap.NewLiveCapture(config)
	if err != nil {
		return fmt.Errorf("failed to create PCAP capture: %w", err)
	}

	if err := liveCapture.StartLiveCapture(); err != nil {
		return fmt.Errorf("failed to start PCAP capture: %w", err)
	}

	c.pcapCapture = liveCapture

	if c.verbose {
		log.Printf("Started PCAP capture to %s with filter: %s", outputFile, filter)
	}

	return nil
}

// StopPCAPCapture stops the client capture. It also succeeds when no capture was started.
func (c *Client) StopPCAPCapture() error {
	if c.pcapCapture == nil {
		return nil
	}

	if err := c.pcapCapture.StopLiveCapture(); err != nil {
		return fmt.Errorf("failed to stop PCAP capture: %w", err)
	}

	if c.verbose {
		packetCount, fileSize := c.pcapCapture.GetStats()
		log.Printf("Stopped PCAP capture: %d packets, %d bytes written", packetCount, fileSize)
	}

	c.pcapCapture = nil
	return nil
}

// IsPCAPActive reports whether the client is currently capturing packets.
func (c *Client) IsPCAPActive() bool {
	return c.pcapCapture != nil && c.pcapCapture.IsActive()
}

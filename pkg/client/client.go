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
	config           interface{}
	pcapCapture      *pcap.LiveCapture

	pcapECN            *pcap.ECNAnalyzer
	pcapDSCP           *pcap.DSCPAnalyzer
	detectedTFOMu      sync.Mutex
	detectedTFOEnabled bool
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

// SetTLSPort sets the TLS port for the client
func (c *Client) SetTLSPort(port int) {
	c.serverTLSPort = port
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

func (c *Client) runTCPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if testReq.UseFastOpen {
		if !c.detectAndCacheTFO(ctx, testReq) {
			testReq.UseFastOpen = false
		}
	}

	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		var result *common.TestResult
		var err error

		switch {
		case addrTestReq.UseFastOpen:
			switch {
			case addrTestReq.UseTLS:
				result, err = c.runTLSFastOpenTestSingleAddress(&addrTestReq)

			default:
				result, err = c.runTCPFastOpenTestSingleAddress(&addrTestReq)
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
			if testReq.Verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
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

func (c *Client) runTCPTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, testReq.Parallel)
	errors := make(chan error, testReq.Parallel)

	monitoringInterval := testReq.MonitoringInterval

	var plateauNotified bool

	var intervalMutex sync.Mutex
	var intervalMetrics []common.IntervalMetric
	var totalBytesSent int64
	var totalPacketsSent int64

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

	if testReq.MTU > 0 && dataSize > testReq.MTU {
		dataSize = (dataSize / (testReq.MTU - 40)) * (testReq.MTU - 40)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	startTime := time.Now()
	mode := testReq.TestMode
	autoX := testReq.AutoShortTermSeconds
	autoY := testReq.AutoLongTermSeconds

	var ctx context.Context
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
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
				if mode == "auto" {
					if elapsed >= float64(testReq.MaxTimeToPlateauSeconds) && !plateauNotified {
						if plateauCallback != nil {
							plateauCallback(common.PlateauInfo{
								TestType:    common.TCPTest,
								TestSize:    testReq.Size,
								ElapsedTime: elapsed,
								CurrentRate: currentThroughput,
								Intervals:   append([]common.IntervalMetric(nil), intervalMetrics...),
							})
						}
						plateauNotified = true
						go func() {
							time.Sleep(time.Duration(testReq.RunAfterPlateauSeconds) * time.Second)
							cancel()
						}()
						intervalMutex.Unlock()
						return
					}
					if common.HasConverged(intervalMetrics, autoX, autoY, 0.01, monitoringInterval) && elapsed >= float64(testReq.MinAutoRunSeconds) {
						if plateauCallback != nil && !plateauNotified {
							plateauCallback(common.PlateauInfo{
								TestType:    common.TCPTest,
								TestSize:    testReq.Size,
								ElapsedTime: elapsed,
								CurrentRate: currentThroughput,
								Intervals:   append([]common.IntervalMetric(nil), intervalMetrics...),
							})
							plateauNotified = true
						}
						go func() {
							time.Sleep(time.Duration(testReq.RunAfterPlateauSeconds) * time.Second)
							cancel()
						}()
						intervalMutex.Unlock()
						return
					}
				}
				intervalMutex.Unlock()
			}
		}
	}()

	for i := 0; i < testReq.Parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTCPTestWithIntervals(ctx, connID, testReq, data, &intervalMutex, &totalBytesSent, &totalPacketsSent, progressCallback, plateauCallback)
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
	totalResult.Size = testReq.Size
	totalResult.Parallel = testReq.Parallel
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

func (c *Client) runTCPFastOpenTestSingleAddress(testReq *common.TestRequest) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, testReq.Parallel)
	errors := make(chan error, testReq.Parallel)

	var dataSize int
	switch testReq.Size {
	case common.SmallTest:
		dataSize = testReq.PayloadSize
	case common.MediumTest:
		dataSize = testReq.PayloadSize
	case common.LargeTest:
		dataSize = testReq.PayloadSize
	default:
		return nil, fmt.Errorf("invalid test size: %s", testReq.Size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	for i := 0; i < testReq.Parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTCPFastOpenTest(connID, testReq, data)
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
	totalResult.Size = testReq.Size
	totalResult.Parallel = testReq.Parallel
	totalResult.Duration = totalResult.EndTime.Sub(totalResult.StartTime).Seconds()
	totalResult.FastOpenSuccessful = fastOpenSuccessCount > 0
	totalResult.MTUHint = testReq.MTUHint
	if testReq.MTU > 0 {
		totalResult.MTUHint = testReq.MTU
	}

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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithTCPParams(params)
	testReq.UseFastOpen = true
	if !c.detectAndCacheTFO(ctx, testReq) {
		return nil, fmt.Errorf("TCP Fast Open not available or disabled")
	}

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

			testReq := common.ConfigToTestRequest(
				c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
				c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
			).WithTCPParams(params)
			testReq.MTUHint = mtuSize

			var result *common.TestResult
			switch {
			case c.useTLS:
				result, err = c.runTLSFastOpenTestSingleAddress(testReq)

			default:
				result, err = c.runTCPFastOpenTestSingleAddress(testReq)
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

		testReq := common.ConfigToTestRequest(
			c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
			c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
		).WithTCPParams(params)
		testReq.Parallel = 1
		testReq.Duration = 5
		testReq.MTUHint = testMTU

		var result *common.TestResult
		var err error

		switch {
		case c.useTLS:
			result, err = c.runTLSFastOpenTestSingleAddress(testReq)

		default:
			result, err = c.runTCPFastOpenTestSingleAddress(testReq)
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

func (c *Client) runTLSFastOpenTestSingleAddress(testReq *common.TestRequest) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, testReq.Parallel)
	errors := make(chan error, testReq.Parallel)

	var dataSize int
	switch testReq.Size {
	case common.SmallTest:
		dataSize = testReq.PayloadSize
	case common.MediumTest:
		dataSize = testReq.PayloadSize
	case common.LargeTest:
		dataSize = testReq.PayloadSize
	default:
		return nil, fmt.Errorf("invalid test size: %s", testReq.Size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	for i := 0; i < testReq.Parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTLSFastOpenTest(connID, testReq, data)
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
	totalResult.Size = testReq.Size
	totalResult.Parallel = testReq.Parallel
	totalResult.Duration = totalResult.EndTime.Sub(totalResult.StartTime).Seconds()
	totalResult.FastOpenSuccessful = fastOpenSuccessCount > 0
	totalResult.MTUHint = testReq.MTUHint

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

func (c *Client) runSingleTCPFastOpenTest(connID int, testReq *common.TestRequest, data []byte) (*common.TestResult, error) {
	serverAddr := net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(testReq.ServerTCPPort))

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

	if testReq.Verbose {
		log.Printf("Connection %d: Connected to %s (Fast Open: %v, Connect Time: %v)",
			connID, serverAddr, fastOpenSuccessful, connectTime)
	}

	if testReq.BufferSize > 0 {
		bufSizeBytes := testReq.BufferSize * 1024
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
		Buffer      int             `json:"buffer-size"`
		UseFastOpen bool            `json:"use-fast-open"`
		MTUHint     int             `json:"mtu-hint"`
	}{
		Type:        testReq.TestType,
		Size:        testReq.Size,
		Parallel:    testReq.Parallel,
		Duration:    testReq.Duration,
		Buffer:      testReq.BufferSize,
		UseFastOpen: true,
		MTUHint:     testReq.MTUHint,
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

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
	defer cancel()
	mss := tcpEffectiveMSS(c, conn)
	sendChunk := data
	if mss > 0 {
		aligned := alignBytesToMSS(len(data), mss)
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
			ab := alignBytesToMSS(bufBytes, mss)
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

	dataCtx, dataCancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second-200*time.Millisecond)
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
			result.MTUHint = testReq.MTUHint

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
				n, err := conn.Write(sendChunk)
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

func (c *Client) runSingleTLSFastOpenTest(connID int, testReq *common.TestRequest, data []byte) (*common.TestResult, error) {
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

	if testReq.BufferSize > 0 {
		bufSizeBytes := testReq.BufferSize * 1024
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
		Buffer      int             `json:"buffer-size"`
		UseFastOpen bool            `json:"use-fast-open"`
		MTUHint     int             `json:"mtu-hint"`
	}{
		Type:        testReq.TestType,
		Size:        testReq.Size,
		Parallel:    testReq.Parallel,
		Duration:    testReq.Duration,
		Buffer:      testReq.BufferSize,
		UseFastOpen: true,
		MTUHint:     testReq.MTUHint,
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

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
	defer cancel()
	mss := tcpEffectiveMSS(c, conn)
	sendChunk := data
	if mss > 0 {
		aligned := alignBytesToMSS(len(data), mss)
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
			ab := alignBytesToMSS(bufBytes, mss)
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

	dataCtx, dataCancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second-200*time.Millisecond)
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
			result.MTUHint = testReq.MTUHint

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
				n, err := conn.Write(sendChunk)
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

func (c *Client) runSingleTCPTestWithIntervals(ctx context.Context, connID int, testReq *common.TestRequest, data []byte, intervalMutex *sync.Mutex, totalBytesSent *int64, totalPacketsSent *int64, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	var serverAddr string
	var port int
	switch {
	case testReq.UseTLS:
		port = testReq.ServerTLSPort

	default:
		port = testReq.ServerTCPPort
	}

	switch {
	case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
		serverAddr = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(port))

	case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
		serverAddr = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, port)

	default:
		serverAddr = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(port))
	}

	var conn net.Conn
	var err error

	switch {
	case testReq.UseTLS:
		tlsConfig := &tls.Config{
			InsecureSkipVerify: !testReq.TLSVerifyCert,
			ServerName:         testReq.ServerAddr,
		}
		conn, err = tls.Dial("tcp", serverAddr, tlsConfig)

	default:
		conn, err = net.Dial("tcp", serverAddr)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if testReq.Verbose {
		log.Printf("Connection %d: Connected to %s", connID, serverAddr)
	}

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
		Buffer   int             `json:"buffer-size"`
	}{
		Type:     testReq.TestType,
		Size:     testReq.Size,
		Parallel: testReq.Parallel,
		Duration: testReq.Duration,
		Buffer:   testReq.BufferSize,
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
	if testReq.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(testReq.Duration)*time.Second)
		defer cancel()
	}
	mss := tcpEffectiveMSS(c, conn)
	sendChunk := data
	if mss > 0 {
		aligned := alignBytesToMSS(len(data), mss)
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
			ab := alignBytesToMSS(bufBytes, mss)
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

	var dataCtx context.Context
	var dataCancel context.CancelFunc
	switch {
	case testReq.Duration > 0:
		dataCtx, dataCancel = context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second-200*time.Millisecond)

	default:
		dataCtx, dataCancel = context.WithCancel(context.Background())
	}
	defer dataCancel()

	bytesSent := int64(0)
	dataSendingComplete := false
	startTime := time.Now()
	lastProgressUpdate := startTime

	if progressCallback != nil && connID == 0 { // Only update progress from first connection
		progressCallback(common.TestProgress{
			TestType:    testReq.TestType,
			TestSize:    testReq.Size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	for {
		select {
		case <-ctx.Done():
			if testReq.Verbose {
				log.Printf("Connection %d: Test completed, sent %d bytes", connID, bytesSent)
			}

			if progressCallback != nil && connID == 0 { // Only update progress from first connection
				progress := 100.0
				if testReq.Duration <= 0 {
					progress = 0.0
				}
				progressCallback(common.TestProgress{
					TestType:    testReq.TestType,
					TestSize:    testReq.Size,
					Progress:    progress,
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

			elapsed := time.Since(startTime).Seconds()
			if elapsed > 0 {
				result.EndTime = time.Now()
				if result.StartTime.IsZero() {
					result.StartTime = result.EndTime.Add(-time.Duration(elapsed) * time.Second)
				}
				result.Duration = elapsed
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
				n, err := conn.Write(sendChunk)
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
						progress := 0.0
						if testReq.Duration > 0 {
							progress = (elapsed / float64(testReq.Duration)) * 100
							if progress > 100 {
								progress = 100
							}
						}

						progressCallback(common.TestProgress{
							TestType:    testReq.TestType,
							TestSize:    testReq.Size,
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

func (c *Client) runUDPTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback, plateauCallback common.PlateauCallback) (*common.TestResult, error) {
	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		result, err := c.runUDPTestSingleAddress(&addrTestReq, progressCallback, plateauCallback)

		if err != nil {
			if testReq.Verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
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
	var plateauNotified bool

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

	if testReq.Verbose {
		log.Printf("UDP: Connected to %s", serverAddr)
	}

	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet[8:]); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	bitsPerSecond := testReq.Bandwidth * 1000000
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

	monitoringInterval := time.Duration(testReq.MonitoringInterval) * time.Second

	intervalDone := make(chan bool)
	var intervalDoneOnce sync.Once
	mode := testReq.TestMode
	autoX := testReq.AutoShortTermSeconds
	autoY := testReq.AutoLongTermSeconds
	monitoringIntervalSec := int(monitoringInterval / time.Second)

	var ctx context.Context
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
	defer cancel()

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
				if mode == "auto" {
					elapsedSec := time.Since(startTime).Seconds()
					currentRate := common.BytesToMbps(bytesSent, elapsedSec)

					if elapsedSec >= float64(testReq.MaxTimeToPlateauSeconds) && !plateauNotified {
						if plateauCallback != nil {
							plateauCallback(common.PlateauInfo{
								TestType:    common.UDPTest,
								TestSize:    testReq.Size,
								ElapsedTime: elapsedSec,
								CurrentRate: currentRate,
								Intervals:   append([]common.IntervalMetric(nil), intervalMetrics...),
							})
						}
						plateauNotified = true
						go func() {
							time.Sleep(time.Duration(testReq.RunAfterPlateauSeconds) * time.Second)
							intervalDoneOnce.Do(func() { close(intervalDone) })
							cancel()
						}()
						intervalMutex.Unlock()
						return
					}

					if common.HasConverged(intervalMetrics, autoX, autoY, 0.01, monitoringIntervalSec) && elapsedSec >= float64(testReq.MinAutoRunSeconds) {
						if plateauCallback != nil && !plateauNotified {
							plateauCallback(common.PlateauInfo{
								TestType:    common.UDPTest,
								TestSize:    testReq.Size,
								ElapsedTime: elapsedSec,
								CurrentRate: currentRate,
								Intervals:   append([]common.IntervalMetric(nil), intervalMetrics...),
							})
							plateauNotified = true
						}
						go func() {
							time.Sleep(time.Duration(testReq.RunAfterPlateauSeconds) * time.Second)
							intervalDoneOnce.Do(func() { close(intervalDone) })
							cancel()
						}()
						intervalMutex.Unlock()
						return
					}
				}
				intervalMutex.Unlock()
			}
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

			intervalDoneOnce.Do(func() { close(intervalDone) })

			if testReq.Verbose {
				log.Printf("UDP: Test completed, sent %d packets (%d bytes)", packetsSent, bytesSent)
			}

			if progressCallback != nil {
				progressCallback(common.TestProgress{
					TestType:    common.UDPTest,
					TestSize:    testReq.Size,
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
			result.RequestSize = int64(packetSize)
			if err := json.Unmarshal(resultBuffer[:n], &result); err != nil {
				return nil, fmt.Errorf("failed to parse test result: %w", err)
			}

			elapsed := time.Since(startTime).Seconds()
			if elapsed > 0 {
				result.EndTime = time.Now()
				if result.StartTime.IsZero() {
					result.StartTime = result.EndTime.Add(-time.Duration(elapsed) * time.Second)
				}
				result.Duration = elapsed
			}

			result.Size = testReq.Size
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
				progress := 0.0
				if testReq.Duration > 0 {
					progress = (elapsed / float64(testReq.Duration)) * 100.0
					if progress > 100.0 {
						progress = 100.0
					}
				}
				currentRate := common.BytesToMbps(bytesSent, elapsed)

				progressCallback(common.TestProgress{
					TestType:    common.UDPTest,
					TestSize:    testReq.Size,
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
	var serverAddr string
	switch {
	case len(c.serverAddr) > 2 && c.serverAddr[0] == '[' && c.serverAddr[len(c.serverAddr)-1] == ']':
		serverAddr = net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

	default:
		switch ip := net.ParseIP(c.serverAddr); {
		case ip != nil && ip.To4() == nil && c.serverAddr != "localhost" && c.serverAddr != "127.0.0.1":
			serverAddr = fmt.Sprintf("[%s]:%d", c.serverAddr, c.serverUDPPort)

		default:
			serverAddr = net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))
		}
	}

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

func (c *Client) runDNSTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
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
		queryStart := time.Now()
		err := c.performDNSQuery(testReq.RecordType, testReq.RecordName)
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
					err := c.performDNSQuery(testReq.RecordType, testReq.RecordName)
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

func (c *Client) performDNSQuery(recordType string, recordName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(c.dnsServerIP, fmt.Sprintf("%d", c.dnsServerPort)))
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

	for i := 0; i < testReq.Serial && i < testReq.Queries; i++ {
		result := c.performHTTPRequest(testReq.Method, testReq.URL, payload)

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
		for i := 0; i < remaining; i += batchSize {
			batchEnd := i + batchSize
			if batchEnd > remaining {
				batchEnd = remaining
			}

			for j := i; j < batchEnd; j++ {
				wg.Add(1)
				go func(queryNum int) {
					defer wg.Done()
					result := c.performHTTPRequest(testReq.Method, testReq.URL, payload)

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
			if testReq.Verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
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
		switch burstRes, err := c.runQoSBurst(testReq); {
		case err == nil && burstRes != nil:
			result.QoSResults["burst"] = burstRes

		case testReq.Verbose && err != nil:
			log.Printf("QoS burst run failed: %v", err)
		}

	default:

		dscpValues := common.MajorDSCPValues
		qosResults := make(map[string]interface{})

		for _, dscp := range dscpValues {
			testResult, err := c.runSingleQoSTest(dscp, testReq.Duration, testReq.Bandwidth)
			if err != nil {
				if testReq.Verbose {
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

		result.QoSResults = qosResults
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

	if result.BytesSent > 0 {
		result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
	}

	return result, nil
}

func (c *Client) runQoSSpecificMode(testReq *common.TestRequest) (*common.TestResult, error) {
	result := &common.TestResult{
		Type:       common.QoSTest,
		StartTime:  time.Now(),
		QoSResults: make(map[string]interface{}),
	}

	switch {
	case testReq.NumDSCPPackets > 0:
		switch burstRes, err := c.runQoSBurst(testReq); {
		case err == nil && burstRes != nil:
			result.QoSResults["burst"] = burstRes

		case testReq.Verbose && err != nil:
			log.Printf("QoS burst run failed: %v", err)
		}

	default:

		testResult, err := c.runSingleQoSTest(testReq.DSCP, testReq.Duration, testReq.Bandwidth)
		if err != nil {
			return nil, err
		}
		return testResult, nil
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

	return result, nil
}

func (c *Client) runQoSBurst(testReq *common.TestRequest) (map[string]interface{}, error) {
	dscpValues := common.MajorDSCPValues
	N := testReq.NumDSCPPackets
	if N <= 0 {
		N = 8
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

	type key struct {
		Burst int
		Seq   int
	}
	var sentCount int
	var totalToSend int = N * len(dscpValues)
	uniq := uint64(time.Now().UnixNano())
	sentMap := make(map[key]common.PacketInfo)
	var echoed []common.PacketInfo

	_ = conn.SetReadDeadline(time.Now().Add(0))
	doneRecv := make(chan struct{})
	go func() {
		defer close(doneRecv)
		buf := make([]byte, 2048)
		recvSeqPerBurst := make(map[int]int)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if len(echoed) >= totalToSend {
						return
					}
					continue
				}
				return
			}
			if n >= 24 {
				seq := int(binary.BigEndian.Uint32(buf[0:4]))
				flags := binary.BigEndian.Uint32(buf[4:8])
				if flags&common.FlagQoSBurst == 0 {
					continue
				}
				burstIdx := int(binary.BigEndian.Uint32(buf[8:12]))
				dscpVal := int(binary.BigEndian.Uint32(buf[12:16]))
				id := binary.BigEndian.Uint64(buf[16:24])
				recvSeq := recvSeqPerBurst[burstIdx]
				recvSeqPerBurst[burstIdx] = recvSeq + 1
				echoed = append(echoed, common.PacketInfo{
					ID:         id,
					DSCP:       dscpVal,
					BurstIndex: burstIdx,
					SendSeq:    seq,
					RecvSeq:    recvSeq,
				})
			}
		}
	}()

	header := make([]byte, 24)
	for b := 0; b < N; b++ {
		for i, dv := range dscpValues {
			seq := b*len(dscpValues) + i
			uniq++
			binary.BigEndian.PutUint32(header[0:4], uint32(seq))
			binary.BigEndian.PutUint32(header[4:8], common.FlagQoSBurst)
			binary.BigEndian.PutUint32(header[8:12], uint32(b))
			binary.BigEndian.PutUint32(header[12:16], uint32(dv))
			binary.BigEndian.PutUint64(header[16:24], uniq)
			_ = c.setDSCP(conn, dv, network)
			_, err := conn.Write(header)
			if err != nil {
				return nil, fmt.Errorf("failed to send burst packet: %w", err)
			}
			sentMap[key{Burst: b, Seq: seq}] = common.PacketInfo{
				ID:         uniq,
				DSCP:       dv,
				BurstIndex: b,
				SendSeq:    seq % len(dscpValues),
				RecvSeq:    -1,
			}
			sentCount++
		}
	}

	timeout := time.After(2 * time.Second)
	select {
	case <-doneRecv:
	case <-timeout:
	}

	control := make([]byte, 16)
	binary.BigEndian.PutUint32(control[0:4], uint32(sentCount))
	binary.BigEndian.PutUint32(control[4:8], 1)
	binary.BigEndian.PutUint32(control[8:12], uint32(sentCount))
	binary.BigEndian.PutUint32(control[12:16], 0)
	_, _ = conn.Write(control)

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(resp)
	var serverQoS map[string]interface{}
	if err == nil && n > 0 {
		var serverResult common.TestResult
		if json.Unmarshal(resp[:n], &serverResult) == nil && serverResult.QoSResults != nil {
			serverQoS = serverResult.QoSResults
		}
	}

	sum := common.AnalyzeOrdering(echoed)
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
		switch burstRes, err := c.runQoSBurst(testReq); {
		case err == nil && burstRes != nil:
			result.QoSResults["burst"] = burstRes

		case testReq.Verbose && err != nil:
			log.Printf("QoS burst run failed: %v", err)
		}

	default:

		dscpValues := common.MajorDSCPValues
		qosResults := make(map[string]interface{})

		for _, dscp := range dscpValues {
			testResult, err := c.runSingleQoSTest(dscp, testReq.Duration, testReq.Bandwidth)
			if err != nil {
				if testReq.Verbose {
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

		result.QoSResults = qosResults
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

	if result.BytesSent > 0 {
		result.MeanThroughput = common.BytesToMbps(result.BytesReceived, result.Duration)
	}

	return result, nil
}

func (c *Client) runSingleQoSTest(dscp int, duration int, bandwidth int) (*common.TestResult, error) {
	packetSize := 1000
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

	ecn := &pcap.ECNAnalyzer{}
	dscp := pcap.NewDSCPAnalyzer()
	liveCapture.AddObserver(ecn)
	liveCapture.AddObserver(dscp)

	if err := liveCapture.StartLiveCapture(); err != nil {
		return fmt.Errorf("failed to start PCAP capture: %w", err)
	}

	c.pcapCapture = liveCapture
	c.pcapECN = ecn
	c.pcapDSCP = dscp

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

func (c *Client) detectAndCacheTFO(ctx context.Context, testReq *common.TestRequest) bool {
	type useTFOCfg interface{ UseTCPFastOpen() bool }
	if cfgTyped, ok := c.config.(useTFOCfg); ok && !cfgTyped.UseTCPFastOpen() {
		c.detectedTFOMu.Lock()
		c.detectedTFOEnabled = false
		c.detectedTFOMu.Unlock()
		return false
	}
	if !isTCPFastOpenSupported() {
		c.detectedTFOMu.Lock()
		c.detectedTFOEnabled = false
		c.detectedTFOMu.Unlock()
		return false
	}

	ctxLocal, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	dialer := &net.Dialer{}
	dialer = setupTCPFastOpenDialer(dialer)
	addr := net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(testReq.ServerTCPPort))
	conn, err := dialer.DialContext(ctxLocal, "tcp", addr)
	if err != nil {
		c.detectedTFOMu.Lock()
		res := c.detectedTFOEnabled
		c.detectedTFOMu.Unlock()
		return res
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{0x00}); err != nil {
		c.detectedTFOMu.Lock()
		res := c.detectedTFOEnabled
		c.detectedTFOMu.Unlock()
		return res
	}

	c.detectedTFOMu.Lock()
	c.detectedTFOEnabled = true
	c.detectedTFOMu.Unlock()
	return true
}

func (c *Client) RunTestsWithRequest(testReq *common.TestRequest) (*common.MultiTestResults, error) {
	startTime := time.Now()
	results := &common.MultiTestResults{
		ServerAddress: testReq.ServerAddr,
		StartTime:     startTime,
		Results:       make(map[common.TestType]common.TestResult),
		Errors:        make(map[common.TestType]error),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	testTypes := testReq.GetTestTypes()
	if len(testTypes) == 0 {
		return nil, fmt.Errorf("no test types specified")
	}

	wantsTCP := false
	for _, tt := range testTypes {
		if tt == common.TCPTest {
			wantsTCP = true
			break
		}
	}

	var tfoAvailable bool
	if wantsTCP {
		tfoAvailable = c.detectAndCacheTFO(ctx, testReq)

		configDisabled := false
		if cfg, ok := c.config.(interface{ UseTCPFastOpen() bool }); ok {
			if !cfg.UseTCPFastOpen() {
				configDisabled = true
			}
		}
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
		case common.UDPTest:
			result, err = c.runUDPTestWithRequest(singleTestReq, nil, nil)
		case common.QUICTest:
			result, err = c.runQUICTestWithRequest(singleTestReq, nil)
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
			results.Errors[testType] = err

		case result != nil:
			results.Results[testType] = *result
		}
	}

	results.EndTime = time.Now()
	return results, nil
}

func (c *Client) RunSingleTestWithRequest(testReq *common.TestRequest) (*common.TestResult, error) {
	switch testReq.TestType {
	case common.TCPTest:
		return c.runTCPTestWithRequest(testReq, nil, nil)
	case common.UDPTest:
		return c.runUDPTestWithRequest(testReq, nil, nil)
	case common.QUICTest:
		return c.runQUICTestWithRequest(testReq, nil)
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

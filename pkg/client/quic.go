package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"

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

func (c *Client) runQUICTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		addrTestReq := *testReq
		addrTestReq.ServerAddr = addr

		result, err := c.runQUICTestSingleAddress(&addrTestReq, progressCallback)

		if err != nil {
			if testReq.Verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error testing QUIC on address %s: %v", addr, err)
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
		return nil, fmt.Errorf("failed to run QUIC test on any resolved address")
	}

	return combinedResult, nil
}

// quicAckTimeout bounds each wait for the server's per-message ack and for
// the final result.
const quicAckTimeout = 15 * time.Second

// quicTLSConfig returns the TLS configuration for QUIC connections. Skip
// verification for self-signed servers unless certificate verification is requested.
func (c *Client) quicTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: !c.tlsVerifyCert, //nolint:gosec // configurable; self-signed test servers are the default workflow
		NextProtos:         []string{"netsplain-quic"},
	}
}

func (c *Client) runQUICTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	var serverAddr string
	QUICOverhead := 44
	// IPv4 QUIC IP packet += 44 bytes
	// IPv6 QUIC IP packet += 64 bytes

	serverAddr = joinHostPort(testReq.ServerAddr, testReq.ServerQUICPort)
	if isIPv6Host(strings.Trim(testReq.ServerAddr, "[]")) {
		QUICOverhead = 64
	}

	var dataSize int

	mtu := testReq.MTU
	if mtu == 0 {
		mtu = 1500
	}
	if mtu <= QUICOverhead {
		// A tiny forced MTU would make the payload size zero or negative
		// (and make([]byte, n) panic on a negative n).
		return nil, fmt.Errorf("MTU %d is too small for a QUIC payload (need more than %d)", mtu, QUICOverhead)
	}
	switch testReq.Size {
	case common.SmallTest:
		dataSize = mtu - QUICOverhead
	case common.MediumTest:
		dataSize = (mtu - QUICOverhead) * 44 // 64K
	case common.LargeTest:
		dataSize = (mtu - QUICOverhead) * 1440 // 2MB
	default:
		return nil, fmt.Errorf("invalid test size: %s", testReq.Size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		return nil, fmt.Errorf("failed to generate random test data: %w", err)
	}

	tlsConf := c.quicTLSConfig()

	session, err := quic.DialAddr(context.Background(), serverAddr, tlsConf, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to establish QUIC session: %w", err)
	}
	defer func() {
		if err := session.CloseWithError(0, "test complete"); err != nil {
			iqlog.Errorf("Error closing QUIC session: %v", err)
		}
	}()

	iqlog.Debugf("QUIC: Connected to %s", serverAddr)

	stream, err := session.OpenStreamSync(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to open QUIC stream: %w", err)
	}
	defer stream.Close()

	testParams := struct {
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Duration int             `json:"duration"`
	}{
		Type:     common.QUICTest,
		Size:     testReq.Size,
		Duration: testReq.Duration,
	}

	if err := json.NewEncoder(stream).Encode(testParams); err != nil {
		return nil, fmt.Errorf("failed to send test parameters: %w", err)
	}

	var ack map[string]string
	if err := json.NewDecoder(stream).Decode(&ack); err != nil {
		return nil, fmt.Errorf("failed to receive server acknowledgment: %w", err)
	}

	if ack["status"] != "ready" {
		return nil, fmt.Errorf("server not ready: %s", ack["status"])
	}

	startTime := time.Now()
	bytesSent := int64(0)
	latencies := make([]float64, 0)
	lastProgressUpdate := startTime

	var intervalMetrics []common.IntervalMetric
	var intervalMutex sync.Mutex
	var lastIntervalTime time.Time = startTime
	var lastIntervalBytes int64 = 0
	var lastIntervalLatencies []float64

	monitoringInterval := effectiveMonitoringInterval(testReq)

	intervalDone := make(chan bool)
	var intervalDoneOnce sync.Once
	stopInterval := func() { intervalDoneOnce.Do(func() { close(intervalDone) }) }
	defer stopInterval()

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
					intervalThroughput := common.BytesToMbps(intervalBytes, intervalDuration)

					var intervalLatency, intervalJitter float64
					if len(latencies) > len(lastIntervalLatencies) {
						newLatencies := latencies[len(lastIntervalLatencies):]
						if len(newLatencies) > 0 {
							var sum float64
							for _, lat := range newLatencies {
								sum += lat
							}
							intervalLatency = sum / float64(len(newLatencies))

							if len(newLatencies) >= 2 {
								_, _, _, _, _, intervalJitter = common.CalculateJitterStatistics(newLatencies)
							}
						}
					}

					metric := common.IntervalMetric{
						Timestamp:  now,
						Throughput: intervalThroughput,
						Latency:    intervalLatency,
						Jitter:     intervalJitter,
						BytesSent:  intervalBytes,
					}
					intervalMetrics = append(intervalMetrics, metric)

					lastIntervalTime = now
					lastIntervalBytes = bytesSent
					lastIntervalLatencies = make([]float64, len(latencies))
					copy(lastIntervalLatencies, latencies)
				}
				intervalMutex.Unlock()
			}
		}
	}()

	// Initialize progress callback if provided
	if progressCallback != nil {
		progressCallback(common.TestProgress{
			TestType:    common.QUICTest,
			TestSize:    testReq.Size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
	defer cancel()

	for {
		select {
		case <-ctx.Done():
			// Stop interval sampling
			stopInterval()

			// Take a consistent snapshot of the counters shared with the
			// interval goroutine.
			intervalMutex.Lock()
			sentBytes := bytesSent
			latenciesSnapshot := append([]float64(nil), latencies...)
			metricsSnapshot := append([]common.IntervalMetric(nil), intervalMetrics...)
			intervalMutex.Unlock()

			iqlog.Debugf("QUIC: Test completed, sent %d bytes", sentBytes)

			// Final progress update
			if progressCallback != nil {
				progressCallback(common.TestProgress{
					TestType:    common.QUICTest,
					TestSize:    testReq.Size,
					Progress:    100.0,
					ElapsedTime: time.Since(startTime).Seconds(),
					BytesSent:   sentBytes,
					Status:      "finishing",
				})
			}

			endMarker := struct {
				End bool `json:"end"`
			}{
				End: true,
			}
			if err := json.NewEncoder(stream).Encode(endMarker); err != nil {
				return nil, fmt.Errorf("failed to send end marker: %w", err)
			}

			_ = stream.SetReadDeadline(time.Now().Add(quicAckTimeout))
			var result common.TestResult
			if err := json.NewDecoder(stream).Decode(&result); err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			result.Type = common.QUICTest
			result.Size = testReq.Size
			result.BytesSent = sentBytes
			result.RequestSize = int64(dataSize)
			result.StartTime = startTime
			result.EndTime = time.Now()
			result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

			result.IntervalMetrics = metricsSnapshot

			switch {
			case len(metricsSnapshot) > 0:
				minThroughput, medianThroughput, maxThroughput, minLatency, avgLatency, maxLatency := common.CalculateIntervalStatistics(metricsSnapshot)
				result.MinThroughput = minThroughput
				result.MaxThroughput = maxThroughput
				result.MeanThroughput = common.BytesToMbps(sentBytes, result.Duration)
				result.MedianThroughput = medianThroughput
				result.MinLatency = minLatency
				result.MeanLatency = avgLatency
				result.MaxLatency = maxLatency

			default:
				throughput := common.BytesToMbps(sentBytes, result.Duration)
				result.MinThroughput = throughput
				result.MeanThroughput = throughput
				result.MedianThroughput = throughput
				result.MaxThroughput = throughput
			}

			// Latency statistics over the raw per-message samples (the
			// interval-based figures were means of means and never set the
			// median, and vanished when no interval elapsed).
			if len(latenciesSnapshot) > 0 {
				result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(latenciesSnapshot)
			}
			if len(latenciesSnapshot) >= 2 {
				result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(latenciesSnapshot)
			}

			return &result, nil

		default:
			packetWithTimestamp := struct {
				Timestamp int64  `json:"timestamp"`
				Data      []byte `json:"data"`
			}{
				Timestamp: time.Now().UnixNano(),
				Data:      data,
			}

			if err := json.NewEncoder(stream).Encode(packetWithTimestamp); err != nil {
				return nil, fmt.Errorf("failed to send data: %w", err)
			}

			var ack struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}
			// Bound the ack wait so a stalled server cannot hold the test
			// open past its duration.
			_ = stream.SetReadDeadline(time.Now().Add(quicAckTimeout))
			if err := json.NewDecoder(stream).Decode(&ack); err != nil {
				return nil, fmt.Errorf("failed to receive ack: %w", err)
			}

			rtt := float64(time.Now().UnixNano()-packetWithTimestamp.Timestamp) / float64(time.Millisecond)

			// The interval goroutine reads these under the same lock, so
			// updates must be synchronized too.
			intervalMutex.Lock()
			bytesSent += int64(len(data))
			latencies = append(latencies, rtt)
			intervalMutex.Unlock()

			// Update progress every 100ms
			if progressCallback != nil && time.Since(lastProgressUpdate) > 100*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := (elapsed / float64(testReq.Duration)) * 100.0
				if progress > 100.0 {
					progress = 100.0
				}
				intervalMutex.Lock()
				sentBytes := bytesSent
				intervalMutex.Unlock()
				currentRate := common.BytesToMbps(sentBytes, elapsed)

				progressCallback(common.TestProgress{
					TestType:    common.QUICTest,
					TestSize:    testReq.Size,
					Progress:    progress,
					ElapsedTime: elapsed,
					CurrentRate: currentRate,
					BytesSent:   sentBytes,
					Status:      "running",
				})
				lastProgressUpdate = time.Now()
			}
			// No pause here: the exchange is already stop-and-wait, and a
			// fixed 10 ms sleep per round trip capped the measured rate.
		}
	}
}

func effectiveMonitoringInterval(testReq *common.TestRequest) time.Duration {
	if testReq.MonitoringInterval <= 0 {
		return time.Second
	}
	return time.Duration(testReq.MonitoringInterval) * time.Second
}

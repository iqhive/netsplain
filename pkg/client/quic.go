package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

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

func (c *Client) runQUICTestSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	var serverAddr string
	QUICOverhead := 44

	switch {
	case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
		serverAddr = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(testReq.ServerQUICPort))
		QUICOverhead = 64

	case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
		serverAddr = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, testReq.ServerQUICPort)
		QUICOverhead = 64

	default:
		serverAddr = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(testReq.ServerQUICPort))
	}

	var dataSize int

	mtu := testReq.MTU
	if mtu == 0 {
		mtu = 1500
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

	tlsConf := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"netsplain-quic"},
	}

	session, err := quic.DialAddr(context.Background(), serverAddr, tlsConf, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to establish QUIC session: %w", err)
	}
	defer func() {
		if err := session.CloseWithError(0, "test complete"); err != nil {
			log.Printf("Error closing QUIC session: %v", err)
		}
	}()

	if testReq.Verbose {
		log.Printf("QUIC: Connected to %s", serverAddr)
	}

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

	monitoringInterval := time.Duration(testReq.MonitoringInterval) * time.Second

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

			close(intervalDone)

			if testReq.Verbose {
				log.Printf("QUIC: Test completed, sent %d bytes", bytesSent)
			}

			if progressCallback != nil {
				progressCallback(common.TestProgress{
					TestType:    common.QUICTest,
					TestSize:    testReq.Size,
					Progress:    100.0,
					ElapsedTime: time.Since(startTime).Seconds(),
					BytesSent:   bytesSent,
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

			var result common.TestResult
			if err := json.NewDecoder(stream).Decode(&result); err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			result.Type = common.QUICTest
			result.Size = testReq.Size
			result.BytesSent = bytesSent
			result.StartTime = startTime
			result.EndTime = time.Now()
			result.Duration = result.EndTime.Sub(result.StartTime).Seconds()

			intervalMutex.Lock()
			result.IntervalMetrics = intervalMetrics
			intervalMutex.Unlock()

			switch {
			case len(intervalMetrics) > 0:
				minThroughput, medianThroughput, maxThroughput, minLatency, avgLatency, maxLatency := common.CalculateIntervalStatistics(intervalMetrics)
				result.MinThroughput = minThroughput
				result.MaxThroughput = maxThroughput
				result.MeanThroughput = common.BytesToMbps(bytesSent, result.Duration)
				result.MedianThroughput = medianThroughput
				result.MinLatency = minLatency
				result.MeanLatency = avgLatency
				result.MaxLatency = maxLatency

			default:
				throughput := common.BytesToMbps(bytesSent, result.Duration)
				result.MinThroughput = throughput
				result.MeanThroughput = throughput
				result.MedianThroughput = throughput
				result.MaxThroughput = throughput
			}

			if len(latencies) >= 2 {
				result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(latencies)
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
			bytesSent += int64(len(data))

			var ack struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}
			if err := json.NewDecoder(stream).Decode(&ack); err != nil {
				return nil, fmt.Errorf("failed to receive ack: %w", err)
			}

			rtt := float64(time.Now().UnixNano()-packetWithTimestamp.Timestamp) / float64(time.Millisecond)
			latencies = append(latencies, rtt)

			if progressCallback != nil && time.Since(lastProgressUpdate) > 100*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := (elapsed / float64(testReq.Duration)) * 100.0
				if progress > 100.0 {
					progress = 100.0
				}
				currentRate := common.BytesToMbps(bytesSent, elapsed)

				progressCallback(common.TestProgress{
					TestType:    common.QUICTest,
					TestSize:    testReq.Size,
					Progress:    progress,
					ElapsedTime: elapsed,
					CurrentRate: currentRate,
					BytesSent:   bytesSent,
					Status:      "running",
				})
				lastProgressUpdate = time.Now()
			}

			time.Sleep(10 * time.Millisecond)
		}
	}
}

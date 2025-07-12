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
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		result, err := c.runQUICTestSingleAddress(params.Size, params.Duration, progressCallback)

		c.serverAddr = originalAddr

		if err != nil {
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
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

func (c *Client) runQUICTestSingleAddress(size common.TestSize, duration int, progressCallback common.ProgressCallback) (*common.TestResult, error) {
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
		return nil, fmt.Errorf("failed to generate random test data: %w", err)
	}

	var serverAddr string
	switch {
	case len(c.serverAddr) > 2 && c.serverAddr[0] == '[' && c.serverAddr[len(c.serverAddr)-1] == ']':
		serverAddr = net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverQUICPort))

	case c.useIPv6 && c.serverAddr != "localhost" && c.serverAddr != "127.0.0.1":
		serverAddr = fmt.Sprintf("[%s]:%d", c.serverAddr, c.serverQUICPort)

	default:
		serverAddr = net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverQUICPort))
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

	if c.verbose {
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
		Size:     size,
		Duration: duration,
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
			TestSize:    size,
			Progress:    0.0,
			ElapsedTime: 0.0,
			Status:      "connecting",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	for {
		select {
		case <-ctx.Done():

			close(intervalDone)

			if c.verbose {
				log.Printf("QUIC: Test completed, sent %d bytes", bytesSent)
			}

			if progressCallback != nil {
				progressCallback(common.TestProgress{
					TestType:    common.QUICTest,
					TestSize:    size,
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
			result.Size = size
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
				progress := (elapsed / float64(duration)) * 100.0
				if progress > 100.0 {
					progress = 100.0
				}
				currentRate := common.BytesToMbps(bytesSent, elapsed)

				progressCallback(common.TestProgress{
					TestType:    common.QUICTest,
					TestSize:    size,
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

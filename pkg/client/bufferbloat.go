// Package client runs network measurements against a configured server.
package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// RunBufferbloatTest compares latency at baseline and under load.
func (c *Client) RunBufferbloatTest(params common.BufferbloatTestParams) (*common.TestResult, error) {
	return c.RunBufferbloatTestWithProgress(params, nil)
}

// RunBufferbloatTestWithProgress compares baseline and loaded latency with optional progress updates.
func (c *Client) RunBufferbloatTestWithProgress(params common.BufferbloatTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if params.Duration <= 0 {
		params.Duration = 10
	}
	if params.BaselineProbeHz <= 0 {
		params.BaselineProbeHz = 5
	}
	if params.LoadPacketSize <= 0 {
		params.LoadPacketSize = 1200
	}
	if params.LoadBandwidth < 0 {
		params.LoadBandwidth = 0
	}

	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		result, err := c.runBufferbloatSingleAddress(params, progressCallback)

		c.serverAddr = originalAddr

		if err != nil {
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error running bufferbloat on %s: %v", addr, err)
			}
			continue
		}
		switch {
		case combinedResult == nil:
			combinedResult = result

		default:
			if result.BufferbloatMs < combinedResult.BufferbloatMs {
				combinedResult = result
			}
		}
	}

	if combinedResult == nil {
		return nil, fmt.Errorf("failed to run bufferbloat test on any resolved address")
	}
	return combinedResult, nil
}

func (c *Client) runBufferbloatSingleAddress(params common.BufferbloatTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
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
		_ = session.CloseWithError(0, "bufferbloat done")
	}()

	stream, err := session.OpenStreamSync(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to open QUIC stream: %w", err)
	}
	defer stream.Close()

	init := struct {
		Type common.TestType `json:"type"`
	}{
		Type: common.QUICTest,
	}
	if err := json.NewEncoder(stream).Encode(init); err != nil {
		return nil, fmt.Errorf("failed to init quic echo: %w", err)
	}
	var ack map[string]string
	_ = json.NewDecoder(stream).Decode(&ack)

	startTime := time.Now()
	baselineLat := make([]float64, 0)
	loadedLat := make([]float64, 0)

	var bytesSent int64
	var intervalMetrics []common.IntervalMetric
	var intervalMutex sync.Mutex
	lastIntervalTime := startTime
	lastIntervalBytes := int64(0)

	monitoringInterval := 1 * time.Second
	if c.config != nil {
		if configWithInterval, ok := c.config.(interface{ MonitoringInterval() int }); ok {
			monitoringInterval = time.Duration(configWithInterval.MonitoringInterval()) * time.Second
		}
	}

	intervalDone := make(chan bool)
	go func() {
		t := time.NewTicker(monitoringInterval)
		defer t.Stop()
		for {
			select {
			case <-intervalDone:
				return
			case now := <-t.C:
				intervalMutex.Lock()
				intervalDuration := now.Sub(lastIntervalTime).Seconds()
				if intervalDuration > 0 {
					intervalBytes := bytesSent - lastIntervalBytes
					throughput := common.BytesToMbps(intervalBytes, intervalDuration)
					intervalMetrics = append(intervalMetrics, common.IntervalMetric{
						Timestamp:  now,
						Throughput: throughput,
						BytesSent:  intervalBytes,
					})
					lastIntervalTime = now
					lastIntervalBytes = bytesSent
				}
				intervalMutex.Unlock()
			}
		}
	}()

	baselineDuration := time.Duration(int(math.Min(float64(params.Duration), 3))) * time.Second
	if baselineDuration <= 0 {
		baselineDuration = 3 * time.Second
	}
	probeInterval := time.Duration(int(float64(time.Second) / float64(params.BaselineProbeHz)))
	if probeInterval <= 0 {
		probeInterval = 200 * time.Millisecond
	}

	baselineCtx, baselineCancel := context.WithTimeout(context.Background(), baselineDuration)
	defer baselineCancel()
	for {
		select {
		case <-baselineCtx.Done():
			goto loadPhase
		default:
			packet := struct {
				Timestamp int64 `json:"timestamp"`
			}{
				Timestamp: time.Now().UnixNano(),
			}
			if err := json.NewEncoder(stream).Encode(packet); err != nil {
				return nil, fmt.Errorf("failed to send baseline probe: %w", err)
			}
			var resp struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}
			if err := json.NewDecoder(stream).Decode(&resp); err != nil {
				return nil, fmt.Errorf("failed to receive baseline ack: %w", err)
			}
			rtt := float64(time.Now().UnixNano()-packet.Timestamp) / float64(time.Millisecond)
			baselineLat = append(baselineLat, rtt)
			time.Sleep(probeInterval)
		}
	}

loadPhase:
	var udpConn *net.UDPConn
	if params.LoadBandwidth > 0 {
		var udpNetwork string
		var udpAddrStr string
		switch {
		case len(c.serverAddr) > 2 && c.serverAddr[0] == '[' && c.serverAddr[len(c.serverAddr)-1] == ']':
			udpNetwork = "udp6"
			udpAddrStr = net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

		case c.useIPv6 && c.serverAddr != "localhost" && c.serverAddr != "127.0.0.1":
			udpNetwork = "udp6"
			udpAddrStr = fmt.Sprintf("[%s]:%d", c.serverAddr, c.serverUDPPort)

		default:
			udpNetwork = "udp"
			udpAddrStr = net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))
		}
		raddr, err := net.ResolveUDPAddr(udpNetwork, udpAddrStr)
		if err == nil {
			udpConn, err = net.DialUDP(udpNetwork, nil, raddr)
			if err != nil && c.verbose {
				log.Printf("UDP dial failed: %v", err)
			}
		}
	}
	loadCtx, loadCancel := context.WithTimeout(context.Background(), time.Duration(params.Duration)*time.Second)
	defer loadCancel()

	var wg sync.WaitGroup
	if udpConn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer udpConn.Close()

			targetBitsPerSec := float64(params.LoadBandwidth) * 1_000_000
			packetBits := float64(params.LoadPacketSize * 8)
			if packetBits <= 0 {
				packetBits = 9600
			}
			packetsPerSec := targetBitsPerSec / packetBits
			interval := time.Duration(float64(time.Second) / math.Max(packetsPerSec, 1))

			payload := make([]byte, params.LoadPacketSize)
			for {
				select {
				case <-loadCtx.Done():
					return
				default:
					now := time.Now().UnixNano()
					if len(payload) >= 8 {
						for i := 0; i < 8; i++ {
							payload[i] = byte(now >> (8 * i))
						}
					}
					n, _ := udpConn.Write(payload)
					if n > 0 {
						bytesSent += int64(n)
					}
					if interval > 0 {
						time.Sleep(interval)
					}
				}
			}
		}()
	}

	lastProgressUpdate := time.Now()
	for {
		select {
		case <-loadCtx.Done():
			close(intervalDone)
			wg.Wait()

			end := time.Now()
			result := common.TestResult{
				Type:      common.BufferbloatTest,
				StartTime: startTime,
				EndTime:   end,
			}
			result.Duration = end.Sub(startTime).Seconds()
			result.BytesSent = bytesSent

			intervalMutex.Lock()
			result.IntervalMetrics = intervalMetrics
			intervalMutex.Unlock()

			switch {
			case len(intervalMetrics) > 0:
				minThr, medianThr, maxThr, _, _, _ := common.CalculateIntervalStatistics(intervalMetrics)
				result.MinThroughput = minThr
				result.MedianThroughput = medianThr
				result.MaxThroughput = maxThr
				result.MeanThroughput = common.BytesToMbps(bytesSent, result.Duration)

			default:
				thr := common.BytesToMbps(bytesSent, result.Duration)
				result.MinThroughput = thr
				result.MeanThroughput = thr
				result.MedianThroughput = thr
				result.MaxThroughput = thr
			}

			baselineMs, loadedMs, bloatMs := common.ComputeBaselineAndLoaded(baselineLat, loadedLat)
			result.BaselineLatencyMs = baselineMs
			result.LoadedLatencyMs = loadedMs
			result.BufferbloatMs = bloatMs

			result.BaselineUplinkLatencyMs = baselineMs
			result.LoadedUplinkLatencyMs = loadedMs

			if len(loadedLat) >= 2 {
				result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(loadedLat)
				result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(loadedLat)
			}

			result.Suitability = common.SuitabilityFromMetrics(common.SuitabilityInput{
				LatencyMs:      result.MeanLatency,
				JitterMs:       result.MeanJitter,
				LossPct:        result.PacketLoss,
				ThroughputMbps: result.MeanThroughput,
			})

			return &result, nil

		default:
			packet := struct {
				Timestamp int64 `json:"timestamp"`
			}{
				Timestamp: time.Now().UnixNano(),
			}
			if err := json.NewEncoder(stream).Encode(packet); err != nil {
				return nil, fmt.Errorf("failed to send load probe: %w", err)
			}
			var resp struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}
			if err := json.NewDecoder(stream).Decode(&resp); err != nil {
				return nil, fmt.Errorf("failed to receive load ack: %w", err)
			}
			rtt := float64(time.Now().UnixNano()-packet.Timestamp) / float64(time.Millisecond)
			loadedLat = append(loadedLat, rtt)

			if progressCallback != nil && time.Since(lastProgressUpdate) > 200*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := (elapsed / float64(params.Duration)) * 100.0
				if progress > 100 {
					progress = 100
				}
				currentRate := common.BytesToMbps(bytesSent, elapsed)
				progressCallback(common.TestProgress{
					TestType:    common.BufferbloatTest,
					Progress:    progress,
					ElapsedTime: elapsed,
					CurrentRate: currentRate,
					BytesSent:   bytesSent,
					Status:      "running",
				})
				lastProgressUpdate = time.Now()
			}

			time.Sleep(probeInterval)
		}
	}
}

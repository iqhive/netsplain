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
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/quic-go/quic-go"
)

// RunBufferbloatTest compares latency at baseline and under load.
func (c *Client) RunBufferbloatTest(params common.BufferbloatTestParams) (*common.TestResult, error) {
	return c.RunBufferbloatTestWithProgress(params, nil)
}

// RunBufferbloatTestWithProgress compares baseline and loaded latency with optional progress updates.
func (c *Client) RunBufferbloatTestWithProgress(params common.BufferbloatTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithBufferbloatParams(params)

	return c.runBufferbloatTestWithRequest(testReq, progressCallback)
}

func (c *Client) runBufferbloatTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	workingTestReq := *testReq

	if workingTestReq.Duration <= 0 {
		workingTestReq.Duration = 10
	}
	if workingTestReq.BaselineProbeHz <= 0 {
		workingTestReq.BaselineProbeHz = 5
	}
	if workingTestReq.LoadPacketSize <= 0 {
		workingTestReq.LoadPacketSize = 1200
	}
	if workingTestReq.LoadBandwidth < 0 {
		workingTestReq.LoadBandwidth = 0
	}

	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	for _, addr := range addresses {
		addrTestReq := workingTestReq
		addrTestReq.ServerAddr = addr

		result, err := c.runBufferbloatSingleAddress(&addrTestReq, progressCallback)

		if err != nil {
			if testReq.Verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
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

func (c *Client) runBufferbloatSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if !c.IsPCAPActive() {
		_ = c.StartPCAPCapture("netsplain_bufferbloat.pcap", []common.TestType{common.BufferbloatTest})
	}

	var latencyEncoder *json.Encoder
	var latencyDecoder *json.Decoder
	var clientIP net.IP

	switch {
	case testReq.ProtoTest == "tcp" || testReq.ProtoTest == "tls":

		var serverAddrTest string
		portTest := testReq.ServerTCPPort
		if testReq.ProtoTest == "tls" {
			portTest = testReq.ServerTLSPort
		}
		switch {
		case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
			serverAddrTest = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(portTest))

		case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
			serverAddrTest = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, portTest)

		default:
			serverAddrTest = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(portTest))
		}

		var tcpConn net.Conn
		var err error
		switch {
		case testReq.ProtoTest == "tls":
			tlsConf := &tls.Config{InsecureSkipVerify: true}
			tcpConn, err = tls.Dial("tcp", serverAddrTest, tlsConf)

		default:
			tcpConn, err = net.Dial("tcp", serverAddrTest)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to establish TCP connection for latency testing (%s): %w", serverAddrTest, err)
		}
		defer tcpConn.Close()
		if la, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
			clientIP = la.IP
		}

		latencyEncoder = json.NewEncoder(tcpConn)
		latencyDecoder = json.NewDecoder(tcpConn)

		init := struct {
			Type        common.TestType `json:"type"`
			Size        common.TestSize `json:"size"`
			Parallel    int             `json:"parallel"`
			Duration    int             `json:"duration"`
			BufferSize  int             `json:"buffer-size"`
			UseFastOpen bool            `json:"use-fast-open,omitempty"`
			MTUHint     int             `json:"mtu-hint,omitempty"`
			Mode        string          `json:"mode,omitempty"`
		}{
			Type:        common.TCPTest,
			Size:        "",
			Parallel:    0,
			Duration:    0,
			BufferSize:  0,
			UseFastOpen: false,
			MTUHint:     0,
			Mode:        "",
		}
		if err := latencyEncoder.Encode(init); err != nil {
			return nil, fmt.Errorf("failed to init tcp echo: %w", err)
		}
		var ack map[string]string
		_ = latencyDecoder.Decode(&ack)

	default:

		var serverAddrTest string
		portTest := testReq.ServerQUICPort
		switch {
		case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
			serverAddrTest = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(portTest))

		case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
			serverAddrTest = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, portTest)

		default:
			serverAddrTest = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(portTest))
		}

		tlsConf := &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"netsplain-quic"},
		}

		session, err := quic.DialAddr(context.Background(), serverAddrTest, tlsConf, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to establish QUIC session for latency testing (%s): %w", serverAddrTest, err)
		}
		defer func() {
			_ = session.CloseWithError(0, "bufferbloat done")
		}()

		stream, err := session.OpenStreamSync(context.Background())
		if err != nil {
			return nil, fmt.Errorf("failed to open QUIC stream: %w", err)
		}
		defer stream.Close()

		if la, ok := session.LocalAddr().(*net.UDPAddr); ok {
			clientIP = la.IP
		}

		latencyEncoder = json.NewEncoder(stream)
		latencyDecoder = json.NewDecoder(stream)

		init := struct {
			Type common.TestType `json:"type"`
		}{
			Type: common.QUICTest,
		}
		if err := latencyEncoder.Encode(init); err != nil {
			return nil, fmt.Errorf("failed to init quic echo: %w", err)
		}
		var ack map[string]string
		_ = latencyDecoder.Decode(&ack)
	}

	var lossAnalyzer interface {
		StartBaseline()
		StartDownlink()
		StartUplink()
		EndPhase()
		BaselineLossPct() float64
		DownlinkLossPct() float64
		UplinkLossPct() float64
	}
	if c.pcapCapture != nil && clientIP != nil {
		srv := testReq.ServerAddr
		if len(srv) > 2 && srv[0] == '[' && srv[len(srv)-1] == ']' {
			srv = srv[1 : len(srv)-1]
		}
		serverIP := net.ParseIP(srv)
		if serverIP == nil {
			if ips, _ := net.LookupIP(srv); len(ips) > 0 {
				for _, ip := range ips {
					if (!testReq.UseIPv6 && ip.To4() != nil) || testReq.UseIPv6 {
						serverIP = ip
						break
					}
				}
				if serverIP == nil {
					serverIP = ips[0]
				}
			}
		}
		if serverIP != nil {
			an := pcap.NewBufferbloatLossAnalyzer(clientIP, serverIP, c.serverTCPPort, c.serverUDPPort, c.serverQUICPort, testReq.ProtoLoad, testReq.ProtoTest)
			c.pcapCapture.AddObserver(an)
			lossAnalyzer = an
		}
	}

	startTime := time.Now()
	baselineLat := make([]float64, 0)
	loadedLatUplink := make([]float64, 0)
	loadedLatDown := make([]float64, 0)

	var bytesSent int64
	var intervalMetrics []common.IntervalMetric
	var intervalMutex sync.Mutex
	lastIntervalTime := startTime
	lastIntervalBytes := int64(0)

	monitoringInterval := time.Duration(testReq.MonitoringInterval) * time.Second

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

	baselineDuration := time.Duration(int(math.Min(float64(testReq.Duration), 3))) * time.Second
	if baselineDuration <= 0 {
		baselineDuration = 3 * time.Second
	}
	probeInterval := time.Duration(int(float64(time.Second) / float64(testReq.BaselineProbeHz)))
	if probeInterval <= 0 {
		probeInterval = 200 * time.Millisecond
	}

	baselineCtx, baselineCancel := context.WithTimeout(context.Background(), baselineDuration)
	defer baselineCancel()
	if lossAnalyzer != nil {
		lossAnalyzer.StartBaseline()
	}
	for {
		select {
		case <-baselineCtx.Done():
			if lossAnalyzer != nil {
				lossAnalyzer.EndPhase()
			}
			goto loadPhase
		default:
			packet := struct {
				Timestamp int64 `json:"timestamp"`
			}{
				Timestamp: time.Now().UnixNano(),
			}
			if err := latencyEncoder.Encode(packet); err != nil {
				return nil, fmt.Errorf("failed to send baseline probe: %w", err)
			}
			var resp struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}
			if err := latencyDecoder.Decode(&resp); err == nil {
				rtt := float64(time.Now().UnixNano()-packet.Timestamp) / float64(time.Millisecond)
				baselineLat = append(baselineLat, rtt)
			}
			time.Sleep(probeInterval)
		}
		if progressCallback != nil {
			elapsed := time.Since(startTime).Seconds()
			progress := (elapsed / baselineDuration.Seconds()) * 100.0
			if progress > 100 {
				progress = 100
			}
			progressCallback(common.TestProgress{
				TestType:    common.BufferbloatTest,
				Progress:    progress,
				ElapsedTime: elapsed,
				CurrentRate: 0,
				BytesSent:   0,
				LossPct: func() float64 {
					if lossAnalyzer != nil {
						return lossAnalyzer.BaselineLossPct()
					}
					return 0
				}(),
				Status: "baseline",
			})
		}

	}

loadPhase:
	loadCtx, loadCancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
	defer loadCancel()

	var wg sync.WaitGroup
	threads := 0

	switch {
	case testReq.ProtoLoad == "quic":

		var serverAddrLoad string
		portLoad := testReq.ServerQUICPort
		switch {
		case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
			serverAddrLoad = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(portLoad))

		case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
			serverAddrLoad = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, portLoad)

		default:
			serverAddrLoad = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(portLoad))
		}

		baseBuf := make([]byte, 64*1024)
		addBytes := func(n int64) {
			bytesSent += n
		}
		maxThreads := 32
		startWorker := func() {
			if threads >= maxThreads {
				return
			}
			threads++
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = c.quicUploadWorker(loadCtx, testReq, serverAddrLoad, baseBuf, addBytes)
			}()
		}
		for i := 0; i < 4; i++ {
			startWorker()
		}
		if lossAnalyzer != nil {
			lossAnalyzer.StartUplink()
		}
		go func() {
			t := time.NewTicker(1 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-loadCtx.Done():
					return
				case <-t.C:
					if threads >= maxThreads {
						continue
					}
					if len(intervalMetrics) >= 3 {
						last := intervalMetrics[len(intervalMetrics)-3:]
						s := []float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}
						if common.Plateau3(s, 10.0) {
							continue
						}
					}
					startWorker()
				}
			}
		}()

	case testReq.ProtoLoad == "udp" && testReq.LoadBandwidth > 0:
		var udpConn *net.UDPConn
		var udpNetwork string
		var udpAddrStr string
		switch {
		case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
			udpNetwork = "udp6"
			udpAddrStr = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(testReq.ServerUDPPort))

		case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
			udpNetwork = "udp6"
			udpAddrStr = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, testReq.ServerUDPPort)

		default:
			udpNetwork = "udp"
			udpAddrStr = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(testReq.ServerUDPPort))
		}
		raddr, err := net.ResolveUDPAddr(udpNetwork, udpAddrStr)
		if err == nil {
			udpConn, err = net.DialUDP(udpNetwork, nil, raddr)
			if err != nil && testReq.Verbose {
				log.Printf("UDP dial failed: %v", err)
			}
		}
		if udpConn != nil {
			if lossAnalyzer != nil {
				lossAnalyzer.StartUplink()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer udpConn.Close()

				targetBitsPerSec := float64(testReq.LoadBandwidth) * 1_000_000
				packetBits := float64(testReq.LoadPacketSize * 8)
				if packetBits <= 0 {
					packetBits = 9600
				}
				packetsPerSec := targetBitsPerSec / packetBits
				interval := time.Duration(float64(time.Second) / math.Max(packetsPerSec, 1))

				payload := make([]byte, testReq.LoadPacketSize)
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

	case testReq.ProtoLoad == "tcp":
		baseBuf := make([]byte, 1024*1024)
		addBytes := func(n int64) {
			bytesSent += n
		}
		maxThreads := 32
		startWorker := func() {
			if threads >= maxThreads {
				return
			}
			threads++
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = c.tcpUploadWorker(loadCtx, testReq, baseBuf, addBytes)
			}()
		}
		for i := 0; i < 4; i++ {
			startWorker()
		}
		if lossAnalyzer != nil {
			lossAnalyzer.StartUplink()
		}
		go func() {
			t := time.NewTicker(1 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-loadCtx.Done():
					return
				case <-t.C:
					if threads >= maxThreads {
						continue
					}
					if len(intervalMetrics) >= 3 {
						last := intervalMetrics[len(intervalMetrics)-3:]
						s := []float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}
						if common.Plateau3(s, 10.0) {
							continue
						}
					}
					startWorker()
				}
			}
		}()
	}

	var dlBytes int64
	var dlThreads int

	lastProgressUpdate := time.Now()
	for {
		select {
		case <-loadCtx.Done():
			close(intervalDone)
			wg.Wait()
			if testReq.ProtoLoad == "tcp" && testReq.Downlink {
				dlBytes = 0
				dlThreads = 0
				dlCtx, dlCancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
				dlStart := time.Now()
				defer dlCancel()

				dlIntervalDone := make(chan bool)
				if lossAnalyzer != nil {
					lossAnalyzer.EndPhase()
				}

				var dlIntervalMutex sync.Mutex
				dlLastIntervalTime := time.Now()
				dlLastIntervalBytes := int64(0)
				var dlIntervalMetrics []common.IntervalMetric

				go func() {
					t := time.NewTicker(monitoringInterval)
					defer t.Stop()
					for {
						select {
						case <-dlIntervalDone:
							return
						case now := <-t.C:
							dlIntervalMutex.Lock()
							intervalDuration := now.Sub(dlLastIntervalTime).Seconds()
							if intervalDuration > 0 {
								intervalBytes := dlBytes - dlLastIntervalBytes
								throughput := common.BytesToMbps(intervalBytes, intervalDuration)
								dlIntervalMetrics = append(dlIntervalMetrics, common.IntervalMetric{
									Timestamp:  now,
									Throughput: throughput,
									BytesSent:  intervalBytes,
								})
								dlLastIntervalTime = now
								dlLastIntervalBytes = dlBytes
							}
							dlIntervalMutex.Unlock()
						}
					}
				}()

				if lossAnalyzer != nil {
					lossAnalyzer.StartDownlink()
				}
				probeDone := make(chan struct{})
				go func() {
					defer close(probeDone)
					for {
						select {
						case <-dlCtx.Done():
							return
						default:
							packet := struct {
								Timestamp int64 `json:"timestamp"`
							}{
								Timestamp: time.Now().UnixNano(),
							}
							if err := latencyEncoder.Encode(packet); err != nil {
								return
							}
							var resp struct {
								Received  int64 `json:"received"`
								Timestamp int64 `json:"timestamp"`
							}
							if err := latencyDecoder.Decode(&resp); err == nil {
								rtt := float64(time.Now().UnixNano()-packet.Timestamp) / float64(time.Millisecond)
								loadedLatDown = append(loadedLatDown, rtt)
							}
							if progressCallback != nil {
								elapsed := time.Since(dlStart).Seconds()
								progress := (elapsed / float64(testReq.Duration)) * 100.0
								if progress > 100 {
									progress = 100
								}
								currentRate := common.BytesToMbps(dlBytes, elapsed)
								progressCallback(common.TestProgress{
									TestType:    common.BufferbloatTest,
									Progress:    progress,
									ElapsedTime: elapsed,
									CurrentRate: currentRate,
									BytesSent:   bytesSent,
									LossPct: func() float64 {
										if lossAnalyzer != nil {
											return lossAnalyzer.DownlinkLossPct()
										}
										return 0
									}(),
									Status: "downlink",
								})
							}

							time.Sleep(probeInterval)
						}
					}
				}()

				dlWg := sync.WaitGroup{}
				addRecv := func(n int64) { dlBytes += n }
				startDL := func() {
					if dlThreads >= 32 {
						return
					}
					dlThreads++
					dlWg.Add(1)
					go func() {
						defer dlWg.Done()
						_ = c.tcpDownloadWorker(dlCtx, testReq, addRecv)
					}()
				}
				for i := 0; i < 4; i++ {
					startDL()
				}
				go func() {
					t := time.NewTicker(1 * time.Second)
					defer t.Stop()
					for {
						select {
						case <-dlCtx.Done():
							return
						case <-t.C:
							if dlThreads >= 32 {
								continue
							}
							if len(intervalMetrics) >= 3 {
								last := intervalMetrics[len(intervalMetrics)-3:]
								s := []float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}
								if common.Plateau3(s, 10.0) {
									continue
								}
							}
							startDL()
						}
					}
				}()
				dlWg.Wait()
				close(dlIntervalDone)
				<-probeDone

				if dlBytes > 0 {
					var dlMaxThr float64
					dlIntervalMutex.Lock()
					if len(dlIntervalMetrics) > 0 {
						_, _, dlMaxThr, _, _, _ = common.CalculateIntervalStatistics(dlIntervalMetrics)
					}
					dlIntervalMutex.Unlock()
					_ = dlMaxThr
				}
			}
			if lossAnalyzer != nil {
				lossAnalyzer.EndPhase()
			}

			end := time.Now()
			result := common.TestResult{
				Type:           common.BufferbloatTest,
				StartTime:      startTime,
				EndTime:        end,
				BBProtocolLoad: testReq.ProtoLoad,
				BBProtocolTest: testReq.ProtoTest,
			}
			if testReq.ProtoLoad == "tcp" {
				result.BBThreadsDownlink = dlThreads
			}
			if dlBytes > 0 {
				result.BytesReceived += dlBytes
			}
			result.Duration = end.Sub(startTime).Seconds()
			result.BytesSent = bytesSent
			if testReq.ProtoLoad == "tcp" {
				result.BBThreadsUplink = threads
			}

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
			result.LoadedThroughputUplinkMbps = result.MeanThroughput
			result.AvgThroughputUplinkMbps = result.MeanThroughput
			result.MaxThroughputUplinkMbps = result.MaxThroughput

			if dlBytes > 0 {
				dlAvg := common.BytesToMbps(dlBytes, float64(testReq.Duration))
				result.LoadedThroughputDownlinkMbps = dlAvg
				result.AvgThroughputDownlinkMbps = dlAvg
				if result.MaxThroughputDownlinkMbps < dlAvg {
					result.MaxThroughputDownlinkMbps = dlAvg
				}
			}

			baselineMs, loadedUplinkMs, bloatUplinkMs := common.ComputeBaselineAndLoaded(baselineLat, loadedLatUplink)
			result.BaselineLatencyMs = baselineMs
			result.BaselineUplinkLatencyMs = baselineMs
			result.BaselineDownlinkLatencyMs = baselineMs
			result.LoadedUplinkLatencyMs = loadedUplinkMs
			result.LoadedLatencyMs = loadedUplinkMs
			result.BufferbloatMs = bloatUplinkMs

			if len(loadedLatDown) > 0 {
				_, loadedDownMs, _ := common.ComputeBaselineAndLoaded(baselineLat, loadedLatDown)
				result.DownlinkLoadedLatencyMs = loadedDownMs
				result.LoadedDownlinkLatencyMs = loadedDownMs
			}

			if len(loadedLatUplink) >= 2 {
				result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(loadedLatUplink)
				result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(loadedLatUplink)
			}

			if lossAnalyzer != nil {
				result.BaselineLossPct = lossAnalyzer.BaselineLossPct()
				result.PacketLoss = lossAnalyzer.UplinkLossPct()
				result.DownlinkLoadedLossPct = lossAnalyzer.DownlinkLossPct()
			}

			result.SuitabilityUnloaded = common.SuitabilityFromMetrics(common.SuitabilityInput{
				LatencyMs:              result.BaselineLatencyMs,
				JitterMs:               result.BaselineJitterMs,
				LossPct:                result.BaselineLossPct,
				ThroughputDownlinkMbps: result.LoadedThroughputDownlinkMbps,
				ThroughputUplinkMbps:   result.LoadedThroughputUplinkMbps,
			})
			result.SuitabilityLoaded = common.SuitabilityFromMetrics(common.SuitabilityInput{
				LatencyMs:              result.MeanLatency,
				JitterMs:               result.MeanJitter,
				LossPct:                result.PacketLoss,
				ThroughputDownlinkMbps: result.LoadedThroughputDownlinkMbps,
				ThroughputUplinkMbps:   result.LoadedThroughputUplinkMbps,
			})

			return &result, nil

		default:
			packet := struct {
				Timestamp int64 `json:"timestamp"`
			}{
				Timestamp: time.Now().UnixNano(),
			}
			if err := latencyEncoder.Encode(packet); err != nil {
				return nil, fmt.Errorf("failed to send load probe: %w", err)
			}
			var resp struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}
			if err := latencyDecoder.Decode(&resp); err == nil {
				rtt := float64(time.Now().UnixNano()-packet.Timestamp) / float64(time.Millisecond)
				loadedLatUplink = append(loadedLatUplink, rtt)
			}

			if progressCallback != nil && time.Since(lastProgressUpdate) > 200*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := (elapsed / float64(testReq.Duration)) * 100.0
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
					LossPct: func() float64 {
						if lossAnalyzer != nil {
							return lossAnalyzer.UplinkLossPct()
						}
						return 0
					}(),
					Status: "uplink",
				})
				lastProgressUpdate = time.Now()
			}

			time.Sleep(probeInterval)
		}
	}
}
func (c *Client) tcpUploadWorker(ctx context.Context, testReq *common.TestRequest, buf []byte, add func(int64)) error {
	var target string
	useTLS := testReq.ProtoTest == "tls"
	port := testReq.ServerTCPPort
	if useTLS && testReq.ServerTLSPort > 0 {
		port = testReq.ServerTLSPort
	}
	switch {
	case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
		target = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(port))

	case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
		target = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, port)

	default:
		target = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(port))
	}
	var conn net.Conn
	var err error
	switch {
	case useTLS:
		tlsConf := &tls.Config{InsecureSkipVerify: true}
		conn, err = tls.Dial("tcp", target, tlsConf)

	default:
		conn, err = net.Dial("tcp", target)
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = json.NewEncoder(conn).Encode(map[string]any{
		"type":     common.TCPTest,
		"size":     common.LargeTest,
		"parallel": 1,
		"duration": 3600,
	})

	var ack map[string]string
	_ = json.NewDecoder(conn).Decode(&ack)

	mss := tcpEffectiveMSS(c, conn)
	send := buf
	if mss > 0 {
		aligned := alignBytesToMSS(len(buf), mss)
		if aligned > 0 && aligned <= len(buf) {
			send = buf[:aligned]
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			n, err := conn.Write(send)
			if n > 0 {
				add(int64(n))
			}
			if err != nil {
				return err
			}
		}
	}
}
func (c *Client) tcpDownloadWorker(ctx context.Context, testReq *common.TestRequest, add func(int64)) error {
	var target string
	useTLS := testReq.ProtoTest == "tls"
	port := testReq.ServerTCPPort
	if useTLS && testReq.ServerTLSPort > 0 {
		port = testReq.ServerTLSPort
	}
	switch {
	case len(testReq.ServerAddr) > 2 && testReq.ServerAddr[0] == '[' && testReq.ServerAddr[len(testReq.ServerAddr)-1] == ']':
		target = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(port))

	case testReq.UseIPv6 && testReq.ServerAddr != "localhost" && testReq.ServerAddr != "127.0.0.1":
		target = fmt.Sprintf("[%s]:%d", testReq.ServerAddr, port)

	default:
		target = net.JoinHostPort(strings.Trim(testReq.ServerAddr, "[]"), fmt.Sprint(port))
	}
	var conn net.Conn
	var err error
	switch {
	case useTLS:
		tlsConf := &tls.Config{InsecureSkipVerify: true}
		conn, err = tls.Dial("tcp", target, tlsConf)

	default:
		conn, err = net.Dial("tcp", target)
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = json.NewEncoder(conn).Encode(map[string]any{
		"type":     common.TCPTest,
		"size":     common.LargeTest,
		"parallel": 1,
		"duration": 3600,
		"mode":     "download",
	})

	var ack map[string]string
	_ = json.NewDecoder(conn).Decode(&ack)

	buf := make([]byte, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := conn.Read(buf)
			if n > 0 {
				add(int64(n))
			}
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return err
			}
		}
	}
}

func (c *Client) quicUploadWorker(ctx context.Context, testReq *common.TestRequest, serverAddr string, buf []byte, add func(int64)) error {
	tlsConf := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"netsplain-quic"},
	}

	session, err := quic.DialAddr(context.Background(), serverAddr, tlsConf, nil)
	if err != nil {
		return fmt.Errorf("failed to establish QUIC session for load generation (%s): %w", serverAddr, err)
	}
	defer func() {
		_ = session.CloseWithError(0, "quic upload done")
	}()

	stream, err := session.OpenStreamSync(context.Background())
	if err != nil {
		return fmt.Errorf("failed to open QUIC stream for load generation: %w", err)
	}
	defer stream.Close()

	_ = json.NewEncoder(stream).Encode(map[string]any{
		"type":     common.QUICTest,
		"size":     common.LargeTest,
		"parallel": 1,
		"duration": 3600,
	})

	var ack map[string]string
	_ = json.NewDecoder(stream).Decode(&ack)

	send := buf
	if len(send) > 1200 {
		send = buf[:1200]
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			n, err := stream.Write(send)
			if n > 0 {
				add(int64(n))
			}
			if err != nil {
				return err
			}
		}
	}
}

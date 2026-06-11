package client

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/quic-go/quic-go"
)

func (c *Client) RunBufferbloatTest(params common.BufferbloatTestParams) (*common.TestResult, error) {
	return c.RunBufferbloatTestWithProgress(params, nil)
}

func (c *Client) RunBufferbloatTestWithProgress(params common.BufferbloatTestParams, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	// Create TestRequest from client config and bufferbloat params
	testReq := common.ConfigToTestRequest(
		c.serverAddr, c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, c.dnsServerPort,
		c.dnsServerIP, c.verbose, c.useTLS, c.useIPv6, c.tlsVerifyCert, c.tlsSessionResume, c.config,
	).WithBufferbloatParams(params)

	return c.runBufferbloatTestWithRequest(testReq, progressCallback)
}

func (c *Client) runBufferbloatTestWithRequest(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	// Create a copy of TestRequest to avoid modifying the original
	workingTestReq := *testReq

	// Set default values in the working copy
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
	// Validate both transports before starting the load.
	switch workingTestReq.ProtoLoad {
	case "tcp", "udp", "quic":
	case "":
		workingTestReq.ProtoLoad = "tcp"
	default:
		return nil, fmt.Errorf("invalid bufferbloat load protocol %q: must be tcp, udp or quic", workingTestReq.ProtoLoad)
	}
	switch workingTestReq.ProtoTest {
	case "tcp", "tls", "udp", "quic":
	case "":
		workingTestReq.ProtoTest = "tcp"
	default:
		return nil, fmt.Errorf("invalid bufferbloat probe protocol %q: must be tcp, tls, udp or quic", workingTestReq.ProtoTest)
	}
	if workingTestReq.ProtoLoad == "udp" && workingTestReq.LoadBandwidth <= 0 {
		return nil, fmt.Errorf("bufferbloat UDP load requires a positive load bandwidth")
	}

	addresses, err := c.resolveAddresses(testReq.ServerAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult
	for _, addr := range addresses {
		// Create a copy for this address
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
	// Stop the capture when the owning test ends.
	if testReq.EnablePCAP && !c.IsPCAPActive() {
		capturePath := filepath.Join(os.TempDir(), fmt.Sprintf("netsplain_bufferbloat_%d.pcap", time.Now().UnixNano()))
		switch err := c.StartPCAPCapture(capturePath, []common.TestType{common.BufferbloatTest}); {
		case err == nil:
			defer func() { _ = c.StopPCAPCapture() }()

		default:
			iqlog.Debugf("bufferbloat: packet capture unavailable: %v", err)
		}
	}

	// Setup control connection for latency testing based on ProtoTest
	var probes *probeChannel
	var clientIP net.IP

	switch {
	case testReq.ProtoTest == "tcp" || testReq.ProtoTest == "tls":
		// Use TCP for latency testing
		var serverAddrTest string
		portTest := testReq.ServerTCPPort
		if testReq.ProtoTest == "tls" {
			portTest = testReq.ServerTLSPort
		}
		serverAddrTest = joinHostPort(testReq.ServerAddr, portTest)

		var tcpConn net.Conn
		var err error
		dialer := &net.Dialer{Timeout: dialTimeout}
		switch {
		case testReq.ProtoTest == "tls":
			tlsConf := &tls.Config{InsecureSkipVerify: !c.tlsVerifyCert, ServerName: stripBrackets(testReq.ServerAddr)} //nolint:gosec // configurable; self-signed test servers are the default workflow
			tcpConn, err = tls.DialWithDialer(dialer, "tcp", serverAddrTest, tlsConf)

		default:
			tcpConn, err = dialer.Dial("tcp", serverAddrTest)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to establish TCP connection for latency testing (%s): %w", serverAddrTest, err)
		}
		defer tcpConn.Close()
		if la, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
			clientIP = la.IP
		}

		probes = newProbeChannel(tcpConn, tcpConn)

		// Initialize TCP connection for echo testing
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
		if err := probes.handshake(init); err != nil {
			return nil, fmt.Errorf("failed to init tcp echo: %w", err)
		}

	default:
		// Use QUIC for latency testing (default)
		serverAddrTest := joinHostPort(testReq.ServerAddr, testReq.ServerQUICPort)

		tlsConf := c.quicTLSConfig()

		dialCtx, dialCancel := context.WithTimeout(context.Background(), dialTimeout)
		session, err := quic.DialAddr(dialCtx, serverAddrTest, tlsConf, nil)
		dialCancel()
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
		if clientIP == nil || clientIP.IsUnspecified() {
			// The QUIC socket is bound to the wildcard; learn the source
			// address the kernel picks for this server so the capture
			// analyzer can match the flow.
			clientIP = localIPToward(serverAddrTest)
		}

		probes = newProbeChannel(stream, stream)

		// Initialize QUIC connection for echo testing. The dedicated echo
		// type keeps throughput sessions (type "quic") on the server's
		// throughput handler.
		init := struct {
			Type common.TestType `json:"type"`
		}{
			Type: common.QUICEchoTest,
		}
		if err := probes.handshake(init); err != nil {
			return nil, fmt.Errorf("failed to init quic echo: %w", err)
		}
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
			// TLS probes travel on the TLS port; the analyzer matches on
			// the one port it is given.
			probePort := c.serverTCPPort
			if testReq.ProtoTest == "tls" && c.serverTLSPort > 0 {
				probePort = c.serverTLSPort
			}
			an := pcap.NewBufferbloatLossAnalyzer(clientIP, serverIP, probePort, c.serverUDPPort, c.serverQUICPort, testReq.ProtoLoad, testReq.ProtoTest)
			c.pcapCapture.AddObserver(an)
			lossAnalyzer = an
		}
	}

	startTime := time.Now()
	baselineLat := make([]float64, 0)
	loadedLatUplink := make([]float64, 0)
	loadedLatDown := make([]float64, 0)

	// bytesSent is written by load-generation workers and read by the
	// interval sampler, so it must be accessed atomically.
	var bytesSent atomic.Int64
	var intervalMetrics []common.IntervalMetric
	var intervalMutex sync.Mutex
	lastIntervalTime := startTime
	lastIntervalBytes := int64(0)

	monitoringInterval := effectiveMonitoringInterval(testReq)

	intervalDone := make(chan bool)
	var intervalDoneOnce sync.Once
	stopIntervals := func() { intervalDoneOnce.Do(func() { close(intervalDone) }) }
	// Stop the sampler on every return path (it leaked on probe errors).
	defer stopIntervals()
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
					intervalBytes := bytesSent.Load() - lastIntervalBytes
					throughput := common.BytesToMbps(intervalBytes, intervalDuration)
					intervalMetrics = append(intervalMetrics, common.IntervalMetric{
						Timestamp:  now,
						Throughput: throughput,
						BytesSent:  intervalBytes,
					})
					lastIntervalTime = now
					lastIntervalBytes = bytesSent.Load()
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
			rtt, ok, err := probes.probe()
			if err != nil {
				return nil, fmt.Errorf("failed to send baseline probe: %w", err)
			}
			if ok {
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
	loadStart := time.Now()
	loadCtx, loadCancel := context.WithTimeout(context.Background(), time.Duration(testReq.Duration)*time.Second)
	defer loadCancel()

	var wg sync.WaitGroup
	// Spawners may add workers concurrently with the main goroutine entering
	// wg.Wait(); they are tracked separately and joined before waiting so no
	// Add can race with a Wait on an empty group.
	var spawners sync.WaitGroup
	// threads counts live workers (for the ramp cap); threadsStarted is the
	// figure reported, since every worker has exited by the time the result
	// is assembled.
	var threads, threadsStarted atomic.Int32
	// udpLoadLoss is the uplink loss measured by the server for UDP load,
	// negative when unknown.
	udpLoadLoss := -1.0

	// Load generation based on ProtoLoad parameter
	switch {
	case testReq.ProtoLoad == "quic":
		// QUIC load generation
		serverAddrLoad := joinHostPort(testReq.ServerAddr, testReq.ServerQUICPort)

		baseBuf := make([]byte, 64*1024)
		addBytes := func(n int64) {
			bytesSent.Add(n)
		}
		maxThreads := 32
		startWorker := func() {
			if threads.Load() >= int32(maxThreads) {
				return
			}
			threads.Add(1)
			threadsStarted.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer threads.Add(-1)
				_ = c.quicUploadWorker(loadCtx, testReq, serverAddrLoad, baseBuf, addBytes)
			}()
		}
		for i := 0; i < 4; i++ {
			startWorker()
		}
		if lossAnalyzer != nil {
			lossAnalyzer.StartUplink()
		}
		spawners.Add(1)
		go func() {
			defer spawners.Done()
			t := time.NewTicker(1 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-loadCtx.Done():
					return
				case <-t.C:
					if threads.Load() >= int32(maxThreads) {
						continue
					}
					intervalMutex.Lock()
					nMetrics := len(intervalMetrics)
					var s []float64
					if nMetrics >= 3 {
						last := intervalMetrics[nMetrics-3:]
						s = []float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}
					}
					intervalMutex.Unlock()
					if nMetrics >= 3 && common.Plateau3(s, 10.0) {
						continue
					}
					startWorker()
				}
			}
		}()

	case testReq.ProtoLoad == "udp" && testReq.LoadBandwidth > 0:
		var udpConn *net.UDPConn
		udpNetwork := udpNetworkFor(testReq.ServerAddr)
		udpAddrStr := joinHostPort(testReq.ServerAddr, testReq.ServerUDPPort)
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

				// A sequence number and zero flags identify a load datagram.
				payloadSize := testReq.LoadPacketSize
				if payloadSize < common.MinUDPPacketSize {
					payloadSize = common.MinUDPPacketSize
				}
				payload := make([]byte, payloadSize)
				var seq uint32
				loadStart := time.Now()
				for {
					select {
					case <-loadCtx.Done():
						loss, ok := udpLoadLossFromServer(udpConn, seq)
						if ok {
							udpLoadLoss = loss
						}
						return
					default:
						// Send every datagram the schedule has fallen behind
						// by (sleeping per packet delivered a small fraction
						// of the requested rate), then wait for the next slot.
						due := common.UDPPacketsDue(time.Since(loadStart), interval, seq)
						for i := 0; i < due; i++ {
							binary.BigEndian.PutUint32(payload[0:4], seq)
							binary.BigEndian.PutUint32(payload[4:8], 0)
							binary.BigEndian.PutUint64(payload[8:16], uint64(time.Now().UnixNano()))
							n, _ := udpConn.Write(payload)
							if n > 0 {
								bytesSent.Add(int64(n))
								seq++
							}
						}
						if next := loadStart.Add(time.Duration(seq) * interval); interval > 0 {
							if wait := time.Until(next); wait > 0 {
								time.Sleep(wait)
							}
						}
					}
				}
			}()
		}

	case testReq.ProtoLoad == "tcp":
		baseBuf := make([]byte, 1024*1024)
		addBytes := func(n int64) {
			bytesSent.Add(n)
		}
		maxThreads := 32
		startWorker := func() {
			if threads.Load() >= int32(maxThreads) {
				return
			}
			threads.Add(1)
			threadsStarted.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer threads.Add(-1)
				_ = c.tcpUploadWorker(loadCtx, testReq, baseBuf, addBytes)
			}()
		}
		for i := 0; i < 4; i++ {
			startWorker()
		}
		if lossAnalyzer != nil {
			lossAnalyzer.StartUplink()
		}
		spawners.Add(1)
		go func() {
			defer spawners.Done()
			t := time.NewTicker(1 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-loadCtx.Done():
					return
				case <-t.C:
					if threads.Load() >= int32(maxThreads) {
						continue
					}
					intervalMutex.Lock()
					nMetrics := len(intervalMetrics)
					var s []float64
					if nMetrics >= 3 {
						last := intervalMetrics[nMetrics-3:]
						s = []float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}
					}
					intervalMutex.Unlock()
					if nMetrics >= 3 && common.Plateau3(s, 10.0) {
						continue
					}
					startWorker()
				}
			}
		}()
	}

	var dlBytes atomic.Int64
	var dlThreads, dlThreadsStarted atomic.Int32
	var loadEnd time.Time
	var dlDuration, dlMaxThroughput float64

	lastProgressUpdate := time.Now()
	for {
		select {
		case <-loadCtx.Done():
			loadEnd = time.Now()
			stopIntervals()
			// Join spawners first so no wg.Add can race with wg.Wait.
			spawners.Wait()
			wg.Wait()
			if bytesSent.Load() == 0 {
				// No load reached the wire (load connections failed or the
				// protocol was misconfigured): the loaded latency would be
				// an unloaded measurement in disguise.
				return nil, fmt.Errorf("bufferbloat load generation (%s) sent no data", testReq.ProtoLoad)
			}
			if testReq.ProtoLoad == "tcp" && testReq.Downlink {
				dlBytes.Store(0)
				dlThreads.Store(0)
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
								intervalBytes := dlBytes.Load() - dlLastIntervalBytes
								throughput := common.BytesToMbps(intervalBytes, intervalDuration)
								dlIntervalMetrics = append(dlIntervalMetrics, common.IntervalMetric{
									Timestamp:  now,
									Throughput: throughput,
									BytesSent:  intervalBytes,
								})
								dlLastIntervalTime = now
								dlLastIntervalBytes = dlBytes.Load()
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
							rtt, ok, err := probes.probe()
							if err != nil {
								return
							}
							if ok {
								loadedLatDown = append(loadedLatDown, rtt)
							}
							if progressCallback != nil {
								elapsed := time.Since(dlStart).Seconds()
								progress := (elapsed / float64(testReq.Duration)) * 100.0
								if progress > 100 {
									progress = 100
								}
								currentRate := common.BytesToMbps(dlBytes.Load(), elapsed)
								progressCallback(common.TestProgress{
									TestType:    common.BufferbloatTest,
									Progress:    progress,
									ElapsedTime: elapsed,
									CurrentRate: currentRate,
									BytesSent:   bytesSent.Load(),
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
				var dlSpawners sync.WaitGroup
				addRecv := func(n int64) { dlBytes.Add(n) }
				startDL := func() {
					if dlThreads.Load() >= 32 {
						return
					}
					dlThreads.Add(1)
					dlThreadsStarted.Add(1)
					dlWg.Add(1)
					go func() {
						defer dlWg.Done()
						defer dlThreads.Add(-1)
						_ = c.tcpDownloadWorker(dlCtx, testReq, addRecv)
					}()
				}
				for i := 0; i < 4; i++ {
					startDL()
				}
				dlSpawners.Add(1)
				go func() {
					defer dlSpawners.Done()
					t := time.NewTicker(1 * time.Second)
					defer t.Stop()
					for {
						select {
						case <-dlCtx.Done():
							return
						case <-t.C:
							if dlThreads.Load() >= 32 {
								continue
							}
							// Ramp on the downlink's own samples; the uplink
							// metrics are frozen by now.
							dlIntervalMutex.Lock()
							nMetrics := len(dlIntervalMetrics)
							var s []float64
							if nMetrics >= 3 {
								last := dlIntervalMetrics[nMetrics-3:]
								s = []float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}
							}
							dlIntervalMutex.Unlock()
							if nMetrics >= 3 && common.Plateau3(s, 10.0) {
								continue
							}
							startDL()
						}
					}
				}()
				dlSpawners.Wait()
				dlWg.Wait()
				close(dlIntervalDone)
				<-probeDone

				dlIntervalMutex.Lock()
				if len(dlIntervalMetrics) > 0 {
					_, _, dlMaxThroughput, _, _, _ = common.CalculateIntervalStatistics(dlIntervalMetrics)
				}
				dlIntervalMutex.Unlock()
				dlDuration = time.Since(dlStart).Seconds()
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
				result.BBThreadsDownlink = int(dlThreadsStarted.Load())
			}
			if dlBytes.Load() > 0 {
				result.BytesReceived += dlBytes.Load()
			}
			result.Duration = end.Sub(startTime).Seconds()
			result.BytesSent = bytesSent.Load()
			if testReq.ProtoLoad == "tcp" {
				result.BBThreadsUplink = int(threadsStarted.Load())
			}

			intervalMutex.Lock()
			result.IntervalMetrics = intervalMetrics
			intervalMutex.Unlock()

			// Uplink rate over the uplink load window only; dividing by the
			// whole test (baseline + uplink + downlink) understated it.
			uplinkDuration := loadEnd.Sub(loadStart).Seconds()
			uplinkMean := common.BytesToMbps(bytesSent.Load(), uplinkDuration)
			switch {
			case len(intervalMetrics) > 0:
				minThr, _, maxThr, _, _, _ := common.CalculateIntervalStatistics(intervalMetrics)
				result.MinThroughput = minThr
				result.MedianThroughput = medianIntervalThroughput(intervalMetrics)
				result.MaxThroughput = maxThr
				result.MeanThroughput = uplinkMean

			default:
				result.MinThroughput = uplinkMean
				result.MeanThroughput = uplinkMean
				result.MedianThroughput = uplinkMean
				result.MaxThroughput = uplinkMean
			}
			result.LoadedThroughputUplinkMbps = result.MeanThroughput
			result.AvgThroughputUplinkMbps = result.MeanThroughput
			result.MaxThroughputUplinkMbps = result.MaxThroughput

			if dlBytes.Load() > 0 {
				if dlDuration <= 0 {
					dlDuration = float64(testReq.Duration)
				}
				dlAvg := common.BytesToMbps(dlBytes.Load(), dlDuration)
				result.LoadedThroughputDownlinkMbps = dlAvg
				result.AvgThroughputDownlinkMbps = dlAvg
				result.MaxThroughputDownlinkMbps = dlAvg
				if dlMaxThroughput > dlAvg {
					result.MaxThroughputDownlinkMbps = dlMaxThroughput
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
			if len(baselineLat) >= 2 {
				_, result.BaselineJitterMs, _, _, _, _ = common.CalculateJitterStatistics(baselineLat)
			}

			if lossAnalyzer != nil {
				result.BaselineLossPct = lossAnalyzer.BaselineLossPct()
				result.PacketLoss = lossAnalyzer.UplinkLossPct()
				result.DownlinkLoadedLossPct = lossAnalyzer.DownlinkLossPct()
			}
			// For UDP load the server's own count of delivered datagrams is
			// the authoritative uplink loss figure.
			if udpLoadLoss >= 0 {
				result.PacketLoss = udpLoadLoss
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
			rtt, ok, err := probes.probe()
			if err != nil {
				return nil, fmt.Errorf("failed to send load probe: %w", err)
			}
			if ok {
				loadedLatUplink = append(loadedLatUplink, rtt)
			}

			if progressCallback != nil && time.Since(lastProgressUpdate) > 200*time.Millisecond {
				elapsed := time.Since(startTime).Seconds()
				progress := (elapsed / float64(testReq.Duration)) * 100.0
				if progress > 100 {
					progress = 100
				}
				currentRate := common.BytesToMbps(bytesSent.Load(), elapsed)
				progressCallback(common.TestProgress{
					TestType:    common.BufferbloatTest,
					Progress:    progress,
					ElapsedTime: elapsed,
					CurrentRate: currentRate,
					BytesSent:   bytesSent.Load(),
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
	target = joinHostPort(testReq.ServerAddr, port)
	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: dialTimeout}
	switch {
	case useTLS:
		tlsConf := &tls.Config{InsecureSkipVerify: !c.tlsVerifyCert, ServerName: stripBrackets(testReq.ServerAddr)} //nolint:gosec // configurable; self-signed test servers are the default workflow
		conn, err = tls.DialWithDialer(dialer, "tcp", target, tlsConf)

	default:
		conn, err = dialer.Dial("tcp", target)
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
	_ = conn.SetReadDeadline(time.Now().Add(dialTimeout))
	_ = json.NewDecoder(conn).Decode(&ack)
	_ = conn.SetReadDeadline(time.Time{})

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
			// Abandon the unsent buffer instead of draining it: with a
			// bloated queue Close() otherwise kept pushing uplink load into
			// the following phase.
			abandonSendBuffer(conn)
			return nil
		default:
			// A write blocked on a stalled peer must observe the phase end.
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			n, err := conn.Write(send)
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

// abandonSendBuffer makes Close() discard queued data (RST) rather than
// linger delivering it.
func abandonSendBuffer(conn net.Conn) {
	var tcp *net.TCPConn
	switch v := conn.(type) {
	case *net.TCPConn:
		tcp = v
	case *tls.Conn:
		tcp, _ = v.NetConn().(*net.TCPConn)
	}
	if tcp != nil {
		_ = tcp.SetLinger(0)
	}
}

// localIPToward returns the local address the kernel would use to reach
// serverAddr (host:port), or nil.
func localIPToward(serverAddr string) net.IP {
	conn, err := net.Dial("udp", serverAddr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return la.IP
	}
	return nil
}
func (c *Client) tcpDownloadWorker(ctx context.Context, testReq *common.TestRequest, add func(int64)) error {
	var target string
	useTLS := testReq.ProtoTest == "tls"
	port := testReq.ServerTCPPort
	if useTLS && testReq.ServerTLSPort > 0 {
		port = testReq.ServerTLSPort
	}
	target = joinHostPort(testReq.ServerAddr, port)
	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: dialTimeout}
	switch {
	case useTLS:
		tlsConf := &tls.Config{InsecureSkipVerify: !c.tlsVerifyCert, ServerName: stripBrackets(testReq.ServerAddr)} //nolint:gosec // configurable; self-signed test servers are the default workflow
		conn, err = tls.DialWithDialer(dialer, "tcp", target, tlsConf)

	default:
		conn, err = dialer.Dial("tcp", target)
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
	tlsConf := c.quicTLSConfig()

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	session, err := quic.DialAddr(dialCtx, serverAddr, tlsConf, nil)
	dialCancel()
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

	// Initialize QUIC connection for load generation
	_ = json.NewEncoder(stream).Encode(map[string]any{
		"type":     common.QUICTest,
		"size":     common.LargeTest,
		"parallel": 1,
		"duration": 3600,
	})

	var ack map[string]string
	_ = json.NewDecoder(stream).Decode(&ack)

	send := buf
	if len(send) > 1200 { // Respect typical QUIC packet size limits
		send = buf[:1200]
	}

	// A Write blocked on flow control does not observe ctx; unblock it when
	// the load phase ends so the worker (and the whole test) cannot hang.
	stopWrite := make(chan struct{})
	defer close(stopWrite)
	go func() {
		select {
		case <-ctx.Done():
			_ = stream.SetWriteDeadline(time.Now())
		case <-stopWrite:
		}
	}()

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

// udpLoadLossFromServer ends a UDP load session the same way the UDP
// throughput test does: it sends the control packet carrying the number of
// datagrams sent and reads the server's result, returning the loss
// percentage the server computed from its received count. ok is false when
// no datagrams were sent or the exchange failed.
func udpLoadLossFromServer(conn *net.UDPConn, sent uint32) (float64, bool) {
	if sent == 0 {
		return 0, false
	}
	control := make([]byte, 12)
	binary.BigEndian.PutUint32(control[0:4], sent)
	binary.BigEndian.PutUint32(control[4:8], 1) // control packet
	binary.BigEndian.PutUint32(control[8:12], sent)
	var result common.TestResult
	if err := exchangeUDPControl(conn, control, &result); err != nil {
		iqlog.Debugf("bufferbloat: UDP load loss unavailable: %v", err)
		return 0, false
	}
	if result.PacketsReceived < 0 {
		return 0, false
	}
	loss := 100.0 * (1.0 - float64(result.PacketsReceived)/float64(sent))
	if loss < 0 {
		loss = 0
	}
	return loss, true
}

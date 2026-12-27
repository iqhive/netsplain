// Package client runs network measurements against a configured server.
package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iqhive/iqlog"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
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

	if clamped := common.ClampUDPPacketSize(workingTestReq.LoadPacketSize); clamped != workingTestReq.LoadPacketSize {
		iqlog.Warnf("bufferbloat: load packet size %d is out of range; using %d", workingTestReq.LoadPacketSize, clamped)
		workingTestReq.LoadPacketSize = clamped
	}
	if workingTestReq.LoadBandwidth < 0 {
		workingTestReq.LoadBandwidth = 0
	}

	switch workingTestReq.ProtoLoad {
	case "tcp", "udp", "quic":
	case "":
		workingTestReq.ProtoLoad = "tcp"
	default:
		return nil, fmt.Errorf("invalid bufferbloat load protocol %q: must be tcp, udp or quic", workingTestReq.ProtoLoad)
	}
	switch workingTestReq.ProtoTest {
	case "tcp", "tls", "quic":
	case "udp":

		iqlog.Warnf("bufferbloat: probe protocol \"udp\" is served by QUIC echo probes")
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
		addrTestReq := workingTestReq
		addrTestReq.ServerAddr = addr

		result, err := c.runBufferbloatSingleAddress(&addrTestReq, progressCallback)

		if err != nil {
			if !isExpectedIPv6Failure(addr, err) {
				iqlog.Errorf("Error running bufferbloat on %s: %v", addr, err)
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

// Bufferbloat load-phase tuning.
const (
	// bbInitialWorkers is how many load connections each phase starts with;
	// the ramp adds one per second until throughput plateaus or
	// bbMaxWorkers is reached.
	bbInitialWorkers = 4
	bbMaxWorkers     = 32
	// bbSettleMax bounds the pause between phases in which probes wait
	// for the queue built by the previous load to drain.
	bbSettleMax = 3 * time.Second
	// bbLoadSessionSeconds is the duration requested from the server for a
	// load connection; the client ends it when the phase ends.
	bbLoadSessionSeconds = 3600
)

// bbLossAnalyzer is the live capture observer that attributes loss to the
// test phases.
type bbLossAnalyzer interface {
	StartBaseline()
	StartDownlink()
	StartUplink()
	EndPhase()
	BaselineLossPct() float64
	DownlinkLossPct() float64
	UplinkLossPct() float64
}

// bbSampler records per-interval throughput of one load phase from a byte
// counter shared with the load workers.
type bbSampler struct {
	mu      sync.Mutex
	metrics []common.IntervalMetric
	done    chan struct{}
	once    sync.Once
}

func startBBSampler(counter *atomic.Int64, interval time.Duration) *bbSampler {
	s := &bbSampler{done: make(chan struct{})}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		lastTime := time.Now()
		var lastBytes int64
		for {
			select {
			case <-s.done:
				return
			case now := <-t.C:
				intervalDuration := now.Sub(lastTime).Seconds()
				if intervalDuration <= 0 {
					continue
				}
				total := counter.Load()
				intervalBytes := total - lastBytes
				s.mu.Lock()
				s.metrics = append(s.metrics, common.IntervalMetric{
					Timestamp:  now,
					Throughput: common.BytesToMbps(intervalBytes, intervalDuration),
					BytesSent:  intervalBytes,
				})
				s.mu.Unlock()
				lastTime = now
				lastBytes = total
			}
		}
	}()
	return s
}

func (s *bbSampler) stop() { s.once.Do(func() { close(s.done) }) }

func (s *bbSampler) snapshot() []common.IntervalMetric {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]common.IntervalMetric(nil), s.metrics...)
}

// plateaued reports whether the last three samples are within 10% of each
// other, the signal that adding workers no longer raises throughput.
func (s *bbSampler) plateaued() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.metrics)
	if n < 3 {
		return false
	}
	last := s.metrics[n-3:]
	return common.Plateau3([]float64{last[0].Throughput, last[1].Throughput, last[2].Throughput}, 10.0)
}

// bbWorkerPool starts load workers and ramps them up once a second until the
// throughput plateaus or the cap is reached. started is the figure reported,
// since every worker has exited by the time the result is assembled.
type bbWorkerPool struct {
	live    atomic.Int32
	started atomic.Int32
	wg      sync.WaitGroup
	// spawner is joined before wg so no Add can race with Wait.
	spawner sync.WaitGroup
}

func (p *bbWorkerPool) start(ctx context.Context, sampler *bbSampler, run func() error) {
	startWorker := func() {
		if p.live.Load() >= bbMaxWorkers {
			return
		}
		p.live.Add(1)
		p.started.Add(1)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.live.Add(-1)
			if err := run(); err != nil && ctx.Err() == nil {
				iqlog.Debugf("bufferbloat: load worker ended early: %v", err)
			}
		}()
	}
	for i := 0; i < bbInitialWorkers; i++ {
		startWorker()
	}
	p.spawner.Add(1)
	go func() {
		defer p.spawner.Done()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if p.live.Load() >= bbMaxWorkers || sampler.plateaued() {
					continue
				}
				startWorker()
			}
		}
	}()
}

func (p *bbWorkerPool) wait() {
	p.spawner.Wait()
	p.wg.Wait()
}

// bbCongestionNote keeps one load phase's congestion control: the first
// load connection's value, since every connection of a phase is dialled
// the same way to the same server. Workers record into it concurrently;
// the phase reads it with value after its pool has been waited for.
type bbCongestionNote struct {
	once sync.Once
	mu   sync.Mutex
	cc   *common.CongestionControl
}

// record stores the value f returns, for the first caller only. A nil
// note (a caller that does not collect it) ignores the call.
func (n *bbCongestionNote) record(f func() *common.CongestionControl) {
	if n == nil {
		return
	}
	n.once.Do(func() {
		cc := f()
		n.mu.Lock()
		n.cc = cc
		n.mu.Unlock()
	})
}

func (n *bbCongestionNote) value() *common.CongestionControl {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cc
}

// bbDownlinkCongestion reads the sending algorithm from the download-mode
// ready acknowledgement's optional congestion-control and
// congestion-control-source string keys.
func bbDownlinkCongestion(ack map[string]string) *common.CongestionControl {
	algo, src := ack["congestion-control"], ack["congestion-control-source"]
	if algo == "" && src == "" {
		return oldServerTCPCongestion()
	}
	cc := &common.CongestionControl{Algorithm: algo, Side: common.CCSideServer, Source: common.CongestionSource(src)}
	if cc.Source == "" {
		cc.Source = common.CCSourceUnknown
	}
	if algo == "" {
		cc.Detail = "server could not read its socket"
	}
	return cc
}

// probePhase sends a probe every interval until ctx ends and returns the
// round-trip samples: on-time echoes, late echoes of probes that had timed
// out, and one censored sample per probe never answered. report is called
// after every probe.
func probePhase(ctx context.Context, probes *probeChannel, interval time.Duration, report func()) ([]float64, error) {
	var samples []float64
	for ctx.Err() == nil {
		rtt, ok, err := probes.probe()
		if err != nil {
			return samples, err
		}
		if ok {
			samples = append(samples, rtt)
		}
		samples = append(samples, probes.takeLate()...)
		if report != nil {
			report()
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return append(samples, probes.endPhase()...), nil
}

// settleQueue probes until RTT is near baseline or bbSettleMax elapses.
// It discards these samples so queues drain between measured phases and
// between addresses in a dual-stack run.
func settleQueue(probes *probeChannel, baselineMs float64, interval time.Duration) {
	deadline := time.Now().Add(bbSettleMax)
	for time.Now().Before(deadline) {
		rtt, ok, err := probes.probe()
		if err != nil {
			break
		}
		if ok && (baselineMs <= 0 || rtt <= baselineMs*1.5+2) {
			break
		}
		time.Sleep(interval)
	}
	_ = probes.endPhase()
}

// phaseEnd uses the phase deadline rather than the probe loop's later
// observation time, keeping probe timeout overhead out of throughput.
func phaseEnd(ctx context.Context) time.Time {
	now := time.Now()
	if dl, ok := ctx.Deadline(); ok && dl.Before(now) {
		return dl
	}
	return now
}

func (c *Client) runBufferbloatSingleAddress(testReq *common.TestRequest, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if testReq.EnablePCAP && !c.IsPCAPActive() {
		capturePath := filepath.Join(os.TempDir(), fmt.Sprintf("netsplain_bufferbloat_%d.pcap", time.Now().UnixNano()))

		switch err := c.startPCAP(capturePath, nil, []common.TestType{common.BufferbloatTest}, c.pcapSnapLen()); {
		case err == nil:
			defer func() {
				_ = c.StopPCAPCapture()
				_ = os.Remove(capturePath)
			}()

		default:
			iqlog.Debugf("bufferbloat: packet capture unavailable: %v", err)
		}
	}

	probes, clientIP, closeProbes, err := c.openBufferbloatProbes(testReq)
	if err != nil {
		return nil, err
	}
	defer closeProbes()

	var lossAnalyzer bbLossAnalyzer
	if c.pcapCapture != nil && clientIP != nil {
		if an := c.newBufferbloatLossAnalyzer(testReq, clientIP); an != nil {
			c.pcapCapture.AddObserver(an)
			lossAnalyzer = an
		}
	}

	runUplink := testReq.Uplink || !testReq.Downlink
	runDownlink := testReq.Downlink && testReq.ProtoLoad == "tcp"
	if !runUplink && !runDownlink {
		return nil, fmt.Errorf("bufferbloat: the downlink phase requires TCP load (--bb-proto-load tcp)")
	}

	startTime := time.Now()
	loadDuration := time.Duration(testReq.Duration) * time.Second
	monitoringInterval := effectiveMonitoringInterval(testReq)

	baselineDuration := time.Duration(int(math.Min(float64(testReq.Duration), 3))) * time.Second
	if baselineDuration <= 0 {
		baselineDuration = 3 * time.Second
	}
	probeInterval := time.Duration(int(float64(time.Second) / float64(testReq.BaselineProbeHz)))
	if probeInterval <= 0 {
		probeInterval = 200 * time.Millisecond
	}
	lossPct := func(f func() float64) float64 {
		if lossAnalyzer != nil {
			return f()
		}
		return 0
	}

	baselineCtx, baselineCancel := context.WithTimeout(c.baseContext(), baselineDuration)
	defer baselineCancel()
	if lossAnalyzer != nil {
		lossAnalyzer.StartBaseline()
	}
	baselineLat, err := probePhase(baselineCtx, probes, probeInterval, func() {
		if progressCallback == nil {
			return
		}
		elapsed := time.Since(startTime).Seconds()
		progressCallback(common.TestProgress{
			TestType:    common.BufferbloatTest,
			Progress:    math.Min(100, elapsed/baselineDuration.Seconds()*100),
			ElapsedTime: elapsed,
			LossPct:     lossPct(func() float64 { return lossAnalyzer.BaselineLossPct() }),
			Status:      "baseline",
		})
	})
	if err != nil {
		return nil, fmt.Errorf("failed to send baseline probe: %w", err)
	}
	if lossAnalyzer != nil {
		lossAnalyzer.EndPhase()
	}
	baselineMs, _, _ := common.ComputeBaselineAndLoaded(baselineLat, nil)

	result := common.TestResult{
		Type:           common.BufferbloatTest,
		StartTime:      startTime,
		BBProtocolLoad: testReq.ProtoLoad,
		BBProtocolTest: testReq.ProtoTest,
	}

	// ---- Uplink load.
	var loadedLatUplink []float64
	uplinkMeasured := false
	if runUplink {
		var bytesSent atomic.Int64
		// The server's count of delivered UDP datagrams and bytes; the
		// offered rate is not the uplink throughput on a lossy link.
		var udpDelivered atomic.Int64
		udpLoss := -1.0
		var udpLossMu sync.Mutex

		loadStart := time.Now()
		loadCtx, loadCancel := context.WithDeadline(c.baseContext(), loadStart.Add(loadDuration))
		sampler := startBBSampler(&bytesSent, monitoringInterval)
		var pool bbWorkerPool
		var upCC bbCongestionNote
		addBytes := func(n int64) { bytesSent.Add(n) }

		switch testReq.ProtoLoad {
		case "quic":
			serverAddrLoad := joinHostPort(testReq.ServerAddr, testReq.ServerQUICPort)
			buf := randomLoadBuffer(64 * 1024)
			pool.start(loadCtx, sampler, func() error {
				return c.quicUploadWorker(loadCtx, serverAddrLoad, buf, addBytes)
			})
		case "udp":
			pool.wg.Add(1)
			go func() {
				defer pool.wg.Done()
				delivered, loss, err := c.udpLoadWorker(loadCtx, testReq, addBytes)
				if err != nil {
					iqlog.Errorf("bufferbloat: UDP load failed: %v", err)
					return
				}
				udpDelivered.Store(delivered)
				udpLossMu.Lock()
				udpLoss = loss
				udpLossMu.Unlock()
			}()
		default:
			buf := randomLoadBuffer(1024 * 1024)
			pool.start(loadCtx, sampler, func() error {
				return c.tcpUploadWorker(loadCtx, testReq, buf, addBytes, &upCC)
			})
		}
		if lossAnalyzer != nil {
			lossAnalyzer.StartUplink()
		}

		lastProgress := time.Time{}
		loadedLatUplink, err = probePhase(loadCtx, probes, probeInterval, func() {
			if progressCallback == nil || time.Since(lastProgress) < 200*time.Millisecond {
				return
			}
			lastProgress = time.Now()

			elapsed := time.Since(loadStart).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.BufferbloatTest,
				Progress:    math.Min(100, elapsed/loadDuration.Seconds()*100),
				ElapsedTime: elapsed,
				CurrentRate: common.BytesToMbps(bytesSent.Load(), elapsed),
				BytesSent:   bytesSent.Load(),
				LossPct:     lossPct(func() float64 { return lossAnalyzer.UplinkLossPct() }),
				Status:      "uplink",
			})
		})
		loadEnd := phaseEnd(loadCtx)
		loadCancel()
		sampler.stop()
		pool.wait()
		if lossAnalyzer != nil {
			lossAnalyzer.EndPhase()
		}
		if err != nil {
			return nil, fmt.Errorf("failed to send load probe: %w", err)
		}
		if bytesSent.Load() <= 0 {
			return nil, fmt.Errorf("bufferbloat load generation (%s) sent no data", testReq.ProtoLoad)
		}
		uplinkMeasured = true

		switch testReq.ProtoLoad {
		case "quic":
			result.BBCongestionUplink = common.QUICCongestion(common.QUICGoModule, common.CCSideClient)
		case "udp":
		default:
			result.BBCongestionUplink = upCC.value()
		}

		intervals := sampler.snapshot()
		result.IntervalMetrics = intervals
		result.BytesSent = bytesSent.Load()
		if testReq.ProtoLoad == "tcp" {
			result.BBThreadsUplink = int(pool.started.Load())
		}

		uplinkDuration := loadEnd.Sub(loadStart).Seconds()
		// A UDP load's loss is known once the server has answered. What it
		// says was delivered then stands, also when that is nothing.
		deliveredBytes := bytesSent.Load()
		udpLossMu.Lock()
		if udpLoss >= 0 {
			deliveredBytes = udpDelivered.Load()
			result.PacketLoss = udpLoss
		}
		udpLossMu.Unlock()
		uplinkMean := common.BytesToMbps(deliveredBytes, uplinkDuration)
		result.MeanThroughput = uplinkMean
		result.MinThroughput, result.MedianThroughput, result.MaxThroughput = uplinkMean, uplinkMean, uplinkMean
		if len(intervals) > 0 && testReq.ProtoLoad != "udp" {
			minThr, _, maxThr, _, _, _ := common.CalculateIntervalStatistics(intervals)
			result.MinThroughput = minThr
			result.MedianThroughput = medianIntervalThroughput(intervals)
			result.MaxThroughput = maxThr
		}
		result.LoadedThroughputUplinkMbps = uplinkMean
		result.AvgThroughputUplinkMbps = uplinkMean
		result.MaxThroughputUplinkMbps = result.MaxThroughput

		if runDownlink {
			settleQueue(probes, baselineMs, probeInterval)
		}
	}

	// ---- Downlink load (TCP only).
	var loadedLatDown []float64
	downlinkMeasured := false
	if runDownlink {
		var dlBytes atomic.Int64
		dlStart := time.Now()
		dlCtx, dlCancel := context.WithDeadline(c.baseContext(), dlStart.Add(loadDuration))
		dlSampler := startBBSampler(&dlBytes, monitoringInterval)
		var pool bbWorkerPool
		var downCC bbCongestionNote
		// The server admits or refuses each load thread, and one that was
		// started as the phase ended may hear neither.
		var admitted, refused atomic.Int32
		onReady := func(ack map[string]string) {
			admitted.Add(1)
			downCC.record(func() *common.CongestionControl { return bbDownlinkCongestion(ack) })
		}
		addRecv := func(n int64) { dlBytes.Add(n) }
		pool.start(dlCtx, dlSampler, func() error {
			err := c.tcpDownloadWorker(dlCtx, testReq, addRecv, onReady)
			if errors.Is(err, errDownloadRefused) {
				refused.Add(1)
			}
			return err
		})
		if lossAnalyzer != nil {
			lossAnalyzer.StartDownlink()
		}

		loadedLatDown, err = probePhase(dlCtx, probes, probeInterval, func() {
			if progressCallback == nil {
				return
			}
			elapsed := time.Since(dlStart).Seconds()
			progressCallback(common.TestProgress{
				TestType:    common.BufferbloatTest,
				Progress:    math.Min(100, elapsed/loadDuration.Seconds()*100),
				ElapsedTime: elapsed,
				CurrentRate: common.BytesToMbps(dlBytes.Load(), elapsed),
				BytesSent:   result.BytesSent,
				LossPct:     lossPct(func() float64 { return lossAnalyzer.DownlinkLossPct() }),
				Status:      "downlink",
			})
		})
		dlEnd := phaseEnd(dlCtx)
		dlCancel()
		dlSampler.stop()
		pool.wait()
		if lossAnalyzer != nil {
			lossAnalyzer.EndPhase()
		}
		if err != nil {
			return nil, fmt.Errorf("failed to send downlink probe: %w", err)
		}
		if dlBytes.Load() <= 0 {
			if refused.Load() > 0 {
				return nil, fmt.Errorf("bufferbloat downlink load: %w", errDownloadRefused)
			}
			return nil, fmt.Errorf("bufferbloat downlink load generation received no data")
		}
		downlinkMeasured = true

		result.BBCongestionDownlink = downCC.value()

		result.BytesReceived = dlBytes.Load()
		result.BBThreadsDownlink = int(admitted.Load())
		dlDuration := dlEnd.Sub(dlStart).Seconds()
		dlAvg := common.BytesToMbps(dlBytes.Load(), dlDuration)
		result.LoadedThroughputDownlinkMbps = dlAvg
		result.AvgThroughputDownlinkMbps = dlAvg
		result.MaxThroughputDownlinkMbps = dlAvg
		if intervals := dlSampler.snapshot(); len(intervals) > 0 {
			if _, _, dlMax, _, _, _ := common.CalculateIntervalStatistics(intervals); dlMax > dlAvg {
				result.MaxThroughputDownlinkMbps = dlMax
			}
		}
	}

	settleQueue(probes, baselineMs, probeInterval)

	end := time.Now()
	result.EndTime = end
	result.Duration = end.Sub(startTime).Seconds()

	result.BaselineLatencyMs = baselineMs
	result.BaselineUplinkLatencyMs = baselineMs
	result.BaselineDownlinkLatencyMs = baselineMs
	if len(baselineLat) >= 2 {
		_, result.BaselineJitterMs, _, _, _, _ = common.CalculateJitterStatistics(baselineLat)
	}

	var headline []float64
	var headlineLoaded, headlineBloat float64
	if uplinkMeasured {
		_, loadedUp, bloatUp := common.ComputeBaselineAndLoaded(baselineLat, loadedLatUplink)
		result.LoadedUplinkLatencyMs = loadedUp
		headline, headlineLoaded, headlineBloat = loadedLatUplink, loadedUp, bloatUp
	}
	if downlinkMeasured {
		_, loadedDown, bloatDown := common.ComputeBaselineAndLoaded(baselineLat, loadedLatDown)
		result.DownlinkLoadedLatencyMs = loadedDown
		result.LoadedDownlinkLatencyMs = loadedDown
		if len(loadedLatDown) >= 2 {
			_, result.DownlinkLoadedJitterMs, _, _, _, _ = common.CalculateJitterStatistics(loadedLatDown)
		}
		if headline == nil || bloatDown > headlineBloat {
			headline, headlineLoaded, headlineBloat = loadedLatDown, loadedDown, bloatDown
		}
	}
	result.LoadedLatencyMs = headlineLoaded
	result.BufferbloatMs = headlineBloat
	if len(headline) >= 1 {
		result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(headline)
	}
	if len(headline) >= 2 {
		result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(headline)
	}

	if lossAnalyzer != nil {
		result.BaselineLossPct = lossAnalyzer.BaselineLossPct()
		if uplinkMeasured && testReq.ProtoLoad != "udp" {
			result.PacketLoss = lossAnalyzer.UplinkLossPct()
		}
		result.DownlinkLoadedLossPct = lossAnalyzer.DownlinkLossPct()
	}

	downlinkThroughput, uplinkThroughput := common.ThroughputNotMeasured, common.ThroughputNotMeasured
	if downlinkMeasured {
		downlinkThroughput = result.LoadedThroughputDownlinkMbps
	}
	if uplinkMeasured {
		uplinkThroughput = result.LoadedThroughputUplinkMbps
	}
	result.SuitabilityUnloaded = common.SuitabilityFromMetrics(common.SuitabilityInput{
		LatencyMs:              result.BaselineLatencyMs,
		JitterMs:               result.BaselineJitterMs,
		LossPct:                result.BaselineLossPct,
		ThroughputDownlinkMbps: downlinkThroughput,
		ThroughputUplinkMbps:   uplinkThroughput,
	})
	result.SuitabilityLoaded = common.SuitabilityFromMetrics(common.SuitabilityInput{
		LatencyMs:              result.MeanLatency,
		JitterMs:               result.MeanJitter,
		LossPct:                math.Max(result.PacketLoss, result.DownlinkLoadedLossPct),
		ThroughputDownlinkMbps: downlinkThroughput,
		ThroughputUplinkMbps:   uplinkThroughput,
	})
	if uplinkMeasured {
		var upJitter float64
		if len(loadedLatUplink) >= 2 {
			_, upJitter, _, _, _, _ = common.CalculateJitterStatistics(loadedLatUplink)
		}
		result.SuitabilityLoadedUplink = common.SuitabilityFromMetrics(common.SuitabilityInput{
			LatencyMs:              result.LoadedUplinkLatencyMs,
			JitterMs:               upJitter,
			LossPct:                result.PacketLoss,
			ThroughputDownlinkMbps: downlinkThroughput,
			ThroughputUplinkMbps:   uplinkThroughput,
		})
	}
	if downlinkMeasured {
		result.SuitabilityLoadedDownlink = common.SuitabilityFromMetrics(common.SuitabilityInput{
			LatencyMs:              result.DownlinkLoadedLatencyMs,
			JitterMs:               result.DownlinkLoadedJitterMs,
			LossPct:                result.DownlinkLoadedLossPct,
			ThroughputDownlinkMbps: downlinkThroughput,
			ThroughputUplinkMbps:   uplinkThroughput,
		})
	}

	return &result, nil
}

// openBufferbloatProbes opens the latency side channel selected by ProtoTest
// and completes its handshake. It returns the channel, the local IP the
// probes leave from (for the capture analyzer) and a function closing the
// underlying connection.
func (c *Client) openBufferbloatProbes(testReq *common.TestRequest) (*probeChannel, net.IP, func(), error) {
	if testReq.ProtoTest == "tcp" || testReq.ProtoTest == "tls" {
		portTest := testReq.ServerTCPPort
		if testReq.ProtoTest == "tls" {
			portTest = testReq.ServerTLSPort
		}
		serverAddrTest := joinHostPort(testReq.ServerAddr, portTest)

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
			return nil, nil, nil, fmt.Errorf("failed to establish TCP connection for latency testing (%s): %w", serverAddrTest, err)
		}
		var clientIP net.IP
		if la, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
			clientIP = la.IP
		}

		probes := newProbeChannel(tcpConn, tcpConn)

		init := struct {
			Type        common.TestType `json:"type"`
			Size        common.TestSize `json:"size"`
			Parallel    int             `json:"parallel"`
			Duration    int             `json:"duration"`
			BufferSize  int             `json:"buffer-size"`
			UseFastOpen bool            `json:"use-fast-open,omitempty"`
			MTUHint     int             `json:"mtu-hint,omitempty"`
			Mode        string          `json:"mode,omitempty"`
		}{Type: common.TCPTest}
		if err := probes.handshake(init); err != nil {
			tcpConn.Close()
			return nil, nil, nil, fmt.Errorf("failed to init tcp echo: %w", err)
		}
		return probes, clientIP, func() { tcpConn.Close() }, nil
	}

	serverAddrTest := joinHostPort(testReq.ServerAddr, testReq.ServerQUICPort)
	dialCtx, dialCancel := context.WithTimeout(c.baseContext(), dialTimeout)
	session, err := c.dialQUIC(dialCtx, serverAddrTest)
	dialCancel()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to establish QUIC session for latency testing (%s): %w", serverAddrTest, err)
	}
	closeSession := func() { _ = session.CloseWithError(0, "bufferbloat done") }

	stream, err := session.OpenStreamSync(c.baseContext())
	if err != nil {
		closeSession()
		return nil, nil, nil, fmt.Errorf("failed to open QUIC stream: %w", err)
	}

	var clientIP net.IP
	if la, ok := session.LocalAddr().(*net.UDPAddr); ok {
		clientIP = la.IP
	}
	if clientIP == nil || clientIP.IsUnspecified() {
		clientIP = localIPToward(serverAddrTest)
	}

	probes := newProbeChannel(stream, stream)

	init := struct {
		Type common.TestType `json:"type"`
	}{Type: common.QUICEchoTest}
	if err := probes.handshake(init); err != nil {
		closeSession()
		return nil, nil, nil, fmt.Errorf("failed to init quic echo: %w", err)
	}
	return probes, clientIP, func() { _ = stream.Close(); closeSession() }, nil
}

// newBufferbloatLossAnalyzer builds the capture observer for this run, or
// nil when the server address cannot be resolved.
func (c *Client) newBufferbloatLossAnalyzer(testReq *common.TestRequest, clientIP net.IP) *pcap.BufferbloatLossAnalyzer {
	srv := stripBrackets(testReq.ServerAddr)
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
	if serverIP == nil {
		return nil
	}

	probePort := c.serverTCPPort
	if testReq.ProtoTest == "tls" && c.serverTLSPort > 0 {
		probePort = c.serverTLSPort
	}
	return pcap.NewBufferbloatLossAnalyzer(clientIP, serverIP, probePort, c.serverUDPPort, c.serverQUICPort, testReq.ProtoLoad, testReq.ProtoTest)
}

// randomLoadBuffer returns n random bytes. Incompressible load data fills
// the queue under test without inflating throughput on compressing links.
func randomLoadBuffer(n int) []byte {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		iqlog.Errorf("Error generating random load data: %v", err)
	}
	return buf
}

// dialLoadConn opens a load connection on the port matching the probe
// protocol (TLS load when the probes use TLS).
func (c *Client) dialLoadConn(testReq *common.TestRequest) (net.Conn, error) {
	useTLS := testReq.ProtoTest == "tls"
	port := testReq.ServerTCPPort
	if useTLS && testReq.ServerTLSPort > 0 {
		port = testReq.ServerTLSPort
	}
	target := joinHostPort(testReq.ServerAddr, port)
	dialer := &net.Dialer{Timeout: dialTimeout}
	if useTLS {
		tlsConf := &tls.Config{InsecureSkipVerify: !c.tlsVerifyCert, ServerName: stripBrackets(testReq.ServerAddr)} //nolint:gosec // configurable; self-signed test servers are the default workflow
		return tls.DialWithDialer(dialer, "tcp", target, tlsConf)
	}
	return dialer.Dial("tcp", target)
}

// loadAckDeadline bounds the wait for a load connection's "ready" line: the
// dial timeout, or the end of the phase if that comes first.
func loadAckDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(dialTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return deadline
}

// tcpUploadWorker pushes uplink load over one TCP/TLS connection until ctx
// ends. The first worker of the phase records its socket's congestion
// control into cc (nil: not collected).
func (c *Client) tcpUploadWorker(ctx context.Context, testReq *common.TestRequest, buf []byte, add func(int64), cc *bbCongestionNote) error {
	conn, err := c.dialLoadConn(testReq)
	if err != nil {
		return err
	}
	defer conn.Close()
	cc.record(func() *common.CongestionControl { return common.LocalTCPCongestion(conn, common.CCSideClient) })

	_ = json.NewEncoder(conn).Encode(map[string]any{
		"type":     common.TCPTest,
		"size":     common.LargeTest,
		"parallel": 1,
		"duration": bbLoadSessionSeconds,
	})

	var ack map[string]string
	_ = conn.SetReadDeadline(loadAckDeadline(ctx))
	_ = json.NewDecoder(conn).Decode(&ack)
	_ = conn.SetReadDeadline(time.Time{})

	mss := tcpEffectiveMSS(c, conn)
	send := buf
	if mss > 0 {
		aligned := common.AlignBytesToMSS(len(buf), mss)
		if aligned > 0 && aligned <= len(buf) {
			send = buf[:aligned]
		}
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.SetWriteDeadline(time.Now()) })
	defer stop()

	for ctx.Err() == nil {
		n, err := conn.Write(send)
		if n > 0 {
			add(int64(n))
		}
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			return err
		}
	}

	if queued := tcpSendQueueBytes(conn); queued > 0 {
		add(-queued)
	}

	abandonSendBuffer(conn)
	return nil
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

// tcpDownloadWorker receives downlink load over one TCP/TLS connection in
// the server's download mode until ctx ends, or returns errDownloadRefused
// when the server has no slot for it. onReady gets the ack of a server that
// has.
func (c *Client) tcpDownloadWorker(ctx context.Context, testReq *common.TestRequest, add func(int64), onReady func(ack map[string]string)) error {
	conn, err := c.dialLoadConn(testReq)
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = json.NewEncoder(conn).Encode(map[string]any{
		"type":     common.TCPTest,
		"size":     common.LargeTest,
		"parallel": 1,
		"duration": bbLoadSessionSeconds,
		"mode":     "download",
	})

	// Bound the reply wait even when a server accepts the connection but never
	// answers.
	var ack map[string]string
	_ = conn.SetReadDeadline(loadAckDeadline(ctx))
	if err := json.NewDecoder(conn).Decode(&ack); err == nil && ack["status"] != "" {
		if ack["status"] == common.AckStatusBusy {
			return errDownloadRefused
		}
		onReady(ack)
	}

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

// udpLoadWorker paces UDP load datagrams at the requested bandwidth until
// ctx ends, then asks the server how much arrived. It returns the delivered
// bytes and loss percentage the server reported (delivered 0 / loss -1 when
// the exchange failed).
func (c *Client) udpLoadWorker(ctx context.Context, testReq *common.TestRequest, add func(int64)) (delivered int64, loss float64, err error) {
	udpNetwork := udpNetworkFor(testReq.ServerAddr)
	raddr, err := net.ResolveUDPAddr(udpNetwork, joinHostPort(testReq.ServerAddr, testReq.ServerUDPPort))
	if err != nil {
		return 0, -1, err
	}
	udpConn, err := net.DialUDP(udpNetwork, nil, raddr)
	if err != nil {
		return 0, -1, err
	}
	defer udpConn.Close()

	targetBitsPerSec := float64(testReq.LoadBandwidth) * 1_000_000
	packetBits := float64(testReq.LoadPacketSize * 8)
	if packetBits <= 0 {
		packetBits = 9600
	}
	packetsPerSec := targetBitsPerSec / packetBits
	interval := time.Duration(float64(time.Second) / math.Max(packetsPerSec, 1))

	payloadSize := testReq.LoadPacketSize
	if payloadSize < common.MinUDPPacketSize {
		payloadSize = common.MinUDPPacketSize
	}
	payload := randomLoadBuffer(payloadSize)
	var seq uint32
	loadStart := time.Now()
	for ctx.Err() == nil {
		due := common.UDPPacketsDue(time.Since(loadStart), interval, seq)
		for i := 0; i < due; i++ {
			common.StampUDPDataPacket(payload, seq)
			n, _ := udpConn.Write(payload)
			if n > 0 {
				add(int64(n))
				seq++
			}
		}
		if next := loadStart.Add(time.Duration(seq) * interval); interval > 0 {
			if wait := time.Until(next); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
		}
	}
	if seq == 0 {
		return 0, -1, nil
	}
	result, ok := udpLoadResultFromServer(c.baseContext(), udpConn, seq)
	if !ok {
		return 0, -1, nil
	}
	loss = 100.0 * (1.0 - float64(result.PacketsReceived)/float64(seq))
	if loss < 0 {
		loss = 0
	}
	return result.BytesReceived, loss, nil
}

func (c *Client) quicUploadWorker(ctx context.Context, serverAddr string, buf []byte, add func(int64)) error {
	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	session, err := c.dialQUIC(dialCtx, serverAddr)
	dialCancel()
	if err != nil {
		return fmt.Errorf("failed to establish QUIC session for load generation (%s): %w", serverAddr, err)
	}
	defer func() {
		_ = session.CloseWithError(0, "quic upload done")
	}()

	stream, err := session.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("failed to open QUIC stream for load generation: %w", err)
	}
	defer stream.Close()

	_ = json.NewEncoder(stream).Encode(map[string]any{
		"type":     common.QUICTest,
		"mode":     common.QUICSinkMode,
		"duration": bbLoadSessionSeconds,
	})

	var ack map[string]string
	_ = stream.SetReadDeadline(loadAckDeadline(ctx))
	if err := json.NewDecoder(stream).Decode(&ack); err != nil {
		return fmt.Errorf("QUIC load session not acknowledged: %w", err)
	}

	stop := context.AfterFunc(ctx, func() { _ = stream.SetWriteDeadline(time.Now()) })
	defer stop()

	for ctx.Err() == nil {
		n, err := stream.Write(buf)
		if n > 0 {
			add(int64(n))
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
	return nil
}

// udpLoadResultFromServer ends a UDP load session the same way the UDP
// throughput test does: it sends the control packet carrying the number of
// datagrams sent and returns the server's result. ok is false when the
// exchange failed.
func udpLoadResultFromServer(ctx context.Context, conn *net.UDPConn, sent uint32) (common.TestResult, bool) {
	var result common.TestResult
	if sent == 0 {
		return result, false
	}
	control := common.NewUDPControlPacket(sent, 0xFFFFFFFF)
	if err := exchangeUDPControlContext(ctx, conn, control, &result); err != nil {
		iqlog.Debugf("bufferbloat: UDP load result unavailable: %v", err)
		return result, false
	}
	if result.PacketsReceived < 0 {
		return result, false
	}
	return result, true
}

package client

import (
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// startLocalServer starts a netsplain server on loopback (optionally with a
// self-signed TLS listener) and returns it with a client pointed at it.
func startLocalServer(t *testing.T, addr string, useTLS bool) (*server.Server, *Client) {
	t.Helper()
	s := server.NewServer(addr, 0, 0, 0, 0, false, useTLS, "", "")
	if err := s.Start(); err != nil {
		t.Skipf("could not start local server on %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	c := NewClient(addr, s.GetTCPPort(), s.GetTLSPort(), s.GetUDPPort(), s.GetQUICPort(), 53, "", false, useTLS, false, false, true, nil)
	return s, c
}

func runWithTimeout(t *testing.T, limit time.Duration, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("operation did not finish within %v", limit)
	}
}

// A default-configured TCP auto-mode test must send for its full duration
// and calculate throughput over the send window.
func TestTCPAutoModeRunsFullDurationByDefault(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	const duration = 3
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.MediumTest, PayloadSize: 64 * 1024, Parallel: 1, Duration: duration})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.Duration < duration-0.5 {
		t.Fatalf("send window %.2fs: the test stopped early (plateau fired at the first tick?)", result.Duration)
	}
	if result.Duration > duration+2 {
		t.Fatalf("send window %.2fs exceeds the requested duration", result.Duration)
	}
	if len(result.IntervalMetrics) < duration-1 {
		t.Fatalf("only %d interval samples over %ds", len(result.IntervalMetrics), duration)
	}

	if result.MeanThroughput <= 0 || result.MaxThroughput <= 0 {
		t.Fatalf("throughput not reported: %+v", result)
	}
	if result.StartTime.IsZero() || result.EndTime.Before(result.StartTime) {
		t.Fatalf("timestamps not client-clock consistent: %v..%v", result.StartTime, result.EndTime)
	}
	if result.RequestSize != 64*1024 {
		t.Fatalf("RequestSize = %d, want the 64KiB payload", result.RequestSize)
	}
}

// A direct API request with a zero monitoring interval must use a safe
// interval without panicking.
func TestZeroMonitoringIntervalDoesNotPanic(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	base := common.ConfigToTestRequest("127.0.0.1", c.serverTCPPort, c.serverTLSPort, c.serverUDPPort, c.serverQUICPort, 53, "", false, false, false, false, true, nil)
	base.MonitoringInterval = 0

	tcpReq := *base
	tcpReq.WithTCPParams(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 1024, Parallel: 1, Duration: 1})
	runWithTimeout(t, 20*time.Second, func() {
		if _, err := c.runTCPTestWithRequest(&tcpReq, nil, nil); err != nil {
			t.Errorf("tcp: %v", err)
		}
	})

	udpReq := *base
	udpReq.WithUDPParams(common.UDPTestParams{Size: common.SmallTest, Duration: 1, Bandwidth: 1})
	runWithTimeout(t, 20*time.Second, func() {
		if _, err := c.runUDPTestWithRequest(&udpReq, nil, nil); err != nil {
			t.Errorf("udp: %v", err)
		}
	})
}

// An MTU of exactly 40 divided by zero while aligning the TCP payload.
func TestTinyMTUDoesNotPanic(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	req := common.ConfigToTestRequest("127.0.0.1", c.serverTCPPort, 0, 0, 0, 53, "", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.MediumTest, PayloadSize: 4096, Parallel: 1, Duration: 1})
	req.MTU = 40
	runWithTimeout(t, 20*time.Second, func() {
		if _, err := c.runTCPTestSingleAddress(req, nil, nil); err != nil {
			t.Errorf("tcp with MTU 40: %v", err)
		}
	})
	quicReq := common.ConfigToTestRequest("127.0.0.1", 0, 0, 0, c.serverQUICPort, 53, "", false, false, false, false, true, nil).
		WithQUICParams(common.QUICTestParams{Size: common.SmallTest, MTU: 40, Duration: 1})
	if _, err := c.runQUICTestSingleAddress(quicReq, nil); err == nil {
		t.Error("QUIC with MTU 40 must be rejected, not produce a negative payload")
	}
}

// UDP tests must honour --udp-packet, count only data packets and support
// IPv6 literals.
func TestUDPTestAccountingAndPayloadSize(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 20*time.Second, func() {
		result, err = c.RunUDPTest(common.UDPTestParams{Size: common.LargeTest, PayloadSize: 1400, Duration: 1, Bandwidth: 5})
	})
	if err != nil {
		t.Fatalf("RunUDPTest: %v", err)
	}
	if result.RequestSize != 1400 {
		t.Fatalf("RequestSize = %d, want the requested 1400-byte datagrams", result.RequestSize)
	}
	if result.PacketsReceived > result.PacketsSent {
		t.Fatalf("received %d > sent %d: the control packet is being counted", result.PacketsReceived, result.PacketsSent)
	}
	if result.PacketLoss < 0 {
		t.Fatalf("negative packet loss %v", result.PacketLoss)
	}
	if result.PacketsSent == 0 || result.BytesSent != result.PacketsSent*1400 {
		t.Fatalf("sent %d packets / %d bytes, want %d-byte datagrams", result.PacketsSent, result.BytesSent, 1400)
	}
	if result.Duration < 0.9 || result.Duration > 3 {
		t.Fatalf("Duration = %.2fs, want about 1s (auto-mode plateau must not fire at the first tick)", result.Duration)
	}
}

func TestUDPAndQoSOverIPv6Loopback(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()
	_, c := startLocalServer(t, "::1", false)

	runWithTimeout(t, 20*time.Second, func() {
		result, err := c.RunUDPTest(common.UDPTestParams{Size: common.SmallTest, Duration: 1, Bandwidth: 1})
		if err != nil {
			t.Errorf("UDP over ::1: %v", err)
			return
		}
		if result.PacketsSent == 0 || result.PacketsReceived == 0 {
			t.Errorf("UDP over ::1 moved no packets: %+v", result)
		}
	})
	runWithTimeout(t, 20*time.Second, func() {
		result, err := c.RunQoSTest(common.QoSTestParams{Mode: "default", Duration: 1, NumDSCPPackets: 2})
		if err != nil {
			t.Errorf("QoS over ::1: %v", err)
			return
		}
		if result.PacketsReceived == 0 {
			t.Errorf("QoS burst over ::1 echoed nothing: %+v", result.QoSResults)
		}
	})
}

// Specific QoS mode must test only the requested --qos-dscp value.
func TestQoSSpecificModeTestsOnlyRequestedDSCP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("per-packet wire DSCP verification is exercised on Linux")
	}
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 20*time.Second, func() {
		result, err = c.RunQoSTest(common.QoSTestParams{Mode: "specific", DSCP: 46, Duration: 1, NumDSCPPackets: 4})
	})
	if err != nil {
		t.Fatalf("RunQoSTest: %v", err)
	}
	burst, ok := result.QoSResults["burst"].(map[string]interface{})
	if !ok {
		t.Fatalf("no burst results: %v", result.QoSResults)
	}
	if got := burstInt(burst["packets_sent"]); got != 4 {
		t.Fatalf("packets_sent = %d, want 4 (one DSCP × 4 bursts)", got)
	}
	stats, ok := burst["dscp_match"].([]common.DSCPMatchStat)
	if !ok {
		t.Fatalf("dscp_match missing or wrong type: %T", burst["dscp_match"])
	}
	if len(stats) != 1 || stats[0].DSCP != 46 || stats[0].Matched != 4 {
		t.Fatalf("dscp_match = %+v, want a single DSCP 46 entry with 4 matches", stats)
	}
	if allMatched, _ := burst["all_matched"].(bool); !allMatched {
		t.Fatalf("all_matched = %v", burst["all_matched"])
	}
	if _, rejected := c.runQoSSpecificMode(&common.TestRequest{Mode: "specific", DSCP: 64, NumDSCPPackets: 1}); rejected == nil {
		t.Fatal("DSCP 64 must be rejected in specific mode")
	}
}

// Per-DSCP mode (NumDSCPPackets = 0) must report the wire DSCP the
// server observed rather than the server socket's own marking.
func TestQoSLegacyModeReportsWireDSCP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("per-packet wire DSCP verification is exercised on Linux")
	}
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 20*time.Second, func() {
		result, err = c.RunQoSTest(common.QoSTestParams{Mode: "specific", DSCP: 46, Duration: 1, Bandwidth: 1, NumDSCPPackets: 0})
	})
	if err != nil {
		t.Fatalf("RunQoSTest: %v", err)
	}
	if result.DSCPSent != 46 || result.DSCPReceived != 46 || result.DSCPRemarked {
		t.Fatalf("sent/received/remarked = %d/%d/%v, want 46/46/false", result.DSCPSent, result.DSCPReceived, result.DSCPRemarked)
	}
	if result.PacketLoss < 0 || result.PacketsReceived > result.PacketsSent {
		t.Fatalf("loss %v (received %d, sent %d)", result.PacketLoss, result.PacketsReceived, result.PacketsSent)
	}
}

// TLS Fast Open must use the TLS listener and complete a TLS handshake.
func TestTLSFastOpenUsesTLSListener(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", true)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 1, Duration: 1, UseFastOpen: true, UseTLS: true})
	})
	if err != nil {
		t.Fatalf("TLS Fast Open test against the TLS listener failed: %v", err)
	}
	if result.BytesSent == 0 {
		t.Fatalf("no data sent: %+v", result)
	}
	if result.TCPConnectTime > 1000 {
		t.Fatalf("TCPConnectTime = %v ms: stored in the wrong unit", result.TCPConnectTime)
	}
}

// Parallel Fast Open streams must report the aggregate rate, not the mean
// of the per-stream means.
func TestFastOpenAggregateThroughput(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 2, Duration: 1, UseFastOpen: true})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	want := common.BytesToMbps(result.BytesSent, result.Duration)
	if result.MeanThroughput < want*0.9 || result.MeanThroughput > want*1.1 {
		t.Fatalf("MeanThroughput %.1f, want aggregate %.1f Mbps", result.MeanThroughput, want)
	}
	if result.RequestSize != 4096 {
		t.Fatalf("RequestSize = %d, want 4096", result.RequestSize)
	}
}

// The Fast Open paths run the same reverse phase as the plain path: the
// download leg is attached, labelled like its parent, and the Fast Open
// fields stay on the upload object only.
func TestTCPFastOpenBidir(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 1, Duration: 1, UseFastOpen: true})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	assertFastOpenDownload(t, result)
}

func TestTLSFastOpenBidir(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", true)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 1, Duration: 1, UseFastOpen: true, UseTLS: true})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	assertFastOpenDownload(t, result)
}

func assertFastOpenDownload(t *testing.T, result *common.TestResult) {
	t.Helper()
	if result.BytesSent == 0 {
		t.Fatalf("no data sent: %+v", result)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	down := result.Download
	if down.Direction != common.DirectionDownload || down.Type != result.Type || down.Size != result.Size {
		t.Fatalf("download leg labels: %+v (parent type %s size %s)", down, result.Type, result.Size)
	}
	if down.BytesReceived <= 0 || down.BytesReceived != down.BytesSent {
		t.Fatalf("download bytes: received %d, server sent %d", down.BytesReceived, down.BytesSent)
	}
	if down.MeanThroughput <= 0 || down.Duration < 0.8 || down.Duration > 1.6 {
		t.Fatalf("download figures: %.1f Mbps over %.2fs", down.MeanThroughput, down.Duration)
	}
	if down.FastOpenAttempted || down.FastOpenSuccessful || down.FastOpenDataSent != 0 || down.TCPConnectTime != 0 || down.MTU != 0 || down.MTUHint != 0 {
		t.Fatalf("Fast Open / connection fields leaked onto the download leg: %+v", down)
	}
}

// Bufferbloat against a local server must finish promptly, report loaded
// latency figures, and use the uplink window for the uplink rate.
func TestBufferbloatShortRun(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 40*time.Second, func() {
		result, err = c.RunBufferbloatTest(common.BufferbloatTestParams{Duration: 2, BaselineProbeHz: 10, LoadBandwidth: 5, LoadPacketSize: 1200, ProtoTest: "tcp", ProtoLoad: "udp", Downlink: false})
	})
	if err != nil {
		t.Fatalf("RunBufferbloatTest: %v", err)
	}
	if !measured(result.BaselineLatencyMs) || !measured(result.LoadedUplinkLatencyMs) {
		t.Fatalf("latency not measured: %+v", result)
	}
	if result.BytesSent == 0 || result.LoadedThroughputUplinkMbps <= 0 {
		t.Fatalf("no load generated: %+v", result)
	}

	if uplink := common.BytesToMbps(result.BytesSent, 2); result.LoadedThroughputUplinkMbps < uplink*0.5 {
		t.Fatalf("uplink %.2f Mbps understated for %d bytes over the 2s load window (%.2f)", result.LoadedThroughputUplinkMbps, result.BytesSent, uplink)
	}
	if result.PacketLoss < 0 || result.PacketLoss > 100 {
		t.Fatalf("uplink loss %.2f out of range", result.PacketLoss)
	}
}

// loopbackMTUWant is what MTU discovery over IPv4 loopback finds: the
// interface MTU, within the largest IP datagram, and on macOS/FreeBSD
// within the host's largest UDP datagram (net.inet.udp.maxdgram, 9216 by
// default, under the loopback's 16384), where discovery stops.
func loopbackMTUWant(ifaceMTU int) int {
	want := min(ifaceMTU, maxProbeMTU)
	if d := hostMaxUDPDatagram(); d > 0 {
		want = min(want, d+udpIPHeaderLen("127.0.0.1"))
	}
	return want
}

// MTU discovery against the loopback server with Don't-Fragment set: the
// path MTU equals the loopback interface MTU and no larger size succeeds.
func TestDiscoverMTUOnLoopback(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	ifaceMTU, err := c.getRouteAwareMTU("127.0.0.1")
	if err != nil {
		t.Skipf("no route information: %v", err)
	}
	var mtu int
	runWithTimeout(t, 60*time.Second, func() { mtu, err = c.DiscoverMTU() })
	if err != nil {
		t.Fatalf("DiscoverMTU: %v", err)
	}
	want := loopbackMTUWant(ifaceMTU)
	if mtu != want {
		t.Fatalf("path MTU %d, want the loopback MTU %d", mtu, want)
	}
}

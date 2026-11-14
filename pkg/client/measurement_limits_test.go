package client

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// A QoS burst against an unreachable server must fail.
func TestQoSBurstAgainstDeadServerFails(t *testing.T) {
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := dead.LocalAddr().(*net.UDPAddr).Port
	dead.Close()

	c := NewClient("127.0.0.1", 0, 0, port, 0, 53, "", false, false, false, false, true, nil)
	var runErr error
	runWithTimeout(t, 30*time.Second, func() {
		_, runErr = c.RunQoSTest(common.QoSTestParams{Mode: "default", Duration: 1, NumDSCPPackets: 1})
	})
	if runErr == nil {
		t.Fatal("QoS test against a dead server must return an error")
	}
	if !strings.Contains(runErr.Error(), "echoed") && !strings.Contains(runErr.Error(), "failed") {
		t.Fatalf("unexpected error text: %v", runErr)
	}
}

// startFlakyMTUServer starts a server that acknowledges MTU probes but drops the first probe it sees
// for every distinct size, so a discovery without retries would treat each
// size as too large.
func startFlakyMTUServer(t *testing.T) int {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		seen := make(map[int]bool)
		buf := make([]byte, 70000)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 8 || binary.BigEndian.Uint32(buf[4:8])&2 == 0 {
				continue
			}
			if !seen[n] {
				seen[n] = true
				continue
			}
			resp := make([]byte, 4)
			binary.BigEndian.PutUint32(resp, 1)
			_, _ = srv.WriteToUDP(resp, addr)
		}
	}()
	return srv.LocalAddr().(*net.UDPAddr).Port
}

// Retry MTU probe timeouts so a single lost datagram does not lower the
// discovered MTU.
func TestMTUDiscoveryRetriesLostProbes(t *testing.T) {
	port := startFlakyMTUServer(t)
	c := NewClient("127.0.0.1", 0, 0, port, 0, 53, "", false, false, false, false, true, nil)
	var mtu int
	var err error
	runWithTimeout(t, 90*time.Second, func() { mtu, err = c.DiscoverMTUWithHint(1400) })
	if err != nil {
		t.Fatalf("DiscoverMTU: %v", err)
	}
	ifaceMTU, rerr := c.getRouteAwareMTU("127.0.0.1")
	if rerr != nil {
		t.Skip(rerr)
	}
	want := loopbackMTUWant(ifaceMTU)
	if mtu != want {
		t.Fatalf("discovered %d, want %d: a dropped probe lowered the result", mtu, want)
	}
}

// The plain TCP path ignored PayloadSize; the Fast Open paths honoured it.
func TestTCPTestHonoursPayloadSize(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 1, Duration: 1})
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.RequestSize != 4096 {
		t.Fatalf("RequestSize = %d, want the requested 4096", result.RequestSize)
	}
}

func TestParallelIsBounded(t *testing.T) {
	c := NewClient("127.0.0.1", 1, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	req := common.ConfigToTestRequest("127.0.0.1", 1, 0, 0, 0, 53, "", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, Parallel: maxParallel + 1, Duration: 1})
	if _, err := c.runTCPTestSingleAddress(req, nil, nil); err == nil || !strings.Contains(err.Error(), "parallel") {
		t.Fatalf("oversized parallel accepted: %v", err)
	}
	if _, err := c.runTCPFastOpenTestSingleAddress(req, nil); err == nil || !strings.Contains(err.Error(), "parallel") {
		t.Fatalf("oversized parallel accepted by the Fast Open path: %v", err)
	}
}

// Both QUIC legs must carry latency statistics derived from raw per-message
// samples: the upload from client frames and the download from server
// frames.
func TestQUICBidirectionalLatencyBothDirections(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	const duration = 1
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: duration})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	if !measured(result.MeanLatency) || !measured(result.MedianLatency) || !measured(result.MinLatency) {
		t.Fatalf("latency statistics missing: %+v", result)
	}
	if result.BytesSent == 0 || result.MeanThroughput <= 0 {
		t.Fatalf("no throughput measured: %+v", result)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	down := result.Download
	if down.BytesReceived <= 0 || down.MeanThroughput <= 0 {
		t.Fatalf("download leg not measured: %+v", down)
	}
	if !measured(down.MeanLatency) || !measured(down.MedianLatency) || !measured(down.MinLatency) {
		t.Fatalf("download latency statistics missing: %+v", down)
	}
	if down.Duration < duration-0.2 || down.Duration > duration+0.6 {
		t.Fatalf("Download.Duration = %.2fs, want about %ds", down.Duration, duration)
	}
}

// The bufferbloat UDP load generator slept per packet and delivered a small
// fraction of the requested rate; it must keep up with the schedule.
func TestBufferbloatUDPLoadKeepsUp(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	const mbps = 20
	runWithTimeout(t, 40*time.Second, func() {
		result, err = c.RunBufferbloatTest(common.BufferbloatTestParams{Duration: 2, BaselineProbeHz: 10, LoadBandwidth: mbps, LoadPacketSize: 1200, ProtoTest: "tcp", ProtoLoad: "udp", Downlink: false})
	})
	if err != nil {
		t.Fatalf("RunBufferbloatTest: %v", err)
	}
	if result.LoadedThroughputUplinkMbps < mbps*0.6 {
		t.Fatalf("uplink load %.1f Mbps, want at least 60%% of the requested %d", result.LoadedThroughputUplinkMbps, mbps)
	}
	if result.LoadedThroughputUplinkMbps > mbps*1.5 {
		t.Fatalf("uplink load %.1f Mbps overshoots the requested %d", result.LoadedThroughputUplinkMbps, mbps)
	}
}

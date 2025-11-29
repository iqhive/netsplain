package client

import (
	"math"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

func TestBufferbloatTest(t *testing.T) {
	testServer := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := testServer.Start(); err != nil {
			t.Errorf("Server failed to start: %v", err)
		}
	}()

	time.Sleep(200 * time.Millisecond)
	defer func() {
		if err := testServer.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
		wg.Wait()
	}()

	tcpPort := testServer.GetTCPPort()
	tlsPort := testServer.GetTLSPort()
	udpPort := testServer.GetUDPPort()
	quicPort := testServer.GetQUICPort()

	if tcpPort == 0 || tlsPort == 0 || udpPort == 0 || quicPort == 0 {
		t.Fatal("Server failed to get valid port assignments")
	}

	client := NewClient("127.0.0.1", tcpPort, tlsPort, udpPort, quicPort, 53, "8.8.8.8", true, false, false, false, false, nil)

	tests := []struct {
		name      string
		params    common.BufferbloatTestParams
		wantError bool
	}{
		{
			name: "TCP Load with QUIC Latency Test",
			params: common.BufferbloatTestParams{
				Duration:        1,
				BaselineProbeHz: 10,
				LoadBandwidth:   5,
				LoadPacketSize:  800,
				ProtoTest:       "udp",
				ProtoLoad:       "tcp",
				EnablePCAP:      false,
				Downlink:        false,
				UseTLS:          false,
			},
			wantError: false,
		},
		{
			name: "TCP Load with TCP Latency Test",
			params: common.BufferbloatTestParams{
				Duration:        1,
				BaselineProbeHz: 10,
				LoadBandwidth:   5,
				LoadPacketSize:  800,
				ProtoTest:       "tcp",
				ProtoLoad:       "tcp",
				EnablePCAP:      false,
				Downlink:        false,
				UseTLS:          false,
			},
			wantError: false,
		},
		{
			name: "TCP Load with TCP TLS Latency Test",
			params: common.BufferbloatTestParams{
				Duration:        1,
				BaselineProbeHz: 10,
				LoadBandwidth:   5,
				LoadPacketSize:  800,
				ProtoTest:       "tcp",
				ProtoLoad:       "tcp",
				EnablePCAP:      false,
				Downlink:        false,
				UseTLS:          true,
			},
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := client.RunBufferbloatTest(tt.params)

			if tt.wantError {
				if err == nil {
					t.Errorf("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
				return
			}

			if result == nil {
				t.Error("Result is nil")
				return
			}

			if result.Type != common.BufferbloatTest {
				t.Errorf("Expected test type %s, got %s", common.BufferbloatTest, result.Type)
			}

			if result.Duration <= 0 {
				t.Errorf("Expected positive duration, got %f", result.Duration)
			}

			if result.BBProtocolLoad != tt.params.ProtoLoad {
				t.Errorf("Expected ProtoLoad %s, got %s", tt.params.ProtoLoad, result.BBProtocolLoad)
			}

			if result.BBProtocolTest != tt.params.ProtoTest {
				t.Errorf("Expected ProtoTest %s, got %s", tt.params.ProtoTest, result.BBProtocolTest)
			}

			switch {
			case runtime.GOOS == "windows":
				if result.BaselineLatencyMs < 0 {
					t.Errorf("Expected non-negative baseline latency on Windows, got %f", result.BaselineLatencyMs)
				}

			default:
				if result.BaselineLatencyMs <= 0 {
					t.Errorf("Expected positive baseline latency, got %f", result.BaselineLatencyMs)
				}
			}

			switch {
			case runtime.GOOS == "windows":
				if result.LoadedLatencyMs < 0 {
					t.Errorf("Expected non-negative loaded latency on Windows, got %f", result.LoadedLatencyMs)
				}

			default:
				if result.LoadedLatencyMs <= 0 {
					t.Errorf("Expected positive loaded latency, got %f", result.LoadedLatencyMs)
				}
			}

			expectedBufferbloat := result.LoadedLatencyMs - result.BaselineLatencyMs
			switch {
			case runtime.GOOS == "windows":
				if expectedBufferbloat < 0 {
					t.Errorf("Expected non-negative bufferbloat on Windows, got %f", expectedBufferbloat)
				}

			default:
				const tol = 1e-6
				if math.Abs(result.BufferbloatMs-expectedBufferbloat) > tol {
					t.Errorf("Expected bufferbloat %f, got %f", expectedBufferbloat, result.BufferbloatMs)
				}
			}

			if tt.params.ProtoLoad == "tcp" || tt.params.ProtoLoad == "quic" {
				if result.BytesSent <= 0 {
					t.Errorf("Expected positive bytes sent for %s load, got %d", tt.params.ProtoLoad, result.BytesSent)
				}

				if result.MeanThroughput <= 0 {
					t.Errorf("Expected positive throughput for %s load, got %f", tt.params.ProtoLoad, result.MeanThroughput)
				}
			}

			if tt.params.ProtoLoad == "tcp" {
				if result.BBThreadsUplink <= 0 {
					t.Errorf("Expected positive uplink threads for TCP load, got %d", result.BBThreadsUplink)
				}
			}

			t.Logf("Test %s completed successfully:", tt.name)
			t.Logf("  Duration: %.2fs", result.Duration)
			t.Logf("  Baseline Latency: %.2fms", result.BaselineLatencyMs)
			t.Logf("  Loaded Latency: %.2fms", result.LoadedLatencyMs)
			t.Logf("  Bufferbloat: %.2fms", result.BufferbloatMs)
			t.Logf("  Bytes Sent: %d", result.BytesSent)
			t.Logf("  Mean Throughput: %.2f Mbps", result.MeanThroughput)
			t.Logf("  Protocol Load: %s", result.BBProtocolLoad)
			t.Logf("  Protocol Test: %s", result.BBProtocolTest)
		})
	}

}

func TestBufferbloatTestWithProgress(t *testing.T) {
	testServer := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := testServer.Start(); err != nil {
			t.Errorf("Server failed to start: %v", err)
		}
	}()

	time.Sleep(100 * time.Millisecond)
	defer func() {
		if err := testServer.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
		wg.Wait()
	}()

	tcpPort := testServer.GetTCPPort()
	tlsPort := testServer.GetTLSPort()
	udpPort := testServer.GetUDPPort()
	quicPort := testServer.GetQUICPort()

	client := NewClient("127.0.0.1", tcpPort, tlsPort, udpPort, quicPort, 53, "8.8.8.8", true, false, false, false, false, nil)

	progressCallbacks := 0
	progressCallback := func(progress common.TestProgress) {
		progressCallbacks++
		if progress.TestType != common.BufferbloatTest {
			t.Errorf("Expected progress test type %s, got %s", common.BufferbloatTest, progress.TestType)
		}
		if progress.Progress < 0 || progress.Progress > 100 {
			t.Errorf("Progress should be between 0-100, got %f", progress.Progress)
		}
		t.Logf("Progress: %.1f%%, Elapsed: %.2fs, Rate: %.2f Mbps",
			progress.Progress, progress.ElapsedTime, progress.CurrentRate)
	}

	params := common.BufferbloatTestParams{
		Duration:        1,
		BaselineProbeHz: 10,
		LoadBandwidth:   5,
		LoadPacketSize:  800,
		ProtoTest:       "udp",
		ProtoLoad:       "tcp",
		EnablePCAP:      false,
		Downlink:        false,
		UseTLS:          false,
	}

	result, err := client.RunBufferbloatTestWithProgress(params, progressCallback)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if result == nil {
		t.Fatal("Result is nil")
	}

	if progressCallbacks == 0 {
		t.Error("Expected progress callbacks but got none")
	}

	t.Logf("Received %d progress callbacks", progressCallbacks)
}

func TestBufferbloatTestInvalidServer(t *testing.T) {
	client := NewClient("127.0.0.1", 9999, 9996, 9998, 9997, 53, "8.8.8.8", false, false, false, false, false, nil)

	params := common.BufferbloatTestParams{
		Duration:        1,
		BaselineProbeHz: 1,
		LoadBandwidth:   1,
		LoadPacketSize:  1200,
		ProtoTest:       "udp",
		ProtoLoad:       "tcp",
		EnablePCAP:      false,
		Downlink:        false,
		UseTLS:          false,
	}

	_, err := client.RunBufferbloatTest(params)
	if err == nil {
		t.Error("Expected error when connecting to invalid server, but got none")
	}

	t.Logf("Expected error received: %v", err)
}

func TestBufferbloatTestParameterValidation(t *testing.T) {
	testServer := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := testServer.Start(); err != nil {
			t.Errorf("Server failed to start: %v", err)
		}
	}()

	time.Sleep(100 * time.Millisecond)
	defer func() {
		if err := testServer.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
		wg.Wait()
	}()

	tcpPort := testServer.GetTCPPort()
	tlsPort := testServer.GetTLSPort()
	udpPort := testServer.GetUDPPort()
	quicPort := testServer.GetQUICPort()

	client := NewClient("127.0.0.1", tcpPort, tlsPort, udpPort, quicPort, 53, "8.8.8.8", false, false, false, false, false, nil)

	params := common.BufferbloatTestParams{}

	result, err := client.RunBufferbloatTest(params)
	if err != nil {
		t.Fatalf("Unexpected error with default parameters: %v", err)
	}

	if result == nil {
		t.Fatal("Result is nil")
	}

	if result.Duration < 1 {
		t.Errorf("Expected duration >= 1s with defaults, got %f", result.Duration)
	}
}
func TestBufferbloatDownlinkThroughput(t *testing.T) {
	testServer := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := testServer.Start(); err != nil {
			t.Errorf("Server failed to start: %v", err)
		}
	}()

	time.Sleep(150 * time.Millisecond)
	defer func() {
		if err := testServer.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
		wg.Wait()
	}()

	tcpPort := testServer.GetTCPPort()
	tlsPort := testServer.GetTLSPort()
	udpPort := testServer.GetUDPPort()
	quicPort := testServer.GetQUICPort()

	client := NewClient("127.0.0.1", tcpPort, tlsPort, udpPort, quicPort, 53, "8.8.8.8", true, false, false, false, false, nil)

	params := common.BufferbloatTestParams{
		Duration:        1,
		BaselineProbeHz: 5,
		LoadBandwidth:   10,
		LoadPacketSize:  800,
		ProtoTest:       "udp",
		ProtoLoad:       "tcp",
		EnablePCAP:      false,
		Uplink:          true,
		Downlink:        true,
		UseTLS:          false,
	}

	result, err := client.RunBufferbloatTest(params)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if result.LoadedThroughputDownlinkMbps <= 0 {
		t.Fatalf("Expected positive LoadedThroughputDownlinkMbps, got %.3f", result.LoadedThroughputDownlinkMbps)
	}
	if result.AvgThroughputDownlinkMbps <= 0 {
		t.Fatalf("Expected positive AvgThroughputDownlinkMbps, got %.3f", result.AvgThroughputDownlinkMbps)
	}
	if result.MaxThroughputDownlinkMbps <= 0 {
		t.Fatalf("Expected positive MaxThroughputDownlinkMbps, got %.3f", result.MaxThroughputDownlinkMbps)
	}
	if result.MaxThroughputDownlinkMbps < result.AvgThroughputDownlinkMbps-1e-6 {
		t.Fatalf("Expected MaxThroughputDownlinkMbps >= AvgThroughputDownlinkMbps (got max=%.3f avg=%.3f)",
			result.MaxThroughputDownlinkMbps, result.AvgThroughputDownlinkMbps)
	}
}

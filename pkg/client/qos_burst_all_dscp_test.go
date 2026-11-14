package client

import (
	"runtime"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// TestQoSBurstAllDSCPEndToEnd verifies that running the burst test with all 64
// DSCP values (512 packets total) against a local server completes without
// hanging, echoes all 512 packets, and matches all DSCP values.
func TestQoSBurstAllDSCPEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("skipping QoS burst DSCP verification on non-Linux")
	}

	testServer := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := testServer.Start(); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer func() { _ = testServer.Stop() }()

	c := NewClient("127.0.0.1", testServer.GetTCPPort(), testServer.GetTLSPort(), testServer.GetUDPPort(), testServer.GetQUICPort(), 0, "", false, false, false, false, false, nil)

	done := make(chan struct{})
	var result *common.TestResult
	var err error

	go func() {
		defer close(done)
		result, err = c.RunQoSTest(common.QoSTestParams{
			Mode:           "default",
			Duration:       2,
			NumDSCPPackets: 8,
			AllDSCP:        true,
		})
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("QoS all-DSCP burst test hung (timed out after 10s)")
	}

	if err != nil {
		t.Fatalf("RunQoSTest failed: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}

	burst, ok := result.QoSResults["burst"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected burst results in QoSResults: %v", result.QoSResults)
	}

	if packetsSent := burstInt(burst["packets_sent"]); packetsSent != 512 {
		t.Errorf("packets_sent = %d, want 512", packetsSent)
	}
	if packetsRecv := burstInt(burst["packets_received"]); packetsRecv != 512 {
		t.Errorf("packets_received = %d, want 512", packetsRecv)
	}
	allMatched, ok := burst["all_matched"].(bool)
	if !ok || !allMatched {
		t.Errorf("all_matched = %v (ok=%v), want true", allMatched, ok)
	}
}

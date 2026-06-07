package client

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// startDelayedBurstEcho starts a fake QoS server that echoes burst packets after
// `delay` (simulating a long RTT) and answers the control packet with a
// JSON result carrying a dscp_match report.
func startDelayedBurstEcho(t *testing.T, delay time.Duration) *net.UDPAddr {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 8 {
				continue
			}
			flags := binary.BigEndian.Uint32(buf[4:8])
			pkt := append([]byte(nil), buf[:n]...)
			switch {
			case flags&common.FlagQoSBurst != 0:
				go func() {
					time.Sleep(delay)
					_, _ = srv.WriteToUDP(pkt, addr)
				}()
			case flags&1 != 0:

				res := common.TestResult{Type: common.QoSTest, QoSResults: map[string]interface{}{
					"dscp_match": []common.DSCPMatchStat{{DSCP: 46, Sent: 2, Received: 2, Matched: 2}},
				}}
				b, _ := json.Marshal(res)

				go func() {
					time.Sleep(delay / 2)
					_, _ = srv.WriteToUDP(b, addr)
				}()
			}
		}
	}()
	return srv.LocalAddr().(*net.UDPAddr)
}

// QoS burst reply waits must allow high RTTs and distinguish late echoes
// from the server's dscp_match result.
func TestQoSBurstToleratesSlowPath(t *testing.T) {
	addr := startDelayedBurstEcho(t, 400*time.Millisecond)
	c := NewClient("127.0.0.1", 0, 0, addr.Port, 0, 53, "", false, false, false, false, true, nil)
	req := common.ConfigToTestRequest("127.0.0.1", 0, 0, addr.Port, 0, 53, "", false, false, false, false, true, nil)
	req.NumDSCPPackets = 2

	done := make(chan struct{})
	var out map[string]interface{}
	var err error
	go func() {
		defer close(done)
		out, err = c.runQoSBurst(req, []int{46})
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("burst run hung")
	}
	if err != nil {
		t.Fatalf("runQoSBurst: %v", err)
	}
	if got := burstInt(out["packets_received"]); got != 2 {
		t.Fatalf("packets_received = %d, want 2 (echoes delayed by 400 ms were dropped)", got)
	}
	stats, ok := out["dscp_match"].([]common.DSCPMatchStat)
	if !ok || len(stats) != 1 || stats[0].DSCP != 46 {
		t.Fatalf("server dscp_match lost: %v", out["dscp_match"])
	}
	if allMatched, _ := out["all_matched"].(bool); !allMatched {
		t.Fatalf("all_matched = %v", out["all_matched"])
	}
}

// Request counts from the API sized channels and goroutine batches without
// any bound.
func TestValidateQueryCounts(t *testing.T) {
	if err := validateQueryCounts(10, 1, 5); err != nil {
		t.Fatalf("valid counts rejected: %v", err)
	}
	for _, tc := range [][3]int{{maxQueryCount + 1, 1, 1}, {-1, 0, 1}, {10, maxQueryCount + 1, 1}, {10, 1, maxParallel + 1}, {10, 1, -1}} {
		if err := validateQueryCounts(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("counts %v accepted", tc)
		}
	}
	c := NewClient("", 0, 0, 0, 0, 53, "127.0.0.1", false, false, false, false, true, nil)
	if _, err := c.RunDNSTest(common.DNSTestParams{Queries: maxQueryCount + 1, Serial: 1, Parallel: 1, RecordType: "A", RecordName: "example.test."}); err == nil {
		t.Error("oversized DNS query count must be rejected before allocating")
	}
	if _, err := c.RunHTTPTest(common.HTTPTestParams{Queries: 1, Serial: 0, Parallel: maxParallel + 1, URL: "http://127.0.0.1:1/"}); err == nil {
		t.Error("oversized HTTP parallelism must be rejected before allocating")
	}
}

// Retransmission statistics gathered per connection must survive the
// parallel-connection aggregation.
func TestTCPResultCarriesRetransmitMethod(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 1024, Parallel: 2, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	if result.TCPRetransmitMethod == "" {
		t.Fatal("TCPRetransmitMethod empty: per-connection retransmission stats were dropped by the aggregation")
	}
}

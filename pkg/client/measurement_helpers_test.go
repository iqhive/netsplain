package client

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// simulatedPath returns a probe that succeeds exactly for MTUs up to pathMTU
// and records how many probes were made.
func simulatedPath(pathMTU int, count *int) mtuProbe {
	return func(mtu int) (bool, error) {
		*count++
		return mtu <= pathMTU, nil
	}
}

// MTU discovery must find the largest passing size even when the final
// probe fails, using unfragmented probes.
func TestSearchPathMTUFindsEveryPathMTU(t *testing.T) {
	for pathMTU := 576; pathMTU <= 1500; pathMTU++ {
		var probes int
		got, err := searchPathMTU(simulatedPath(pathMTU, &probes), 576, 1500, 1500)
		if err != nil {
			t.Fatalf("path MTU %d: unexpected error: %v", pathMTU, err)
		}
		if got != pathMTU {
			t.Fatalf("path MTU %d: search returned %d", pathMTU, got)
		}
		if probes > 12 {
			t.Fatalf("path MTU %d: %d probes, want a logarithmic search", pathMTU, probes)
		}
	}
}

func TestSearchPathMTUHintAndBounds(t *testing.T) {
	t.Run("hint above interface MTU is clamped", func(t *testing.T) {
		var probes int
		got, err := searchPathMTU(simulatedPath(1500, &probes), 576, 9000, 1500)
		if err != nil || got != 1500 {
			t.Fatalf("got %d, %v; want 1500", got, err)
		}
	})
	t.Run("hint below the path MTU still finds the maximum", func(t *testing.T) {
		var probes int
		got, err := searchPathMTU(simulatedPath(1472, &probes), 576, 1400, 1500)
		if err != nil || got != 1472 {
			t.Fatalf("got %d, %v; want 1472", got, err)
		}
	})
	t.Run("nothing works", func(t *testing.T) {
		var probes int
		if _, err := searchPathMTU(simulatedPath(500, &probes), 576, 1500, 1500); err == nil {
			t.Fatal("expected an error when no MTU in range works")
		}
	})
	t.Run("missing Don't-Fragment support aborts immediately", func(t *testing.T) {
		probes := 0
		probe := func(mtu int) (bool, error) {
			probes++
			return false, fmt.Errorf("probe: %w", errDontFragmentUnsupported)
		}
		_, err := searchPathMTU(probe, 576, 1500, 1500)
		if !errors.Is(err, errDontFragmentUnsupported) {
			t.Fatalf("err = %v, want errDontFragmentUnsupported", err)
		}
		if probes != 1 {
			t.Fatalf("probes = %d, want 1 (abort on the first unsupported error)", probes)
		}
	})
	t.Run("jumbo interface", func(t *testing.T) {
		var probes int
		got, err := searchPathMTU(simulatedPath(8000, &probes), 576, 9000, 9000)
		if err != nil || got != 8000 {
			t.Fatalf("got %d, %v; want 8000", got, err)
		}
	})
}

// IPv6 MTU probing includes its 40-byte IP header.
func TestMTUProbePayloadSize(t *testing.T) {
	if got := mtuProbePayloadSize(1500, "udp4"); got != 1472 {
		t.Errorf("udp4: got %d, want 1472", got)
	}
	if got := mtuProbePayloadSize(1500, "udp6"); got != 1452 {
		t.Errorf("udp6: got %d, want 1452", got)
	}
}

// UDP and QoS endpoint formatting must bracket IPv6 literals.
func TestUDPAddressHelpers(t *testing.T) {
	cases := []struct {
		host    string
		network string
		addr    string
	}{
		{"127.0.0.1", "udp4", "127.0.0.1:5201"},
		{"::1", "udp6", "[::1]:5201"},
		{"[::1]", "udp6", "[::1]:5201"},
		{"2001:db8::1", "udp6", "[2001:db8::1]:5201"},
		{"example.com", "udp4", "example.com:5201"},
	}
	for _, tc := range cases {
		if got := udpNetworkFor(tc.host); got != tc.network {
			t.Errorf("udpNetworkFor(%q) = %q, want %q", tc.host, got, tc.network)
		}
		if got := joinHostPort(tc.host, 5201); got != tc.addr {
			t.Errorf("joinHostPort(%q) = %q, want %q", tc.host, got, tc.addr)
		}
		if _, err := net.ResolveUDPAddr(tc.network, joinHostPort(tc.host, 5201)); err != nil && tc.host != "example.com" {
			t.Errorf("ResolveUDPAddr(%q): %v", tc.host, err)
		}
	}
}

// Zero and negative monitoring intervals must not reach time.NewTicker.
func TestEffectiveMonitoringInterval(t *testing.T) {
	for _, v := range []int{0, -3} {
		if got := effectiveMonitoringInterval(&common.TestRequest{MonitoringInterval: v}); got != time.Second {
			t.Errorf("interval %d -> %v, want 1s", v, got)
		}
	}
	if got := effectiveMonitoringInterval(&common.TestRequest{MonitoringInterval: 2}); got != 2*time.Second {
		t.Errorf("interval 2 -> %v, want 2s", got)
	}
}

func TestFastOpenPayloadSizeDefaults(t *testing.T) {
	for size, want := range map[common.TestSize]int{common.SmallTest: defaultSmallPayload, common.MediumTest: defaultMediumPayload, common.LargeTest: defaultLargePayload} {
		got, err := fastOpenPayloadSize(&common.TestRequest{Size: size})
		if err != nil || got != want {
			t.Errorf("size %s: got %d, %v; want %d", size, got, err, want)
		}
	}
	if got, _ := fastOpenPayloadSize(&common.TestRequest{Size: common.LargeTest, PayloadSize: 777}); got != 777 {
		t.Errorf("explicit payload size not honoured: %d", got)
	}
	if _, err := fastOpenPayloadSize(&common.TestRequest{Size: "bogus"}); err == nil {
		t.Error("invalid size must be rejected")
	}
}

// DNS/HTTP jitter must use consecutive observations in request order,
// independently of the sorted latency distribution.
func TestApplyLatencyStatisticsJitterUsesObservationOrder(t *testing.T) {
	var r common.TestResult

	applyLatencyStatistics(&r, []float64{10, 50, 10, 50, 10, 50})
	if r.MinLatency != 10 || r.MaxLatency != 50 || r.MeanLatency != 30 || r.MedianLatency != 30 {
		t.Fatalf("latency stats wrong: %+v", r)
	}
	if r.MeanJitter != 40 || r.MinJitter != 40 || r.MaxJitter != 40 || r.JitterP95 != 40 || r.JitterP99 != 40 {
		t.Fatalf("jitter must be 40 ms for alternating samples, got min %v mean %v max %v p95 %v p99 %v", r.MinJitter, r.MeanJitter, r.MaxJitter, r.JitterP95, r.JitterP99)
	}
}

func TestMedianIntervalThroughput(t *testing.T) {
	ints := []common.IntervalMetric{{Throughput: 5}, {Throughput: 1}, {Throughput: 0}, {Throughput: 3}}
	if got := medianIntervalThroughput(ints); got != 3 {
		t.Fatalf("median = %v, want 3 (zero samples excluded)", got)
	}
	if got := medianIntervalThroughput(nil); got != 0 {
		t.Fatalf("median of nothing = %v", got)
	}
}

// startEchoServer starts a server that answers newline-delimited JSON probes like the server's echo
// handler; delayFor selects which probe (1-based) is answered late.
func startEchoServer(t *testing.T, delayFor int, delay time.Duration) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)

		if _, err := r.ReadBytes('\n'); err != nil {
			return
		}
		_, _ = conn.Write([]byte("{\"status\":\"ready\"}\n"))
		n := 0
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				return
			}
			n++
			var p struct {
				Timestamp int64 `json:"timestamp"`
			}
			_ = json.Unmarshal(line, &p)
			resp, _ := json.Marshal(struct {
				Received  int64 `json:"received"`
				Timestamp int64 `json:"timestamp"`
			}{time.Now().UnixNano(), p.Timestamp})
			if n == delayFor {
				go func(b []byte) {
					time.Sleep(delay)
					_, _ = conn.Write(append(b, '\n'))
				}(resp)
				continue
			}
			_, _ = conn.Write(append(resp, '\n'))
		}
	}()
	return ln.Addr()
}

// Latency probes must have a read deadline and must not attribute a late
// echo to the next probe.
func TestProbeChannelTimeoutAndStaleEcho(t *testing.T) {
	addr := startEchoServer(t, 2, probeTimeout+500*time.Millisecond)
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pc := newProbeChannel(conn, conn)
	if err := pc.handshake(map[string]string{"type": "tcp"}); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	rtt, ok, err := pc.probe()
	if err != nil || !ok || !measured(rtt) || rtt > 1000 {
		t.Fatalf("probe 1: rtt=%v ok=%v err=%v", rtt, ok, err)
	}

	start := time.Now()
	_, ok, err = pc.probe()
	if err != nil {
		t.Fatalf("probe 2 returned transport error: %v", err)
	}
	if ok {
		t.Fatal("probe 2 must time out (its echo is delayed past probeTimeout)")
	}
	if waited := time.Since(start); waited < probeTimeout-100*time.Millisecond || waited > probeTimeout+time.Second {
		t.Fatalf("probe 2 waited %v, want about %v", waited, probeTimeout)
	}

	time.Sleep(700 * time.Millisecond)
	rtt, ok, err = pc.probe()
	if err != nil || !ok {
		t.Fatalf("probe 3: ok=%v err=%v", ok, err)
	}
	if rtt > 1000 {
		t.Fatalf("probe 3 rtt %.1fms: the stale echo of probe 2 was matched to probe 3", rtt)
	}
}

func TestProbeChannelHandshakeRejectsNotReady(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadBytes('\n')
		_, _ = conn.Write([]byte("{\"status\":\"busy\"}\n"))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pc := newProbeChannel(conn, conn)
	if err := pc.handshake(map[string]string{"type": "tcp"}); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("handshake error = %v, want a not-ready error naming the status", err)
	}
}

// A dropped result datagram must be retried instead of failing the test.
func TestExchangeUDPControlRetries(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	received := make(chan int, 4)
	go func() {
		buf := make([]byte, 64)
		attempts := 0
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			attempts++
			received <- n
			if attempts == 1 {
				continue
			}
			resp, _ := json.Marshal(common.TestResult{PacketsReceived: 42})
			_, _ = srv.WriteToUDP(resp, addr)
		}
	}()
	conn, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var result common.TestResult
	start := time.Now()
	if err := exchangeUDPControl(conn, make([]byte, 12), &result); err != nil {
		t.Fatalf("exchange failed after a single dropped datagram: %v", err)
	}
	if result.PacketsReceived != 42 {
		t.Fatalf("PacketsReceived = %d, want 42", result.PacketsReceived)
	}
	if len(received) != 2 {
		t.Fatalf("server saw %d control packets, want 2 (one retry)", len(received))
	}
	if time.Since(start) > 2*udpControlTimeout+time.Second {
		t.Fatalf("exchange took %v", time.Since(start))
	}
}

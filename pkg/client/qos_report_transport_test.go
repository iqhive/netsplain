package client

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// strayThenResultServer answers control packets like the real server, but
// emits a configurable number of stale burst echoes before each result. It
// records how many control packets it saw.
func strayThenResultServer(t *testing.T, straysPerAttempt int) (*net.UDPConn, chan int, chan struct{}) {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	seenControl := make(chan int, 16)
	done := make(chan struct{})

	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		controlPackets := 0
		for {
			_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				select {
				case seenControl <- controlPackets:
				default:
				}
				return
			}
			if n < 8 {
				continue
			}
			controlPackets++

			for i := 0; i < straysPerAttempt; i++ {
				echo := make([]byte, 24)
				binary.BigEndian.PutUint32(echo[4:8], common.FlagQoSBurst)
				_, _ = srv.WriteToUDP(echo, addr)
			}
			resp, _ := json.Marshal(common.TestResult{PacketsReceived: 7})
			_, _ = srv.WriteToUDP(resp, addr)
		}
	}()

	t.Cleanup(func() { _ = srv.Close() })
	return srv, seenControl, done
}

// TestExchangeUDPControlSendsOncePerAttemptWhileDrainingStrayEchoes requires
// stray echoes to be drained within the attempt, with exactly one control
// packet sent per attempt.
func TestExchangeUDPControlSendsOncePerAttemptWhileDrainingStrayEchoes(t *testing.T) {
	srv, seenControl, _ := strayThenResultServer(t, 5)

	conn, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	var result common.TestResult
	if err := exchangeUDPControl(conn, make([]byte, 12), &result); err != nil {
		t.Fatalf("exchangeUDPControl with stray echoes: %v", err)
	}
	if result.PacketsReceived != 7 {
		t.Errorf("PacketsReceived = %d, want 7", result.PacketsReceived)
	}

	got := <-seenControl
	if got != 1 {
		t.Errorf("server saw %d control packets, want exactly 1 (strays must be drained, not re-sent)", got)
	}
}

// TestExchangeUDPControlStillRetriesLostControlPacket verifies retries
// when a control packet is lost, independently of stray-reply draining.
func TestExchangeUDPControlStillRetriesLostControlPacket(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()

	received := make(chan struct{}, 4)
	go func() {
		buf := make([]byte, 2048)
		attempts := 0
		for {
			_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 8 {
				continue
			}
			attempts++
			received <- struct{}{}
			if attempts == 1 {
				continue
			}
			resp, _ := json.Marshal(common.TestResult{PacketsReceived: 42})
			_, _ = srv.WriteToUDP(resp, addr)
		}
	}()

	conn, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	var result common.TestResult
	if err := exchangeUDPControl(conn, make([]byte, 12), &result); err != nil {
		t.Fatalf("exchange must retry a lost control packet: %v", err)
	}
	if result.PacketsReceived != 42 {
		t.Errorf("PacketsReceived = %d, want 42", result.PacketsReceived)
	}
}

// TestExchangeUDPControlBoundedAttemptsOnOnlyStrays proves the drain cannot
// become an unbounded loop: a server that answers every control packet with
// nothing but strays must still terminate, and must not be flooded.
func TestExchangeUDPControlBoundedAttemptsOnOnlyStrays(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()

	controlPackets := make(chan int, 4)
	go func() {
		buf := make([]byte, 2048)
		count := 0
		for {
			_ = srv.SetReadDeadline(time.Now().Add(4 * time.Second))
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				select {
				case controlPackets <- count:
				default:
				}
				return
			}
			if n < 8 {
				continue
			}
			count++

			echo := make([]byte, 24)
			binary.BigEndian.PutUint32(echo[4:8], common.FlagQoSBurst)
			_, _ = srv.WriteToUDP(echo, addr)
		}
	}()

	conn, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	var result common.TestResult
	err = exchangeUDPControl(conn, make([]byte, 12), &result)
	if err == nil {
		t.Fatal("exchange should fail when no valid result ever arrives")
	}

	if elapsed := time.Since(start); elapsed > time.Duration(udpControlAttempts)*udpControlTimeout+2*time.Second {
		t.Errorf("exchange took %v, want it bounded by %d attempts x %v",
			elapsed, udpControlAttempts, udpControlTimeout)
	}

	select {
	case count := <-controlPackets:
		if count > udpControlAttempts {
			t.Errorf("server saw %d control packets, want at most %d", count, udpControlAttempts)
		}
	case <-time.After(3 * time.Second):
		t.Error("server did not report its control-packet count")
	}
}

// burstServerWithResult answers a burst session: it echoes every burst packet
// and, when the control packet arrives, replies with the supplied QoS payload.
// payload == nil means the server sends a result with no QoSResults at all;
// payload == "noanswer" means it never replies.
func burstServerWithResult(t *testing.T, payload map[string]interface{}, answer bool) *net.UDPConn {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			_ = srv.SetReadDeadline(time.Now().Add(15 * time.Second))
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 8 {
				continue
			}
			flags := binary.BigEndian.Uint32(buf[4:8])
			if flags&1 != 0 {
				if !answer {
					continue
				}
				res := common.TestResult{}
				if payload != nil {
					res.QoSResults = payload
				}
				resp, _ := json.Marshal(res)
				_, _ = srv.WriteToUDP(resp, addr)
				continue
			}
			_, _ = srv.WriteToUDP(buf[:n], addr)
		}
	}()
	return srv
}

// TestRunQoSBurstPublishesServerReportState checks that missing replies,
// replies without per-DSCP data, and complete reports have distinct states.
func TestRunQoSBurstPublishesServerReportState(t *testing.T) {
	match := map[string]interface{}{
		"dscp_match": []common.DSCPMatchCompactRow{{46, 1, 0, 0}},
	}
	noMatch := map[string]interface{}{
		"ordering_server": map[string]int{"total": 1},
	}

	cases := []struct {
		name    string
		payload map[string]interface{}
		answer  bool
		want    string
	}{
		{name: "reply with match data is ok", payload: match, answer: true, want: common.ServerReportOK},
		{name: "reply without match data is missing_match", payload: noMatch, answer: true, want: common.ServerReportMissingMatch},
		{name: "reply with no QoS payload is missing_match", payload: nil, answer: true, want: common.ServerReportMissingMatch},
		{name: "no reply at all is unavailable", payload: match, answer: false, want: common.ServerReportUnavailable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := burstServerWithResult(t, tc.payload, tc.answer)

			c := &Client{}
			out, err := c.runQoSBurst(&common.TestRequest{
				ServerAddr:     "127.0.0.1",
				ServerUDPPort:  srv.LocalAddr().(*net.UDPAddr).Port,
				NumDSCPPackets: 1,
			}, []int{46})
			if err != nil {
				t.Fatalf("runQoSBurst: %v", err)
			}

			got, ok := out["server_report"]
			if !ok {
				t.Fatal("burst result carries no server_report key; the display cannot distinguish the cases")
			}
			if got != tc.want {
				t.Errorf("server_report = %v, want %q", got, tc.want)
			}

			switch {
			case tc.want == common.ServerReportOK:
				if _, has := out["dscp_match"]; !has {
					t.Error("ok state must publish dscp_match")
				}
				if _, has := out["all_matched"]; !has {
					t.Error("ok state must publish all_matched")
				}

			default:
				if _, has := out["dscp_match"]; has {
					t.Error("non-ok state must not publish dscp_match")
				}
			}
		})
	}
}

// TestRunQoSBurstDecodesCompactServerRows checks decoding of compact
// [dscp, matched, remarked, unknown] rows into DSCPMatchStat values,
// with Sent populated from the client's actual send counts.
func TestRunQoSBurstDecodesCompactServerRows(t *testing.T) {
	// Three values: one fully matched, one with an unknown outcome, and one
	// the server never saw at all.
	const unknownDSCP = 8
	rows := []common.DSCPMatchCompactRow{
		{46, 1, 0, 0},
		{unknownDSCP, 0, 0, 1},
	}
	srv := burstServerWithResult(t, map[string]interface{}{
		"dscp_match": rows,
	}, true)

	c := &Client{}
	out, err := c.runQoSBurst(&common.TestRequest{
		ServerAddr:     "127.0.0.1",
		ServerUDPPort:  srv.LocalAddr().(*net.UDPAddr).Port,
		NumDSCPPackets: 1,
	}, []int{46, unknownDSCP, 56})
	if err != nil {
		t.Fatalf("runQoSBurst: %v", err)
	}

	raw, ok := out["dscp_match"]
	if !ok {
		t.Fatalf("client did not republish dscp_match from the compact rows: %v", out)
	}
	stats, ok := raw.([]common.DSCPMatchStat)
	if !ok {
		t.Fatalf("dscp_match is %T, want []common.DSCPMatchStat for the display and export", raw)
	}
	if len(stats) != len(rows) {
		t.Fatalf("decoded %d stats, want %d", len(stats), len(rows))
	}

	byDSCP := make(map[int]common.DSCPMatchStat, len(stats))
	for _, st := range stats {
		byDSCP[st.DSCP] = st
	}

	matched := byDSCP[46]
	if matched.Matched != 1 {
		t.Errorf("DSCP 46 Matched = %d, want 1", matched.Matched)
	}
	if matched.Sent != 1 {
		t.Errorf("DSCP 46 Sent = %d, want 1 (the client's true send count)", matched.Sent)
	}
	if matched.Received != matched.Matched+matched.Remarked {
		t.Errorf("DSCP 46 Received = %d, want matched+remarked = %d", matched.Received, matched.Matched+matched.Remarked)
	}

	unk := byDSCP[unknownDSCP]
	if unk.Unknown != 1 {
		t.Errorf("DSCP %d Unknown = %d, want 1 (carried through the compact form)", unknownDSCP, unk.Unknown)
	}
	if unk.Sent != 1 {
		t.Errorf("DSCP %d Sent = %d, want 1", unknownDSCP, unk.Sent)
	}

	if out["all_matched"] != false {
		t.Errorf("all_matched = %v, want false (a sent value has no server row)", out["all_matched"])
	}
	if out["server_report"] != common.ServerReportOK {
		t.Errorf("server_report = %v, want ok (rows were decoded)", out["server_report"])
	}
}

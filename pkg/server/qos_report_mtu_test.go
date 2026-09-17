package server

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// TestServerBurstReplyIsCompactAndFitsOneDatagram requires compact
// [dscp, matched, remarked, unknown] rows in the server reply, within the
// unfragmented UDP datagram budget.
func TestServerBurstReplyIsCompactAndFitsOneDatagram(t *testing.T) {
	const budget = 1200

	for _, tc := range []struct {
		name   string
		dscps  []int
		budget int
	}{
		{name: "all 64 DSCP values fit the budget", dscps: common.AllDSCPValues, budget: budget},
		{name: "standard 21 PHB values fit the budget", dscps: common.StandardPHBDSCPValues, budget: budget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := runBurstSessionForResult(t, tc.dscps)

			raw, ok := result.QoSResults["dscp_match"]
			if !ok {
				t.Fatalf("expected dscp_match in QoSResults, got %v", result.QoSResults)
			}

			rows, ok := raw.([]common.DSCPMatchCompactRow)
			if !ok {
				encoded, _ := json.Marshal(raw)
				if err := json.Unmarshal(encoded, &rows); err != nil {
					t.Fatalf("dscp_match is not a compact row slice: %T (%v)", raw, raw)
				}
			}
			if len(rows) != len(tc.dscps) {
				t.Fatalf("dscp_match has %d rows, want %d", len(rows), len(tc.dscps))
			}

			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatalf("marshal result: %v", err)
			}
			if len(encoded) > tc.budget {
				t.Errorf("burst reply is %d bytes, want <= %d (fragments and is dropped on a real network)",
					len(encoded), tc.budget)
			}
		})
	}
}

// TestServerBurstReplyCompactRowsPreserveMatchFacts proves the compact form is
// lossless for the fields the client needs: the DSCP value and the
// matched/remarked/unknown outcome of the wire comparison.
func TestServerBurstReplyCompactRowsPreserveMatchFacts(t *testing.T) {
	dscps := []int{0, 8, 46}
	result := runBurstSessionForResult(t, dscps)

	raw, ok := result.QoSResults["dscp_match"]
	if !ok {
		t.Fatalf("expected dscp_match, got %v", result.QoSResults)
	}
	rows, ok := raw.([]common.DSCPMatchCompactRow)
	if !ok {
		encoded, _ := json.Marshal(raw)
		if err := json.Unmarshal(encoded, &rows); err != nil {
			t.Fatalf("dscp_match is not compact rows: %T", raw)
		}
	}

	stats := common.DecodeDSCPMatch(rows)
	if len(stats) != len(dscps) {
		t.Fatalf("decoded %d stats, want %d", len(stats), len(dscps))
	}
	for i, st := range stats {
		if st.DSCP != dscps[i] {
			t.Errorf("stat %d DSCP = %d, want %d (rows must be sorted ascending)", i, st.DSCP, dscps[i])
		}

		if st.Matched+st.Remarked+st.Unknown == 0 {
			t.Errorf("DSCP %d recorded no outcome at all (matched/remarked/unknown all zero)", st.DSCP)
		}
		if st.Remarked != 0 {
			t.Errorf("DSCP %d Remarked = %d, want 0 on loopback", st.DSCP, st.Remarked)
		}
		if st.Received != st.Matched+st.Remarked {
			t.Errorf("DSCP %d Received = %d, want matched+remarked = %d", st.DSCP, st.Received, st.Matched+st.Remarked)
		}
	}
}

// TestServerNonBurstReplyUnchanged guards the non-QoS paths: a plain UDP test
// must not gain a dscp_match key or change shape.
func TestServerNonBurstReplyUnchanged(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()

	s := &Server{udpConn: srv}
	go s.handleUDPPackets(srv, context.Background())
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	conn, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	data := make([]byte, 16)
	putU32(data[0:4], 1)
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write data: %v", err)
	}

	control := make([]byte, common.UDPControlPacketLen)
	putU32(control[0:4], 1)
	putU32(control[4:8], 1)
	putU32(control[8:12], 1)
	putU32(control[12:16], 0xFFFFFFFF)
	if _, err := conn.Write(control); err != nil {
		t.Fatalf("write control: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	var result common.TestResult
	if err := json.Unmarshal(buf[:n], &result); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if _, has := result.QoSResults["dscp_match"]; has {
		t.Error("a non-burst UDP test must not report dscp_match")
	}
	if result.Type != common.UDPTest {
		t.Errorf("result type = %q, want %q", result.Type, common.UDPTest)
	}
}

// runBurstSessionForResult drives a real burst session against the server's UDP
// handler and returns the decoded control reply, so the assertions run against
// the actual marshaled payload the client receives.
func runBurstSessionForResult(t *testing.T, dscpValues []int) common.TestResult {
	t.Helper()

	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()

	s := &Server{udpConn: srv}
	s.running = true
	go s.handleUDPPackets(srv, context.Background())
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	conn, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()

	header := make([]byte, 24)
	const bursts = 2
	for b := 0; b < bursts; b++ {
		for i, dv := range dscpValues {
			putU32(header[0:4], uint32(i))
			putU32(header[4:8], common.FlagQoSBurst)
			putU32(header[8:12], uint32(b))
			putU32(header[12:16], uint32(dv))
			header[16], header[17], header[18], header[19] = 0, 0, 0, byte(i)
			if _, err := conn.Write(header); err != nil {
				t.Fatalf("write burst packet: %v", err)
			}
		}
	}

	control := make([]byte, common.UDPControlPacketLen)
	putU32(control[0:4], uint32(bursts*len(dscpValues)))
	putU32(control[4:8], 1)
	putU32(control[8:12], uint32(bursts*len(dscpValues)))
	putU32(control[12:16], 0)

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := conn.Write(control); err != nil {
			t.Fatalf("write control: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
		buf := make([]byte, 65536)
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		var result common.TestResult
		if err := json.Unmarshal(buf[:n], &result); err != nil {
			continue
		}
		if result.QoSResults == nil {
			continue
		}
		return result
	}
	t.Fatal("server never returned a burst result")
	return common.TestResult{}
}

// putU32 writes a big-endian uint32 without importing encoding/binary at the
// call sites above.
func putU32(b []byte, v uint32) {
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

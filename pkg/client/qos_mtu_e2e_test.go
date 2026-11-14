//go:build !windows

package client

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

const mtuLimitedUDPPayload = 1472

type mtuLimitedUDPProxy struct {
	conn    *net.UDPConn
	server  *net.UDPAddr
	client  *net.UDPAddr
	dropped chan int
	done    chan struct{}
	closeMu sync.Once
}

func startMTULimitedUDPProxy(t *testing.T, serverPort int) *mtuLimitedUDPProxy {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatalf("listen for MTU-limited proxy: %v", err)
	}
	p := &mtuLimitedUDPProxy{
		conn:    conn,
		server:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort},
		dropped: make(chan int, 16),
		done:    make(chan struct{}),
	}
	t.Cleanup(func() { p.close() })
	go p.forward()
	return p
}

func (p *mtuLimitedUDPProxy) address() *net.UDPAddr {
	return p.conn.LocalAddr().(*net.UDPAddr)
}

func (p *mtuLimitedUDPProxy) close() {
	p.closeMu.Do(func() {
		close(p.done)
		_ = p.conn.Close()
	})
}

func (p *mtuLimitedUDPProxy) forward() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-p.done:
				return
			default:
			}
			return
		}
		if n > mtuLimitedUDPPayload {
			select {
			case p.dropped <- n:
			default:
			}
			continue
		}

		target := p.server
		switch {
		case addr.IP.Equal(p.server.IP) && addr.Port == p.server.Port:
			if p.client == nil {
				continue
			}
			target = p.client

		default:
			p.client = &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
		}
		if err := p.setDSCP(buf[:n]); err != nil {
			return
		}
		if _, err := p.conn.WriteToUDP(buf[:n], target); err != nil {
			return
		}
	}
}

func (p *mtuLimitedUDPProxy) setDSCP(payload []byte) error {
	dscp := 0
	if len(payload) >= 16 && binary.BigEndian.Uint32(payload[4:8]) == common.FlagQoSBurst {
		dscp = int(binary.BigEndian.Uint32(payload[12:16]))
	}
	raw, err := p.conn.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscp<<2)
	}); err != nil {
		return err
	}
	return setErr
}

func (p *mtuLimitedUDPProxy) sendAndWait(t *testing.T, payload []byte) {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, p.address())
	if err != nil {
		t.Fatalf("connect to MTU-limited proxy: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("send proxy probe: %v", err)
	}
}

func runQoSBurstThroughMTUProxy(t *testing.T, dscpValues []int, packets int) (map[string]interface{}, *mtuLimitedUDPProxy) {
	t.Helper()
	server, c := startLocalServer(t, "127.0.0.1", false)
	proxy := startMTULimitedUDPProxy(t, server.GetUDPPort())
	req := &common.TestRequest{
		ServerAddr:     "127.0.0.1",
		ServerUDPPort:  proxy.address().Port,
		NumDSCPPackets: packets,
	}
	var out map[string]interface{}
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		out, err = c.runQoSBurst(req, dscpValues)
	})
	if err != nil {
		t.Fatalf("runQoSBurst: %v", err)
	}
	return out, proxy
}

func captureQoSDisplay(t *testing.T, result common.TestResult) string {
	t.Helper()
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	// Drained while the display writes: a Windows pipe buffers only a few
	// KB, so reading afterwards would block the display forever.
	var output bytes.Buffer
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(&output, reader)
		copied <- err
	}()
	os.Stdout = writer
	common.DisplayQoSResults([]common.TestResult{result})
	os.Stdout = original
	if err := writer.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	if err := <-copied; err != nil {
		t.Fatalf("read captured QoS display: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close captured stdout: %v", err)
	}
	return output.String()
}

func qosDisplayRow(output, metric string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, metric) {
			return line
		}
	}
	return ""
}

// TestQoSBurstReportSurvivesAnMTULimitedTransport verifies that a standard PHB
// burst report survives a transport that drops oversized UDP payloads.
func TestQoSBurstReportSurvivesAnMTULimitedTransport(t *testing.T) {
	out, _ := runQoSBurstThroughMTUProxy(t, common.StandardPHBDSCPValues, 2)

	stats, ok := out["dscp_match"].([]common.DSCPMatchStat)

	if out["server_report"] != common.ServerReportOK {
		t.Fatalf("server_report = %v, want %q", out["server_report"], common.ServerReportOK)
	}
	if !ok || stats == nil || len(stats) != len(common.StandardPHBDSCPValues) {
		t.Fatalf("dscp_match = %T/%v, want %d decoded entries", out["dscp_match"], stats, len(common.StandardPHBDSCPValues))
	}
	if out["all_matched"] != true {
		t.Fatalf("all_matched = %v, want true", out["all_matched"])
	}
	display := captureQoSDisplay(t, common.TestResult{Type: common.QoSTest, QoSResults: map[string]interface{}{"burst": out}})
	if strings.Contains(display, "server upgrade required") {
		t.Fatalf("display blamed a same-build server for a missing report: %s", display)
	}
	if row := qosDisplayRow(display, "All DSCPs Matched"); !strings.Contains(row, "yes") {
		t.Fatalf("All DSCPs Matched row = %q, want yes", row)
	}
	if row := qosDisplayRow(display, "DSCP Values Tested"); !strings.Contains(row, "21") {
		t.Fatalf("DSCP Values Tested row = %q, want 21", row)
	}
}

// TestQoSBurstAll64DSCPsSurviveAnMTULimitedTransport verifies the largest
// supported burst report remains a single unfragmented control datagram.
func TestQoSBurstAll64DSCPsSurviveAnMTULimitedTransport(t *testing.T) {
	out, _ := runQoSBurstThroughMTUProxy(t, common.AllDSCPValues, 1)

	stats, ok := out["dscp_match"].([]common.DSCPMatchStat)

	if out["server_report"] != common.ServerReportOK {
		t.Fatalf("server_report = %v, want %q", out["server_report"], common.ServerReportOK)
	}
	if !ok || stats == nil || len(stats) != len(common.AllDSCPValues) {
		t.Fatalf("dscp_match = %T/%v, want %d decoded entries", out["dscp_match"], stats, len(common.AllDSCPValues))
	}
}

// TestMTULimitedProxyDropsOversizedDatagrams proves the proxy enforces the
// payload limit used by the end-to-end tests.
func TestMTULimitedProxyDropsOversizedDatagrams(t *testing.T) {
	server, _ := startLocalServer(t, "127.0.0.1", false)
	proxy := startMTULimitedUDPProxy(t, server.GetUDPPort())

	proxy.sendAndWait(t, bytes.Repeat([]byte{'x'}, mtuLimitedUDPPayload+1))
	select {
	case size := <-proxy.dropped:
		if size != mtuLimitedUDPPayload+1 {
			t.Fatalf("dropped payload size = %d, want %d", size, mtuLimitedUDPPayload+1)
		}
	case <-time.After(time.Second):
		t.Fatal("proxy did not report the oversized datagram as dropped")
	}
	proxy.sendAndWait(t, bytes.Repeat([]byte{'x'}, mtuLimitedUDPPayload))
	select {
	case size := <-proxy.dropped:
		t.Fatalf("proxy dropped an allowed payload of %d bytes", size)
	case <-time.After(150 * time.Millisecond):
	}
}

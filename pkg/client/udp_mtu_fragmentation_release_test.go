//go:build release && !windows

package client

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// sizeLimitedUDPProxy drops client datagrams whose payload exceeds the byte
// limit set for the test path. It relays server replies without a size check.
type sizeLimitedUDPProxy struct {
	conn    *net.UDPConn
	server  *net.UDPAddr
	client  *net.UDPAddr
	limit   int
	mu      sync.Mutex
	dropped int
	relayed int
	maxSeen int
	done    chan struct{}
	closing sync.Once
}

func startSizeLimitedUDPProxy(t *testing.T, serverPort, limit int) *sizeLimitedUDPProxy {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen for size-limited proxy: %v", err)
	}
	p := &sizeLimitedUDPProxy{
		conn:   conn,
		server: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort},
		limit:  limit,
		done:   make(chan struct{}),
	}
	t.Cleanup(p.close)
	go p.forward()
	return p
}

func (p *sizeLimitedUDPProxy) port() int { return p.conn.LocalAddr().(*net.UDPAddr).Port }

func (p *sizeLimitedUDPProxy) close() {
	p.closing.Do(func() {
		close(p.done)
		_ = p.conn.Close()
	})
}

func (p *sizeLimitedUDPProxy) stats() (relayed, dropped, maxSeen int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.relayed, p.dropped, p.maxSeen
}

func (p *sizeLimitedUDPProxy) forward() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}

		fromServer := addr.IP.Equal(p.server.IP) && addr.Port == p.server.Port
		if !fromServer {
			p.mu.Lock()
			if n > p.maxSeen {
				p.maxSeen = n
			}
			if n > p.limit {
				p.dropped++
				p.mu.Unlock()
				continue
			}
			p.relayed++
			p.client = &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
			p.mu.Unlock()
			if _, err := p.conn.WriteToUDP(buf[:n], p.server); err != nil {
				return
			}
			continue
		}

		p.mu.Lock()
		client := p.client
		p.mu.Unlock()
		if client == nil {
			continue
		}
		if _, err := p.conn.WriteToUDP(buf[:n], client); err != nil {
			return
		}
	}
}

// runUDPThroughProxy runs one short UDP test through a path that drops
// anything larger than the given MTU allows, and reports the result plus
// what the path saw.
func runUDPThroughProxy(t *testing.T, mtu, payloadSize int) (*common.TestResult, *sizeLimitedUDPProxy) {
	t.Helper()
	s, c := startLocalServer(t, "127.0.0.1", false)

	proxy := startSizeLimitedUDPProxy(t, s.GetUDPPort(), mtu-ipv4HeaderBytes-udpHeaderBytes)

	req := &common.TestRequest{
		ServerAddr:    "127.0.0.1",
		ServerUDPPort: proxy.port(),
		TestType:      common.UDPTest,
		Size:          common.LargeTest,
		PayloadSize:   payloadSize,
		Duration:      2,
		Bandwidth:     20,
		MTU:           mtu,
	}

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if err != nil {
		t.Fatalf("UDP test through a %d-byte MTU path: %v", mtu, err)
	}
	return result, proxy
}

// UDP tests must respect the supplied path MTU. A 1400-byte payload needs
// 1428 bytes including IPv4 and UDP headers, so a 1420-byte tunnel requires
// a smaller payload to avoid fragmentation.
func TestUDPPayloadStaysWithinPathMTU(t *testing.T) {
	for _, mtu := range []int{1280, 1420, 1500} {
		t.Run(mtuName(mtu), func(t *testing.T) {
			wantPayload := mtu - ipv4HeaderBytes - udpHeaderBytes

			result, proxy := runUDPThroughProxy(t, mtu, 1400)
			relayed, dropped, maxSeen := proxy.stats()

			if dropped != 0 {
				t.Errorf("%d datagrams were too large for the %d-byte MTU (largest seen %d, limit %d): the payload was not clamped to fit",
					dropped, mtu, maxSeen, wantPayload)
			}
			if relayed == 0 {
				t.Fatalf("no datagrams reached the server through the %d-byte MTU path", mtu)
			}
			if maxSeen > wantPayload {
				t.Errorf("largest datagram on the wire was %d bytes, more than the %d a %d-byte MTU carries unfragmented", maxSeen, wantPayload, mtu)
			}

			expected := min(1400, wantPayload)
			if result.RequestSize != int64(expected) {
				t.Errorf("reported datagram size %d, want %d for a %d-byte MTU", result.RequestSize, expected, mtu)
			}

			if result.DownloadError != "" {
				t.Errorf("download leg failed on the %d-byte MTU path: %s", mtu, result.DownloadError)
			}
			if result.Download != nil && result.Download.RequestSize != int64(expected) {
				t.Errorf("download datagram size %d, want %d for a %d-byte MTU", result.Download.RequestSize, expected, mtu)
			}
			if result.PacketsReceived > 0 {
				onWire := result.BytesReceived / result.PacketsReceived
				if onWire != int64(expected) {
					t.Errorf("datagrams actually delivered were %d bytes, want %d", onWire, expected)
				}
			}
		})
	}
}

// The negative control: with no path MTU to work from, an oversized payload
// is still sent oversized and the path drops it. Without this, the test
// above could pass because nothing was being sent at all.
func TestUDPOversizedPayloadIsDroppedWhenMTUUnknown(t *testing.T) {
	s, c := startLocalServer(t, "127.0.0.1", false)
	const mtu = 1420
	proxy := startSizeLimitedUDPProxy(t, s.GetUDPPort(), mtu-ipv4HeaderBytes-udpHeaderBytes)

	req := &common.TestRequest{
		ServerAddr:    "127.0.0.1",
		ServerUDPPort: proxy.port(),
		TestType:      common.UDPTest,
		Size:          common.LargeTest,
		PayloadSize:   1400,
		Duration:      2,
		Bandwidth:     20,
		MTU:           0,
	}

	var err error
	runWithTimeout(t, 30*time.Second, func() {
		_, err = c.runUDPTestSingleAddress(req, nil, nil)
	})
	if err != nil {
		t.Fatalf("UDP test: %v", err)
	}

	_, dropped, maxSeen := proxy.stats()
	if dropped == 0 {
		t.Fatalf("expected the %d-byte MTU path to drop oversized datagrams (largest seen %d); the proxy is not exercising the limit, so TestUDPPayloadStaysWithinPathMTU proves nothing",
			mtu, maxSeen)
	}
}

func mtuName(mtu int) string {
	switch mtu {
	case 1280:
		return "ipv6-minimum-1280"
	case 1420:
		return "tunnel-1420"
	default:
		return "ethernet-1500"
	}
}

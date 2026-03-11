package client

import (
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// udpImpairmentTestPair opens a loopback UDP listener and a connected UDP
// socket to it, so udpImpairment.send can be exercised against a real
// net.Conn the way the UDP test loop uses it.
func udpImpairmentTestPair(t *testing.T) (client *net.UDPConn, recv *net.UDPConn) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	conn, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	return conn, listener
}

func TestNewUDPImpairmentNilWhenDisabled(t *testing.T) {
	conn, _ := udpImpairmentTestPair(t)
	if im := newUDPImpairment(common.ImpairmentConfig{}, time.Millisecond, conn); im != nil {
		t.Fatalf("a disabled config must yield a nil impairment, got %+v", im)
	}
}

func TestUDPImpairmentNilSendPassesThrough(t *testing.T) {
	conn, listener := udpImpairmentTestPair(t)
	var im *udpImpairment

	if _, err := im.send(conn, []byte("hello")); err != nil {
		t.Fatalf("send: %v", err)
	}

	_ = listener.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected the packet to arrive immediately: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("got %q, want %q", buf[:n], "hello")
	}
}

func TestUDPImpairmentTotalLossDropsEveryPacket(t *testing.T) {
	conn, listener := udpImpairmentTestPair(t)
	im := newUDPImpairment(common.ImpairmentConfig{LossPct: 100}, time.Millisecond, conn)
	if im == nil {
		t.Fatal("100% loss must still enable the impairment")
	}
	defer im.stop()

	for i := 0; i < 5; i++ {
		n, err := im.send(conn, []byte("dropped"))
		if err != nil {
			t.Fatalf("send: %v", err)
		}

		if n != len("dropped") {
			t.Fatalf("send returned n=%d, want %d", n, len("dropped"))
		}
	}

	_ = listener.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 16)
	if _, _, err := listener.ReadFromUDP(buf); err == nil {
		t.Fatal("a 100% loss impairment must drop every packet, but one arrived")
	}
}

func TestUDPImpairmentDelayDelaysArrival(t *testing.T) {
	conn, listener := udpImpairmentTestPair(t)
	const delay = 150 * time.Millisecond
	im := newUDPImpairment(common.ImpairmentConfig{DelayMs: float64(delay / time.Millisecond)}, time.Millisecond, conn)
	defer im.stop()

	sent := time.Now()
	if _, err := im.send(conn, []byte("late")); err != nil {
		t.Fatalf("send: %v", err)
	}

	_ = listener.SetReadDeadline(time.Now().Add(delay / 3))
	buf := make([]byte, 16)
	if _, _, err := listener.ReadFromUDP(buf); err == nil {
		t.Fatal("packet arrived before the configured delay elapsed")
	}

	_ = listener.SetReadDeadline(time.Now().Add(2 * delay))
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("packet never arrived: %v", err)
	}
	if elapsed := time.Since(sent); elapsed < delay {
		t.Fatalf("packet arrived after %v, want at least %v", elapsed, delay)
	}
	if string(buf[:n]) != "late" {
		t.Fatalf("got %q, want %q", buf[:n], "late")
	}
}

// stop must wait for the delay queue and all reorder timers to finish
// writing before the caller closes the connection or reports sent packets.
func TestUDPImpairmentStopWaitsForQueueToDrain(t *testing.T) {
	conn, listener := udpImpairmentTestPair(t)
	im := newUDPImpairment(common.ImpairmentConfig{DelayMs: 100}, time.Millisecond, conn)

	const total = 20
	for i := 0; i < total; i++ {
		if _, err := im.send(conn, []byte{byte(i)}); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}

	im.stop()

	_ = listener.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	for i := 0; i < total; i++ {
		if _, _, err := listener.ReadFromUDP(buf); err != nil {
			t.Fatalf("packet %d was lost: stop returned before it was flushed: %v", i, err)
		}
	}
}

// A fixed delay with no jitter or reordering must preserve packet order,
// including when many packets are queued together.
func TestUDPImpairmentPlainDelayPreservesOrder(t *testing.T) {
	conn, listener := udpImpairmentTestPair(t)
	im := newUDPImpairment(common.ImpairmentConfig{DelayMs: 20}, time.Microsecond, conn)
	defer im.stop()

	const total = 200
	for i := 0; i < total; i++ {
		if _, err := im.send(conn, []byte{byte(i)}); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}

	_ = listener.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	for i := 0; i < total; i++ {
		n, _, err := listener.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("packet %d never arrived: %v", i, err)
		}
		if n != 1 || buf[0] != byte(i) {
			t.Fatalf("packet %d arrived out of order: got %v", i, buf[:n])
		}
	}
}

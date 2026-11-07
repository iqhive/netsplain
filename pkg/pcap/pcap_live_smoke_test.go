//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Live capture on every platform that has it (Linux and macOS through
// libpcap, Windows through Npcap): UDP datagrams sent over loopback land
// in the file, and the pressure monitor reads the process's and the
// capture thread's CPU time. It needs capture rights (root, /dev/bpf*
// access, Npcap), so it skips without them, unless
// NETSPLAIN_REQUIRE_LIVE_CAPTURE is set, as CI does when it runs it as root
// on Linux and macOS.
func TestLiveCaptureLoopbackSmoke(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.LocalAddr().(*net.UDPAddr).Port
	out := filepath.Join(t.TempDir(), "smoke.pcap")
	lc, err := NewLiveCapture(CaptureConfig{
		OutputFile: out,
		Filter:     fmt.Sprintf("udp port %d and host 127.0.0.1", port),
		Peer:       "127.0.0.1",
		SnapLen:    HeaderSnapLen,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := lc.StartLiveCapture(); err != nil {
		if os.Getenv("NETSPLAIN_REQUIRE_LIVE_CAPTURE") != "" {
			t.Fatalf("live capture required but unavailable: %v", err)
		}
		t.Skipf("live capture unavailable here: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = lc.StopLiveCapture()
		}
	}()
	if lc.DeviceName() == "" {
		t.Error("no device name for a running capture")
	}

	conn, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const sent = 50
	start := time.Now()
	payload := make([]byte, 600)
	for i := 0; i < sent; i++ {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	end := time.Now()
	if _, err := lc.Sync(); err != nil {
		t.Fatal(err)
	}
	load, ok := lc.CaptureLoad(start, end)
	if err := lc.StopLiveCapture(); err != nil {
		t.Fatal(err)
	}
	stopped = true

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	src := gopacket.NewPacketSource(r, r.LinkType())
	got := 0
	for p := range src.Packets() {
		if u, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP); ok && int(u.DstPort) == port {
			got++
			if md := p.Metadata(); md.Length < 600 {
				t.Errorf("packet's original length %d, want the whole datagram", md.Length)
			}
		}
	}
	if got != sent {
		t.Fatalf("captured %d of %d datagrams on %s (link type %v)", got, sent, lc.DeviceName(), r.LinkType())
	}
	if !ok || !load.HaveCPU || !load.HaveCaptureCPU {
		t.Errorf("capture load %+v (ok %v): want the process's and the capture thread's CPU time", load, ok)
	}
	t.Logf("device %s, link type %v, %d datagrams, load %+v", lc.DeviceName(), r.LinkType(), got, load)
}

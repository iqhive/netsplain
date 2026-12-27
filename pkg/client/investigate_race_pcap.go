//go:build linux && cgo

package client

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// pcapRaceCapture times the TCP Fast Open early-response race at this
// host's NIC: for each trial flow, when the client's handshake ACK left
// and when the server's first data arrived. The difference G is how much
// head start the ACK had; a stateful box at round-trip time r from this
// host sees the server's data before the ACK exactly when G < r, so the G
// that separates stalled from healthy trials estimates r.
type pcapRaceCapture struct {
	handle *pcap.Handle
	local  net.IP
	mu     sync.Mutex
	flows  map[int]*raceFlow
	done   chan struct{}
	wg     sync.WaitGroup
}

// raceFlow holds one flow's handshake timestamps (capture time).
type raceFlow struct {
	syn, synAck, ack, ready time.Time
}

// openRaceCapture starts capturing the trial flows from local to dst:port on
// the interface they go through. It needs root or CAP_NET_RAW.
func openRaceCapture(local, dst net.IP, port int) (raceCapture, error) {
	device, err := pcapDeviceForPath(local, dst)
	if err != nil {
		return nil, err
	}
	inactive, err := pcap.NewInactiveHandle(device)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", device, err)
	}
	defer inactive.CleanUp()

	_ = inactive.SetSnapLen(160)
	_ = inactive.SetImmediateMode(true)
	_ = inactive.SetBufferSize(8 << 20)
	_ = inactive.SetTimeout(50 * time.Millisecond)
	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("capturing on %s: %w", device, err)
	}
	filter := fmt.Sprintf("tcp and host %s and port %d", dst, port)
	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		return nil, fmt.Errorf("BPF filter %q: %w", filter, err)
	}
	c := &pcapRaceCapture{handle: handle, local: local, flows: make(map[int]*raceFlow), done: make(chan struct{})}
	c.wg.Add(1)
	go c.loop()
	return c, nil
}

func (c *pcapRaceCapture) loop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.done:
			return
		default:
		}
		data, ci, err := c.handle.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			if errors.Is(err, pcap.NextErrorNoMorePackets) {
				return
			}
			continue
		}
		c.observe(gopacket.NewPacket(data, c.handle.LinkType(), gopacket.DecodeOptions{Lazy: true, NoCopy: true}), ci.Timestamp)
	}
}

// observe records the handshake events of one captured packet.
func (c *pcapRaceCapture) observe(pkt gopacket.Packet, ts time.Time) {
	var src net.IP
	var ipPayload int
	switch l, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4); {
	case ok:
		src = l.SrcIP
		ipPayload = int(l.Length) - int(l.IHL)*4

	default:
		switch l, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6); {
		case ok:
			src = l.SrcIP
			ipPayload = int(l.Length)

		default:
			return
		}
	}
	tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok {
		return
	}
	payload := ipPayload - int(tcp.DataOffset)*4
	out := src.Equal(c.local)
	port := int(tcp.DstPort)
	if out {
		port = int(tcp.SrcPort)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.flows[port]
	switch {
	case out && tcp.SYN && !tcp.ACK:

		c.flows[port] = &raceFlow{syn: ts}
	case f == nil:
	case !out && tcp.SYN && tcp.ACK:
		if f.synAck.IsZero() {
			f.synAck = ts
		}
	case out && tcp.ACK && !tcp.SYN && !f.synAck.IsZero() && f.ack.IsZero():

		f.ack = ts
	case !out && !tcp.SYN && payload > 0 && !f.synAck.IsZero() && f.ready.IsZero():
		f.ready = ts
	}
}

// Gap returns G = server first data arrival - client handshake ACK
// departure, in microseconds, for the latest flow from localPort.
func (c *pcapRaceCapture) Gap(localPort int, wait time.Duration) *float64 {
	deadline := time.Now().Add(wait)
	for {
		c.mu.Lock()
		f := c.flows[localPort]
		var g *float64
		if f != nil && !f.ack.IsZero() && !f.ready.IsZero() {
			v := float64(f.ready.Sub(f.ack)) / float64(time.Microsecond)
			g = &v
		}
		c.mu.Unlock()
		if g != nil || time.Now().After(deadline) {
			return g
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Close stops the capture.
func (c *pcapRaceCapture) Close() {
	close(c.done)
	c.wg.Wait()
	c.handle.Close()
}

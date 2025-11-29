//go:build linux

package client

import (
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type packetCaptureDetector struct {
	seqTracker        map[string]uint32
	retransmitCount   uint32
	fastRetransmit    uint32
	timeoutRetransmit uint32
	mutex             sync.RWMutex
	startTime         time.Time
}

func (c *Client) tryPacketCapture(conn net.Conn) *TCPRetransmitStats {
	if conn == nil {
		return nil
	}

	localAddr := conn.LocalAddr()
	remoteAddr := conn.RemoteAddr()
	if localAddr == nil || remoteAddr == nil {
		return nil
	}

	detector := &packetCaptureDetector{
		seqTracker: make(map[string]uint32),
		startTime:  time.Now(),
	}

	devices, err := pcap.FindAllDevs()
	if err != nil || len(devices) == 0 {
		return nil
	}

	var handle *pcap.Handle
	for _, device := range devices {
		if device.Name == "lo" || device.Name == "any" {
			continue
		}
		handle, err = pcap.OpenLive(device.Name, 1600, true, 100*time.Millisecond)
		if err == nil {
			break
		}
	}

	if handle == nil {
		return nil
	}
	defer handle.Close()

	filter := "tcp"
	err = handle.SetBPFFilter(filter)
	if err != nil {
		return nil
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	timeout := time.After(100 * time.Millisecond)

	for {
		select {
		case packet := <-packetSource.Packets():
			detector.analyzePacket(packet, localAddr.String(), remoteAddr.String())
		case <-timeout:
			detector.mutex.RLock()
			stats := &TCPRetransmitStats{
				TotalRetransmissions:   detector.retransmitCount,
				FastRetransmissions:    detector.fastRetransmit,
				TimeoutRetransmissions: detector.timeoutRetransmit,
				Method:                 "packet_capture",
			}
			detector.mutex.RUnlock()
			return stats
		}
	}
}

func (d *packetCaptureDetector) analyzePacket(packet gopacket.Packet, localAddr, remoteAddr string) {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return
	}

	tcp, ok := tcpLayer.(*layers.TCP)
	if !ok {
		return
	}

	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		ipLayer = packet.Layer(layers.LayerTypeIPv6)
		if ipLayer == nil {
			return
		}
	}

	flowKey := ""
	switch ipv4, ok := ipLayer.(*layers.IPv4); {
	case ok:
		flowKey = ipv4.SrcIP.String() + ":" + tcp.SrcPort.String() + "->" + ipv4.DstIP.String() + ":" + tcp.DstPort.String()

	default:
		if ipv6, ok := ipLayer.(*layers.IPv6); ok {
			flowKey = ipv6.SrcIP.String() + ":" + tcp.SrcPort.String() + "->" + ipv6.DstIP.String() + ":" + tcp.DstPort.String()
		}
	}

	if flowKey == "" {
		return
	}

	d.mutex.Lock()
	defer d.mutex.Unlock()

	if lastSeq, exists := d.seqTracker[flowKey]; exists {
		if tcp.Seq <= lastSeq && len(tcp.Payload) > 0 {
			d.retransmitCount++

			switch {
			case tcp.ACK && tcp.Window > 0:
				d.fastRetransmit++

			default:
				d.timeoutRetransmit++
			}
		}
	}

	if len(tcp.Payload) > 0 {
		d.seqTracker[flowKey] = tcp.Seq + uint32(len(tcp.Payload))
	}
}

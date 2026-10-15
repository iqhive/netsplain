//go:build linux && cgo

package client

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	nspcap "github.com/iqhive/netsplain/pkg/pcap"
)

type packetCaptureDetector struct {
	// seqTracker holds, per flow direction, the sequence number just past
	// the highest data byte seen so far.
	seqTracker map[string]uint32
	// dataSegments counts the data-bearing segments of the measured
	// connection the capture actually saw; with none, no retransmission
	// figure can honestly be reported.
	dataSegments      uint64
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

	localHost, localPortStr, err := net.SplitHostPort(localAddr.String())
	if err != nil {
		return nil
	}
	remoteHost, remotePortStr, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		return nil
	}

	filter := fmt.Sprintf("tcp and host %s and host %s and port %s and port %s",
		localHost, remoteHost, localPortStr, remotePortStr)
	if err := handle.SetBPFFilter(filter); err != nil {
		return nil
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := packetSource.Packets()
	timeout := time.After(100 * time.Millisecond)

capture:
	for {
		select {
		case packet, ok := <-packets:
			if !ok {
				break capture
			}
			detector.analyzePacket(packet, localAddr.String(), remoteAddr.String())
		case <-timeout:
			break capture
		}
	}

	return detector.stats()
}

// stats returns the counts as a packet_capture measurement, or nil when the
// capture saw no data segment of the measured connection: the capture only
// opens once the transfer has finished, so an empty window means "unknown",
// not "zero retransmissions".
func (d *packetCaptureDetector) stats() *TCPRetransmitStats {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	if d.dataSegments == 0 {
		return nil
	}
	return &TCPRetransmitStats{
		TotalRetransmissions:   d.retransmitCount,
		FastRetransmissions:    d.fastRetransmit,
		TimeoutRetransmissions: d.timeoutRetransmit,
		Method:                 "packet_capture",
	}
}

// seqBefore reports whether TCP sequence number a lies before b, allowing
// for 32-bit wraparound: a is "before" b when it is less than 2^31 behind;
// a number further back than that is really ahead of b across a wrap.
func seqBefore(a, b uint32) bool {
	return int32(a-b) < 0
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

	var srcIP, dstIP net.IP
	switch ip := ipLayer.(type) {
	case *layers.IPv4:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	default:
		return
	}

	localHost, localPortStr, err := net.SplitHostPort(localAddr)
	if err != nil {
		return
	}
	remoteHost, remotePortStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return
	}
	localIP, remoteIP := net.ParseIP(localHost), net.ParseIP(remoteHost)
	if localIP == nil || remoteIP == nil {
		return
	}
	localPort, err := strconv.Atoi(localPortStr)
	if err != nil {
		return
	}
	remotePort, err := strconv.Atoi(remotePortStr)
	if err != nil {
		return
	}

	srcPort, dstPort := int(tcp.SrcPort), int(tcp.DstPort)
	isLocalToRemote := srcIP.Equal(localIP) && dstIP.Equal(remoteIP) && srcPort == localPort && dstPort == remotePort
	isRemoteToLocal := srcIP.Equal(remoteIP) && dstIP.Equal(localIP) && srcPort == remotePort && dstPort == localPort
	if !isLocalToRemote && !isRemoteToLocal {
		return
	}

	payloadLen := uint32(nspcap.TCPPayloadLen(packet, tcp))
	if payloadLen == 0 {
		return
	}

	flowKey := srcIP.String() + ":" + strconv.Itoa(srcPort) + "->" + dstIP.String() + ":" + strconv.Itoa(dstPort)

	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.dataSegments++

	end := tcp.Seq + payloadLen
	next, exists := d.seqTracker[flowKey]
	if !exists {
		d.seqTracker[flowKey] = end
		return
	}

	if seqBefore(tcp.Seq, next) {
		d.retransmitCount++

		switch {
		case tcp.ACK && tcp.Window > 0:
			d.fastRetransmit++

		default:
			d.timeoutRetransmit++
		}
	}

	if seqBefore(next, end) {
		d.seqTracker[flowKey] = end
	}
}

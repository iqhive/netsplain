//go:build linux

package client

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/iqhive/netsplain/pkg/common"
)

type mssClampDetector struct {
	originalMSS int
	results     []common.MSSClampHopResult
	mutex       sync.RWMutex
	done        chan bool
}

func (c *Client) runMSSClampTestImpl(params common.MSSClampTestParams) (*common.TestResult, error) {
	if params.OriginalMSS == 0 {
		params.OriginalMSS = 1460
	}
	if params.MaxTTL == 0 {
		params.MaxTTL = 30
	}

	detector := &mssClampDetector{
		originalMSS: params.OriginalMSS,
		results:     make([]common.MSSClampHopResult, 0),
		done:        make(chan bool),
	}

	startTime := time.Now()

	for ttl := 1; ttl <= params.MaxTTL; ttl++ {
		hopResult, err := c.testMSSClampAtTTL(detector, ttl, params.OriginalMSS)
		if err != nil {
			if c.verbose {
				fmt.Printf("Error testing TTL %d: %v\n", ttl, err)
			}
			hopResult = common.MSSClampHopResult{
				TTL:         ttl,
				OriginalMSS: params.OriginalMSS,
				ReceivedMSS: 0,
				Clamped:     false,
				Error:       err.Error(),
			}
		}

		detector.mutex.Lock()
		detector.results = append(detector.results, hopResult)
		detector.mutex.Unlock()

		if hopResult.HopAddress != "" && !hopResult.Clamped {
			if c.isDestination(hopResult.HopAddress) {
				break
			}
		}
	}

	endTime := time.Now()

	clampDetected, clampHop := c.analyzeMSSClampResults(detector.results)

	result := &common.TestResult{
		Type:             common.MSSClampTest,
		StartTime:        startTime,
		EndTime:          endTime,
		Duration:         endTime.Sub(startTime).Seconds(),
		MSSClampDetected: clampDetected,
		MSSClampHop:      clampHop,
		MSSClampResults:  detector.results,
	}

	return result, nil
}

func (c *Client) testMSSClampAtTTL(detector *mssClampDetector, ttl int, originalMSS int) (common.MSSClampHopResult, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to find network devices: %w", err)
	}

	var handle *pcap.Handle
	for _, device := range devices {
		if device.Name == "lo" || device.Name == "any" {
			continue
		}
		handle, err = pcap.OpenLive(device.Name, 1600, true, time.Second)
		if err == nil {
			break
		}
	}

	if handle == nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to open any network device")
	}
	defer handle.Close()

	filter := "icmp"
	err = handle.SetBPFFilter(filter)
	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to set BPF filter: %w", err)
	}

	packet, err := c.createTCPSYNWithMSS(ttl, originalMSS)
	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to create TCP SYN packet: %w", err)
	}

	err = handle.WritePacketData(packet)
	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to send packet: %w", err)
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	timeout := time.After(2 * time.Second)

	for {
		select {
		case packet := <-packetSource.Packets():
			if result := c.analyzeICMPResponse(packet, originalMSS, ttl); result != nil {
				return *result, nil
			}
		case <-timeout:
			return common.MSSClampHopResult{
				TTL:         ttl,
				OriginalMSS: originalMSS,
				ReceivedMSS: 0,
				Clamped:     false,
				Error:       "timeout waiting for ICMP response",
			}, nil
		}
	}
}

func (c *Client) createTCPSYNWithMSS(ttl int, mss int) ([]byte, error) {
	dstIP := net.ParseIP(c.serverAddr)
	if dstIP == nil {
		ips, err := net.LookupIP(c.serverAddr)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("failed to resolve destination address: %w", err)
		}
		dstIP = ips[0]
	}

	conn, err := net.Dial("udp", fmt.Sprintf("%s:80", dstIP.String()))
	if err != nil {
		return nil, fmt.Errorf("failed to determine local IP: %w", err)
	}
	localAddr := conn.LocalAddr().(*net.UDPAddr)
	conn.Close()
	srcIP := localAddr.IP

	var ipLayer gopacket.SerializableLayer
	switch {
	case dstIP.To4() != nil:
		ipLayer = &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      uint8(ttl),
			Protocol: layers.IPProtocolTCP,
			SrcIP:    srcIP,
			DstIP:    dstIP,
		}

	default:
		ipLayer = &layers.IPv6{
			Version:    6,
			HopLimit:   uint8(ttl),
			NextHeader: layers.IPProtocolTCP,
			SrcIP:      srcIP,
			DstIP:      dstIP,
		}
	}

	mssOption := layers.TCPOption{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   make([]byte, 2),
	}
	binary.BigEndian.PutUint16(mssOption.OptionData, uint16(mss))

	tcpLayer := &layers.TCP{
		SrcPort: layers.TCPPort(12345),
		DstPort: layers.TCPPort(c.serverTCPPort),
		Seq:     1000,
		SYN:     true,
		Window:  65535,
		Options: []layers.TCPOption{mssOption},
	}

	switch ipv4, ok := ipLayer.(*layers.IPv4); {
	case ok:
		if err := tcpLayer.SetNetworkLayerForChecksum(ipv4); err != nil {
			return nil, fmt.Errorf("failed to set network layer for checksum (IPv4): %w", err)
		}

	default:
		if ipv6, ok := ipLayer.(*layers.IPv6); ok {
			if err := tcpLayer.SetNetworkLayerForChecksum(ipv6); err != nil {
				return nil, fmt.Errorf("failed to set network layer for checksum (IPv6): %w", err)
			}
		}
	}

	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	err = gopacket.SerializeLayers(buffer, opts, ipLayer, tcpLayer)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize packet: %w", err)
	}

	return buffer.Bytes(), nil
}

func (c *Client) analyzeICMPResponse(packet gopacket.Packet, originalMSS int, ttl int) *common.MSSClampHopResult {
	icmpLayer := packet.Layer(layers.LayerTypeICMPv4)
	if icmpLayer == nil {
		icmpLayer = packet.Layer(layers.LayerTypeICMPv6)
		if icmpLayer == nil {
			return nil
		}
	}

	var icmpSrcIP string
	var payload []byte

	switch icmpv4, ok := icmpLayer.(*layers.ICMPv4); {
	case ok:
		if icmpv4.TypeCode.Type() != layers.ICMPv4TypeTimeExceeded {
			return nil
		}
		if ipv4Layer := packet.Layer(layers.LayerTypeIPv4); ipv4Layer != nil {
			if ipv4, ok := ipv4Layer.(*layers.IPv4); ok {
				icmpSrcIP = ipv4.SrcIP.String()
			}
		}
		payload = icmpv4.Payload

	default:
		if icmpv6, ok := icmpLayer.(*layers.ICMPv6); ok {
			if icmpv6.TypeCode.Type() != layers.ICMPv6TypeTimeExceeded {
				return nil
			}
			if ipv6Layer := packet.Layer(layers.LayerTypeIPv6); ipv6Layer != nil {
				if ipv6, ok := ipv6Layer.(*layers.IPv6); ok {
					icmpSrcIP = ipv6.SrcIP.String()
				}
			}
			payload = icmpv6.Payload
		}
	}

	if len(payload) < 20 {
		return nil
	}

	var tcpStart int
	switch {
	case payload[0]>>4 == 4:
		ihl := int(payload[0]&0x0F) * 4
		tcpStart = ihl

	case payload[0]>>4 == 6:
		tcpStart = 40

	default:
		return nil
	}

	if len(payload) < tcpStart+20 {
		return nil
	}

	tcpHeader := payload[tcpStart:]
	dataOffset := int(tcpHeader[12]>>4) * 4

	if len(tcpHeader) < dataOffset {
		return nil
	}

	receivedMSS := c.extractMSSFromTCPOptions(tcpHeader[20:dataOffset])

	result := &common.MSSClampHopResult{
		TTL:         ttl,
		HopAddress:  icmpSrcIP,
		OriginalMSS: originalMSS,
		ReceivedMSS: receivedMSS,
		Clamped:     receivedMSS != 0 && receivedMSS != originalMSS,
	}

	return result
}

func (c *Client) extractMSSFromTCPOptions(options []byte) int {
	i := 0
	for i < len(options) {
		if i >= len(options) {
			break
		}

		optionKind := options[i]
		if optionKind == 0 {
			break
		}
		if optionKind == 1 {
			i++
			continue
		}

		if i+1 >= len(options) {
			break
		}

		optionLength := int(options[i+1])
		if optionLength < 2 || i+optionLength > len(options) {
			break
		}

		if optionKind == 2 && optionLength == 4 {
			if i+3 < len(options) {
				return int(binary.BigEndian.Uint16(options[i+2 : i+4]))
			}
		}

		i += optionLength
	}
	return 0
}

func (c *Client) isDestination(hopAddress string) bool {
	return hopAddress == c.serverAddr
}

func (c *Client) analyzeMSSClampResults(results []common.MSSClampHopResult) (bool, int) {
	for _, result := range results {
		if result.Clamped {
			return true, result.TTL
		}
	}
	return false, 0
}

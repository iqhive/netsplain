//go:build !linux

package client

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func (c *Client) runMSSClampTestImpl(params common.MSSClampTestParams) (*common.TestResult, error) {
	if params.OriginalMSS == 0 {
		params.OriginalMSS = 1460
	}
	if params.MaxTTL == 0 {
		params.MaxTTL = 30
	}

	startTime := time.Now()
	results := make([]common.MSSClampHopResult, 0)

	for ttl := 1; ttl <= params.MaxTTL; ttl++ {
		hopResult, err := c.testMSSClampAtTTLRawSocket(ttl, params.OriginalMSS)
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

		results = append(results, hopResult)

		if hopResult.HopAddress != "" && !hopResult.Clamped {
			if c.isDestinationRawSocket(hopResult.HopAddress) {
				break
			}
		}
	}

	endTime := time.Now()

	clampDetected, clampHop := c.analyzeMSSClampResultsRawSocket(results)

	result := &common.TestResult{
		Type:             common.MSSClampTest,
		StartTime:        startTime,
		EndTime:          endTime,
		Duration:         endTime.Sub(startTime).Seconds(),
		MSSClampDetected: clampDetected,
		MSSClampHop:      clampHop,
		MSSClampResults:  results,
	}

	return result, nil
}

func (c *Client) testMSSClampAtTTLRawSocket(ttl int, originalMSS int) (common.MSSClampHopResult, error) {
	dstIP := net.ParseIP(c.serverAddr)
	if dstIP == nil {
		ips, err := net.LookupIP(c.serverAddr)
		if err != nil || len(ips) == 0 {
			return common.MSSClampHopResult{}, fmt.Errorf("failed to resolve destination address: %w", err)
		}
		dstIP = ips[0]
	}

	isIPv4 := dstIP.To4() != nil

	var conn net.PacketConn
	var err error

	switch {
	case isIPv4:
		conn, err = net.ListenPacket("ip4:tcp", "0.0.0.0")

	default:
		conn, err = net.ListenPacket("ip6:tcp", "::")
	}

	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to create raw socket: %w", err)
	}
	defer conn.Close()

	var icmpConn net.PacketConn
	switch {
	case isIPv4:
		icmpConn, err = net.ListenPacket("ip4:icmp", "0.0.0.0")

	default:
		icmpConn, err = net.ListenPacket("ip6:icmp", "::")
	}

	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to create ICMP socket: %w", err)
	}
	defer icmpConn.Close()

	switch {
	case isIPv4:
		if rawConn := ipv4.NewPacketConn(conn); rawConn != nil {
			rawConn.SetTTL(ttl)
		}

	default:
		if rawConn := ipv6.NewPacketConn(conn); rawConn != nil {
			rawConn.SetHopLimit(ttl)
		}
	}

	tcpPacket, err := c.createTCPSYNWithMSSRawSocket(originalMSS, dstIP)
	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to create TCP packet: %w", err)
	}

	dstAddr := &net.IPAddr{IP: dstIP}
	_, err = conn.WriteTo(tcpPacket, dstAddr)
	if err != nil {
		return common.MSSClampHopResult{}, fmt.Errorf("failed to send packet: %w", err)
	}

	icmpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 1500)
	n, addr, err := icmpConn.ReadFrom(buffer)
	if err != nil {
		return common.MSSClampHopResult{
			TTL:         ttl,
			OriginalMSS: originalMSS,
			ReceivedMSS: 0,
			Clamped:     false,
			Error:       "timeout waiting for ICMP response",
		}, nil
	}

	return c.parseICMPResponseRawSocket(buffer[:n], addr, originalMSS, ttl, isIPv4)
}

func (c *Client) createTCPSYNWithMSSRawSocket(mss int, dstIP net.IP) ([]byte, error) {
	conn, err := net.Dial("udp", fmt.Sprintf("%s:80", dstIP.String()))
	if err != nil {
		return nil, fmt.Errorf("failed to determine local IP: %w", err)
	}
	localAddr := conn.LocalAddr().(*net.UDPAddr)
	conn.Close()
	srcIP := localAddr.IP

	tcpHeader := make([]byte, 24)

	binary.BigEndian.PutUint16(tcpHeader[0:2], 12345)
	binary.BigEndian.PutUint16(tcpHeader[2:4], uint16(c.serverTCPPort))
	binary.BigEndian.PutUint32(tcpHeader[4:8], 1000)
	binary.BigEndian.PutUint32(tcpHeader[8:12], 0)
	binary.BigEndian.PutUint16(tcpHeader[12:14], (6<<12)|0x02)
	binary.BigEndian.PutUint16(tcpHeader[14:16], 65535)
	binary.BigEndian.PutUint16(tcpHeader[16:18], 0)
	binary.BigEndian.PutUint16(tcpHeader[18:20], 0)

	tcpHeader[20] = 2
	tcpHeader[21] = 4
	binary.BigEndian.PutUint16(tcpHeader[22:24], uint16(mss))

	checksum := c.calculateTCPChecksumRawSocket(tcpHeader, srcIP, dstIP)
	binary.BigEndian.PutUint16(tcpHeader[16:18], checksum)

	return tcpHeader, nil
}

func (c *Client) calculateTCPChecksumRawSocket(tcpHeader []byte, srcIP, dstIP net.IP) uint16 {
	var pseudoHeader []byte
	switch {
	case srcIP.To4() != nil:
		pseudoHeader = make([]byte, 12)
		copy(pseudoHeader[0:4], srcIP.To4())
		copy(pseudoHeader[4:8], dstIP.To4())
		pseudoHeader[8] = 0
		pseudoHeader[9] = 6
		binary.BigEndian.PutUint16(pseudoHeader[10:12], uint16(len(tcpHeader)))

	default:
		pseudoHeader = make([]byte, 40)
		copy(pseudoHeader[0:16], srcIP.To16())
		copy(pseudoHeader[16:32], dstIP.To16())
		binary.BigEndian.PutUint32(pseudoHeader[32:36], uint32(len(tcpHeader)))
		pseudoHeader[36] = 0
		pseudoHeader[37] = 0
		pseudoHeader[38] = 0
		pseudoHeader[39] = 6
	}

	data := append(pseudoHeader, tcpHeader...)

	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 + uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}

	for sum>>16 > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}

	return uint16(^sum)
}

func (c *Client) parseICMPResponseRawSocket(data []byte, addr net.Addr, originalMSS int, ttl int, isIPv4 bool) (common.MSSClampHopResult, error) {
	var hopAddress string
	var payload []byte

	switch {
	case isIPv4:
		msg, err := icmp.ParseMessage(int(ipv4.ICMPTypeTimeExceeded), data)
		if err != nil {
			return common.MSSClampHopResult{}, fmt.Errorf("failed to parse ICMP message: %w", err)
		}

		if msg.Type != ipv4.ICMPTypeTimeExceeded {
			return common.MSSClampHopResult{}, fmt.Errorf("unexpected ICMP type: %v", msg.Type)
		}

		hopAddress = addr.String()
		if body, ok := msg.Body.(*icmp.TimeExceeded); ok {
			payload = body.Data
		}

	default:
		msg, err := icmp.ParseMessage(int(ipv6.ICMPTypeTimeExceeded), data)
		if err != nil {
			return common.MSSClampHopResult{}, fmt.Errorf("failed to parse ICMP message: %w", err)
		}

		if msg.Type != ipv6.ICMPTypeTimeExceeded {
			return common.MSSClampHopResult{}, fmt.Errorf("unexpected ICMP type: %v", msg.Type)
		}

		hopAddress = addr.String()
		if body, ok := msg.Body.(*icmp.TimeExceeded); ok {
			payload = body.Data
		}
	}

	if len(payload) < 20 {
		return common.MSSClampHopResult{}, fmt.Errorf("ICMP payload too short")
	}

	var tcpStart int
	switch {
	case isIPv4:
		ihl := int(payload[0]&0x0F) * 4
		tcpStart = ihl

	default:
		tcpStart = 40
	}

	if len(payload) < tcpStart+20 {
		return common.MSSClampHopResult{}, fmt.Errorf("not enough data for TCP header")
	}

	tcpHeader := payload[tcpStart:]
	dataOffset := int(tcpHeader[12]>>4) * 4

	if len(tcpHeader) < dataOffset {
		return common.MSSClampHopResult{}, fmt.Errorf("not enough data for TCP options")
	}

	receivedMSS := c.extractMSSFromTCPOptionsRawSocket(tcpHeader[20:dataOffset])

	result := common.MSSClampHopResult{
		TTL:         ttl,
		HopAddress:  hopAddress,
		OriginalMSS: originalMSS,
		ReceivedMSS: receivedMSS,
		Clamped:     receivedMSS != 0 && receivedMSS != originalMSS,
	}

	return result, nil
}

func (c *Client) extractMSSFromTCPOptionsRawSocket(options []byte) int {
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

func (c *Client) isDestinationRawSocket(hopAddress string) bool {
	return hopAddress == c.serverAddr
}

func (c *Client) analyzeMSSClampResultsRawSocket(results []common.MSSClampHopResult) (bool, int) {
	for _, result := range results {
		if result.Clamped {
			return true, result.TTL
		}
	}
	return false, 0
}

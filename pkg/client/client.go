// Package client runs network measurements against a configured server.
package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// Client holds the configuration and state for measurement requests.
type Client struct {
	serverAddr     string
	serverTCPPort  int
	serverUDPPort  int
	serverQUICPort int
	verbose        bool
	useTLS         bool
	useIPv6        bool
}

// NewClient constructs a client for the configured measurement endpoint.
func NewClient(serverAddr string, serverTCPPort int, serverUDPPort int, serverQUICPort int, verbose bool, useTLS bool, useIPv6 bool) *Client {
	return &Client{
		serverAddr:     serverAddr,
		serverTCPPort:  serverTCPPort,
		serverUDPPort:  serverUDPPort,
		serverQUICPort: serverQUICPort,
		verbose:        verbose,
		useTLS:         useTLS,
		useIPv6:        useIPv6,
	}
}

func (c *Client) resolveAddresses(host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}

	if !c.useIPv6 {
		return []string{host}, nil
	}

	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve hostname %s: %w", host, err)
	}

	var ipv4Addrs, ipv6Addrs []string
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		switch {
		case ip.To4() != nil:
			ipv4Addrs = append(ipv4Addrs, addr)

		default:
			ipv6Addrs = append(ipv6Addrs, addr)
		}
	}

	return append(ipv4Addrs, ipv6Addrs...), nil
}

// RunTCPTest measures TCP transfer performance for the requested test settings.
func (c *Client) RunTCPTest(size common.TestSize, parallel int, duration int, bufferSize int) (*common.TestResult, error) {
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		result, err := c.runTCPTestSingleAddress(size, parallel, duration, bufferSize)

		c.serverAddr = originalAddr

		if err != nil {
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error testing address %s: %v", addr, err)
			}
			continue
		}

		switch {
		case combinedResult == nil:
			combinedResult = result

		default:

			// Keep the higher-throughput result when both address families succeed.
			if result.MeanThroughput > combinedResult.MeanThroughput {
				combinedResult = result
			}
		}
	}

	if combinedResult == nil {
		return nil, fmt.Errorf("failed to run TCP test on any resolved address")
	}

	return combinedResult, nil
}

func (c *Client) runTCPTestSingleAddress(size common.TestSize, parallel int, duration int, bufferSize int) (*common.TestResult, error) {
	var wg sync.WaitGroup
	results := make(chan *common.TestResult, parallel)
	errors := make(chan error, parallel)

	var dataSize int
	switch size {
	case common.SmallTest:
		dataSize = 1 * 1024
	case common.MediumTest:
		dataSize = 64 * 1024
	case common.LargeTest:
		dataSize = 1024 * 1024
	default:
		return nil, fmt.Errorf("invalid test size: %s", size)
	}

	data := make([]byte, dataSize)
	if _, err := rand.Read(data); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()

			result, err := c.runSingleTCPTest(connID, common.TCPTest, size, parallel, duration, bufferSize, data)
			if err != nil {
				errors <- err
				return
			}
			results <- result
		}(i)
	}

	wg.Wait()
	close(results)
	close(errors)

	if len(errors) > 0 {
		return nil, <-errors
	}

	var totalResult common.TestResult
	var throughputs []float64
	var latencies []float64
	var ttfbs []float64

	for result := range results {
		if totalResult.StartTime.IsZero() || result.StartTime.Before(totalResult.StartTime) {
			totalResult.StartTime = result.StartTime
		}
		if totalResult.EndTime.IsZero() || result.EndTime.After(totalResult.EndTime) {
			totalResult.EndTime = result.EndTime
		}
		totalResult.BytesSent += result.BytesSent
		totalResult.BytesReceived += result.BytesReceived

		throughputs = append(throughputs, result.MeanThroughput)
		if result.MeanLatency > 0 {
			latencies = append(latencies, result.MeanLatency)
		}
		if result.TimeToFirstByte > 0 {
			ttfbs = append(ttfbs, result.TimeToFirstByte)
		}
	}

	totalResult.Type = common.TCPTest
	totalResult.Size = size
	totalResult.Parallel = parallel
	totalResult.Duration = totalResult.EndTime.Sub(totalResult.StartTime).Seconds()

	if len(throughputs) > 0 {
		totalResult.MinThroughput, totalResult.MeanThroughput, totalResult.MedianThroughput, totalResult.MaxThroughput = common.CalculateStatistics(throughputs)
	}

	if len(latencies) > 0 {
		totalResult.MinLatency, totalResult.MeanLatency, totalResult.MedianLatency, totalResult.MaxLatency = common.CalculateStatistics(latencies)
	}

	if len(ttfbs) > 0 {
		_, totalResult.TimeToFirstByte, _, _ = common.CalculateStatistics(ttfbs)
	}

	totalResult.MeanThroughput = common.BytesToMbps(totalResult.BytesSent, totalResult.Duration)
	return &totalResult, nil
}

func (c *Client) runSingleTCPTest(connID int, testType common.TestType, size common.TestSize, parallel int, duration int, bufferSize int, data []byte) (*common.TestResult, error) {
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverTCPPort))
	var conn net.Conn
	var err error

	switch {
	case c.useTLS:
		tlsConfig := &tls.Config{
			InsecureSkipVerify: true,
		}
		conn, err = tls.Dial("tcp", serverAddr, tlsConfig)

	default:
		conn, err = net.Dial("tcp", serverAddr)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if c.verbose {
		log.Printf("Connection %d: Connected to %s", connID, serverAddr)
	}

	if bufferSize > 0 {
		bufSizeBytes := bufferSize * 1024 // Convert KB to bytes
		if err := tcpSocket(conn).SetWriteBuffer(bufSizeBytes); err != nil {
			log.Printf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
		}
	}

	testParams := struct {
		Type      common.TestType `json:"type"`
		Size      common.TestSize `json:"size"`
		Parallel  int             `json:"parallel"`
		Duration  int             `json:"duration"`
		Buffer    int             `json:"buffer_size"`
		UploadEOF bool            `json:"upload-eof,omitempty"`
	}{
		UploadEOF: true,
		Type:      testType,
		Size:      size,
		Parallel:  parallel,
		Duration:  duration,
		Buffer:    bufferSize,
	}

	if err := json.NewEncoder(conn).Encode(testParams); err != nil {
		return nil, fmt.Errorf("failed to send test parameters: %w", err)
	}

	var ack map[string]string
	if err := json.NewDecoder(conn).Decode(&ack); err != nil {
		return nil, fmt.Errorf("failed to receive server acknowledgment: %w", err)
	}

	if ack["status"] != "ready" {
		return nil, fmt.Errorf("server not ready: %s", ack["status"])
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	bytesSent := int64(0)

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("Connection %d: Test completed, sent %d bytes", connID, bytesSent)
			}

			if ack["upload-eof"] == "true" {
				// Send EOF on the upload side while keeping the result stream readable.
				if cw, ok := interface{}(conn).(interface{ CloseWrite() error }); ok {
					if err := cw.CloseWrite(); err != nil {
						return nil, err
					}
				}
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			var result common.TestResult
			if err := json.NewDecoder(conn).Decode(&result); err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			result.BytesSent = bytesSent
			result.MinThroughput = common.BytesToMbps(bytesSent, result.Duration)
			result.MeanThroughput = result.MinThroughput
			result.MedianThroughput = result.MinThroughput
			result.MaxThroughput = result.MinThroughput

			return &result, nil

		default:
			n, err := conn.Write(data)
			if err != nil {
				return nil, fmt.Errorf("failed to send data: %w", err)
			}
			bytesSent += int64(n)
		}
	}
}

// RunUDPTest measures UDP transfer and packet-delivery performance.
func (c *Client) RunUDPTest(size common.TestSize, duration int, bandwidth int) (*common.TestResult, error) {
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return nil, err
	}

	var combinedResult *common.TestResult

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		result, err := c.runUDPTestSingleAddress(size, duration, bandwidth)

		c.serverAddr = originalAddr

		if err != nil {
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error testing UDP on address %s: %v", addr, err)
			}
			continue
		}

		switch {
		case combinedResult == nil:
			combinedResult = result

		default:

			// Keep the higher-throughput result when both address families succeed.
			if result.MeanThroughput > combinedResult.MeanThroughput {
				combinedResult = result
			}
		}
	}

	if combinedResult == nil {
		return nil, fmt.Errorf("failed to run UDP test on any resolved address")
	}

	return combinedResult, nil
}

func (c *Client) runUDPTestSingleAddress(size common.TestSize, duration int, bandwidth int) (*common.TestResult, error) {
	var packetSize int
	switch size {
	case common.SmallTest:
		packetSize = 128
	case common.MediumTest:
		packetSize = 512
	case common.LargeTest:
		packetSize = 1470
	default:
		return nil, fmt.Errorf("invalid test size: %s", size)
	}

	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

	var network string
	ip := net.ParseIP(c.serverAddr)
	switch {
	case ip != nil && ip.To4() == nil:
		network = "udp6"

	default:
		network = "udp4"
	}

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if c.verbose {
		log.Printf("UDP: Connected to %s", serverAddr)
	}

	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet[8:]); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	bitsPerSecond := bandwidth * 1000000 // Convert Mbps to bps
	bitsPerPacket := packetSize * 8
	packetsPerSecond := bitsPerSecond / bitsPerPacket

	if packetsPerSecond < 10 {
		packetsPerSecond = 10
	}

	packetDelay := time.Second / time.Duration(packetsPerSecond)

	bytesSent := int64(0)
	packetsSent := uint32(0)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	ticker := time.NewTicker(packetDelay)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("UDP: Test completed, sent %d packets (%d bytes)", packetsSent, bytesSent)
			}

			controlPacket := make([]byte, 12)
			binary.BigEndian.PutUint32(controlPacket[0:4], packetsSent)  // Sequence number
			binary.BigEndian.PutUint32(controlPacket[4:8], 1)            // Flag bit 0 set (control packet)
			binary.BigEndian.PutUint32(controlPacket[8:12], packetsSent) // Total packets sent

			_, err := conn.Write(controlPacket)
			if err != nil {
				return nil, fmt.Errorf("failed to send control packet: %w", err)
			}

			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				log.Printf("Error setting read deadline: %v", err)
			}
			resultBuffer := make([]byte, 4096)
			n, _, err := conn.ReadFromUDP(resultBuffer)
			if err != nil {
				return nil, fmt.Errorf("failed to receive test result: %w", err)
			}

			var result common.TestResult
			if err := json.Unmarshal(resultBuffer[:n], &result); err != nil {
				return nil, fmt.Errorf("failed to parse test result: %w", err)
			}

			result.Size = size
			result.BytesSent = bytesSent
			result.PacketsSent = int64(packetsSent)

			receivedMbps := common.BytesToMbps(result.BytesReceived, result.Duration)

			result.MinThroughput = receivedMbps
			result.MeanThroughput = receivedMbps
			result.MedianThroughput = receivedMbps
			result.MaxThroughput = receivedMbps

			return &result, nil

		case <-ticker.C:
			binary.BigEndian.PutUint32(packet[0:4], packetsSent)
			binary.BigEndian.PutUint32(packet[4:8], 0) // Regular data packet

			n, err := conn.Write(packet)
			if err != nil {
				return nil, fmt.Errorf("failed to send packet: %w", err)
			}

			bytesSent += int64(n)
			packetsSent++
		}
	}
}

// DiscoverMTU runs the path-MTU probe sequence.
func (c *Client) DiscoverMTU() (int, error) {
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return 0, err
	}

	var maxMTU int
	var lastErr error

	for _, addr := range addresses {
		originalAddr := c.serverAddr
		c.serverAddr = addr

		mtu, err := c.discoverMTUSingleAddress()

		c.serverAddr = originalAddr

		if err != nil {
			lastErr = err
			if c.verbose && !(isIPv4Address(addr) && isIPv6ConnectionError(err)) {
				log.Printf("Error discovering MTU on address %s: %v", addr, err)
			}
			continue
		}

		// Use the smallest MTU across the resolved paths.
		if maxMTU == 0 || mtu < maxMTU {
			maxMTU = mtu
		}
	}

	if maxMTU == 0 {
		if lastErr != nil {
			return 0, lastErr
		}
		return 0, fmt.Errorf("failed to discover MTU on any resolved address")
	}

	if maxMTU < 576 {
		return 0, fmt.Errorf("server did not acknowledge any MTU probe")
	}
	return maxMTU, nil
}

func (c *Client) discoverMTUSingleAddress() (int, error) {
	minMTU := 576
	maxMTU := 9000

	for minMTU <= maxMTU {
		currentMTU := (minMTU + maxMTU) / 2

		if c.verbose {
			log.Printf("Testing MTU: %d", currentMTU)
		}

		success, err := c.testMTU(currentMTU)
		if err != nil {
			return 0, err
		}

		switch {
		case success:
			minMTU = currentMTU + 1

		default:
			maxMTU = currentMTU - 1
		}
	}

	if maxMTU < 576 {
		return 0, fmt.Errorf("server did not acknowledge any MTU probe")
	}
	return maxMTU, nil
}

func (c *Client) testMTU(mtuSize int) (bool, error) {
	serverAddr := net.JoinHostPort(strings.Trim(c.serverAddr, "[]"), fmt.Sprint(c.serverUDPPort))

	var network string
	ip := net.ParseIP(c.serverAddr)
	switch {
	case ip != nil && ip.To4() == nil:
		network = "udp6"

	default:
		network = "udp4"
	}

	udpAddr, err := net.ResolveUDPAddr(network, serverAddr)
	if err != nil {
		return false, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP(network, nil, udpAddr)
	if err != nil {
		return false, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	packetSize := mtuSize - 28
	packet := make([]byte, packetSize)

	if _, err := rand.Read(packet); err != nil {
		log.Printf("Error generating random data: %v", err)
	}

	binary.BigEndian.PutUint32(packet[0:4], 0)
	// Flag 2 asks the receiver to acknowledge an MTU probe.
	binary.BigEndian.PutUint32(packet[4:8], 2)

	_, err = conn.Write(packet)
	if err != nil {
		return false, fmt.Errorf("failed to send MTU test packet: %w", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		log.Printf("Error setting read deadline: %v", err)
	}
	responseBuffer := make([]byte, 64)
	n, _, err := conn.ReadFromUDP(responseBuffer)

	if err != nil {
		return false, fmt.Errorf("failed to receive MTU test response: %w", err)
	}

	if n >= 4 {
		status := binary.BigEndian.Uint32(responseBuffer[0:4])
		return status == 1, nil // 1 means success
	}

	return false, nil
}

func isIPv4Address(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.To4() != nil
}

func isIPv6ConnectionError(err error) bool {
	errorMsg := err.Error()
	return strings.Contains(errorMsg, "network is unreachable") ||
		strings.Contains(errorMsg, "no route to host") ||
		strings.Contains(errorMsg, "cannot assign requested address") ||
		strings.Contains(errorMsg, "address family not supported by protocol") ||
		strings.Contains(errorMsg, "no suitable IPv6 address found")
}

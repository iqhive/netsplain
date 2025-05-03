// Package client runs network measurements against a configured server.
package client

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// Client holds the configuration and state for measurement requests.
type Client struct {
	serverAddr string
	serverPort int
	verbose    bool
}

// NewClient constructs a client for the configured measurement endpoint.
func NewClient(serverAddr string, serverPort int, verbose bool) *Client {
	return &Client{
		serverAddr: serverAddr,
		serverPort: serverPort,
		verbose:    verbose,
	}
}

// RunTCPTest measures TCP transfer performance for the requested test settings.
func (c *Client) RunTCPTest(size common.TestSize, parallel int, duration int, bufferSize int) (*common.TestResult, error) {
	if parallel < 1 || duration < 1 || bufferSize < 0 {
		return nil, fmt.Errorf("invalid parallelism, duration or buffer size")
	}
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
	rand.Read(data)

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
		rate := common.BytesToMbps(totalResult.BytesSent, totalResult.Duration)
		totalResult.MinThroughput = rate
		totalResult.MeanThroughput = rate
		totalResult.MedianThroughput = rate
		totalResult.MaxThroughput = rate
	}

	if len(latencies) > 0 {
		totalResult.MinLatency, totalResult.MeanLatency, totalResult.MedianLatency, totalResult.MaxLatency = common.CalculateStatistics(latencies)
	}

	if len(ttfbs) > 0 {
		_, totalResult.TimeToFirstByte, _, _ = common.CalculateStatistics(ttfbs)
	}

	return &totalResult, nil
}

func (c *Client) runSingleTCPTest(connID int, testType common.TestType, size common.TestSize, parallel int, duration int, bufferSize int, data []byte) (*common.TestResult, error) {
	serverAddr := net.JoinHostPort(c.serverAddr, fmt.Sprint(c.serverPort))
	conn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if c.verbose {
		log.Printf("Connection %d: Connected to %s", connID, serverAddr)
	}

	if bufferSize > 0 {
		bufSizeBytes := bufferSize * 1024 // Convert KB to bytes
		if err := conn.(*net.TCPConn).SetWriteBuffer(bufSizeBytes); err != nil {
			log.Printf("Connection %d: Warning - failed to set write buffer size: %v", connID, err)
		}
	}

	testParams := struct {
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Parallel int             `json:"parallel"`
		Duration int             `json:"duration"`
		Buffer   int             `json:"buffer_size"`
	}{
		Type:     testType,
		Size:     size,
		Parallel: parallel,
		Duration: duration,
		Buffer:   bufferSize,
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

	conn.SetWriteDeadline(time.Now().Add(time.Duration(duration)*time.Second + 5*time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	bytesSent := int64(0)

	for {
		select {
		case <-ctx.Done():
			if c.verbose {
				log.Printf("Connection %d: Test completed, sent %d bytes", connID, bytesSent)
			}

			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				return nil, err
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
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
	if duration < 1 || bandwidth < 1 {
		return nil, fmt.Errorf("duration and bandwidth must be positive")
	}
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

	serverAddr := net.JoinHostPort(c.serverAddr, fmt.Sprint(c.serverPort))
	udpAddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	if c.verbose {
		log.Printf("UDP: Connected to %s", serverAddr)
	}

	packet := make([]byte, packetSize)

	rand.Read(packet[8:])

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

			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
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
	serverAddr := net.JoinHostPort(c.serverAddr, fmt.Sprint(c.serverPort))
	udpAddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return false, fmt.Errorf("failed to resolve server address: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return false, fmt.Errorf("failed to connect to server: %w", err)
	}
	defer conn.Close()

	packetSize := mtuSize - 28
	packet := make([]byte, packetSize)

	rand.Read(packet)

	binary.BigEndian.PutUint32(packet[0:4], 0)
	// Flag 2 asks the receiver to acknowledge an MTU probe.
	binary.BigEndian.PutUint32(packet[4:8], 2)

	_, err = conn.Write(packet)
	if err != nil {
		return false, nil
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	responseBuffer := make([]byte, 64)
	n, _, err := conn.ReadFromUDP(responseBuffer)

	if err != nil {
		return false, nil
	}

	if n >= 4 {
		status := binary.BigEndian.Uint32(responseBuffer[0:4])
		return status == 1, nil // 1 means success
	}

	return false, nil
}

// Package server accepts measurement sessions and reports receiver-side results.
package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// Server owns measurement listeners and their session state.
type Server struct {
	address     string
	port        int
	tcpListener net.Listener
	udpConn     *net.UDPConn
	running     bool
	done        chan struct{}
	mu          sync.Mutex
	verbose     bool
}

// NewServer constructs the configured measurement server.
func NewServer(address string, port int, verbose bool) *Server {
	return &Server{
		address: address,
		port:    port,
		verbose: verbose,
	}
}

// Start opens the configured measurement listeners.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return fmt.Errorf("server already running")
	}

	tcpAddr := fmt.Sprintf("%s:%d", s.address, s.port)
	listener, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		return fmt.Errorf("failed to start TCP listener: %w", err)
	}
	s.tcpListener = listener
	s.port = listener.Addr().(*net.TCPAddr).Port
	tcpAddr = listener.Addr().String()

	udpAddr, err := net.ResolveUDPAddr("udp", tcpAddr)
	if err != nil {
		s.tcpListener.Close()
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		s.tcpListener.Close()
		return fmt.Errorf("failed to start UDP listener: %w", err)
	}
	s.udpConn = udpConn

	s.running = true
	s.done = make(chan struct{})

	go s.handleTCPConnections()

	go s.handleUDPPackets()

	log.Printf("NetSplain server started on %s:%d", s.address, s.port)
	return nil
}

// Stop closes the measurement listeners and ends server operation.
func (s *Server) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return nil
	}

	s.running = false
	close(s.done)
	if s.tcpListener != nil {
		s.tcpListener.Close()
	}

	if s.udpConn != nil {
		s.udpConn.Close()
	}

	s.running = false
	log.Println("NetSplain server stopped")
	return nil
}

func (s *Server) handleTCPConnections() {
	for {
		conn, err := s.tcpListener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("Error accepting TCP connection: %v", err)
			continue
		}

		go s.handleTCPConnection(conn)
	}
}

func (s *Server) handleTCPConnection(conn net.Conn) {
	defer conn.Close()

	clientAddr := conn.RemoteAddr().String()
	if s.verbose {
		log.Printf("New TCP connection from %s", clientAddr)
	}

	var testParams struct {
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Parallel int             `json:"parallel"`
		Duration int             `json:"duration"`
		Buffer   int             `json:"buffer_size"`
	}

	decoder := json.NewDecoder(conn)
	if err := decoder.Decode(&testParams); err != nil {
		log.Printf("Error decoding test parameters: %v", err)
		return
	}

	if err := json.NewEncoder(conn).Encode(map[string]string{"status": "ready"}); err != nil {
		log.Printf("Error sending acknowledgment: %v", err)
		return
	}

	if testParams.Buffer > 0 {
		bufSize := testParams.Buffer * 1024
		if err := conn.(*net.TCPConn).SetReadBuffer(bufSize); err != nil {
			log.Printf("Error setting read buffer size: %v", err)
		}
	}

	startTime := time.Now()
	firstByteTime := time.Time{}
	bytesReceived := int64(0)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(testParams.Duration)*time.Second)
	defer cancel()

	buffer := make([]byte, 64*1024)

	for {
		select {
		case <-ctx.Done():
			if s.verbose {
				log.Printf("TCP test completed, received %d bytes from %s", bytesReceived, clientAddr)
			}

			result := common.TestResult{
				Type:          testParams.Type,
				Size:          testParams.Size,
				Parallel:      testParams.Parallel,
				StartTime:     startTime,
				EndTime:       time.Now(),
				Duration:      time.Since(startTime).Seconds(),
				BytesReceived: bytesReceived,
			}

			if !firstByteTime.IsZero() {
				result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000
			}

			if err := json.NewEncoder(conn).Encode(result); err != nil {
				log.Printf("Error sending result: %v", err)
			}
			return

		default:
			conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))

			n, err := conn.Read(buffer)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}

				if err == io.EOF {
					if s.verbose {
						log.Printf("Client %s closed connection, received %d bytes", clientAddr, bytesReceived)
					}
					return
				}

				log.Printf("Error reading from TCP connection: %v", err)
				return
			}

			if bytesReceived == 0 && n > 0 {
				firstByteTime = time.Now()
			}

			bytesReceived += int64(n)
		}
	}
}

func (s *Server) handleUDPPackets() {
	type clientSession struct {
		addr            *net.UDPAddr
		startTime       time.Time
		lastPacketTime  time.Time
		bytesReceived   int64
		packetsReceived int64
		expectedSeq     uint32
		corrupted       int64
	}

	sessions := make(map[string]*clientSession)
	var sessionsMu sync.Mutex

	go func() {
		for {
			select {
			case <-s.done:
				return
			case <-time.After(5 * time.Second):
			}

			sessionsMu.Lock()
			now := time.Now()
			for id, session := range sessions {
				if now.Sub(session.lastPacketTime) > 30*time.Second {
					delete(sessions, id)
					if s.verbose {
						log.Printf("Removed inactive UDP session from %s", session.addr.String())
					}
				}
			}
			sessionsMu.Unlock()
		}
	}()

	buffer := make([]byte, 65536)
	for {
		s.udpConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, addr, err := s.udpConn.ReadFromUDP(buffer)

		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}

			if errors.Is(err, net.ErrClosed) {
				return
			}

			log.Printf("Error reading UDP packet: %v", err)
			continue
		}

		if n < 8 {
			continue
		}

		// The UDP header starts with a sequence number and a flags word.
		seq := binary.BigEndian.Uint32(buffer[0:4])
		flags := binary.BigEndian.Uint32(buffer[4:8]) // bit 0 marks the end of a throughput run

		clientID := addr.String()

		sessionsMu.Lock()
		session, exists := sessions[clientID]

		switch {
		case !exists:
			session = &clientSession{
				addr:            addr,
				startTime:       time.Now(),
				lastPacketTime:  time.Now(),
				bytesReceived:   int64(n),
				packetsReceived: 1,
				expectedSeq:     seq + 1,
			}
			sessions[clientID] = session

			if s.verbose {
				log.Printf("New UDP session from %s", addr.String())
			}

		default:
			session.lastPacketTime = time.Now()
			session.bytesReceived += int64(n)
			session.packetsReceived++

			if seq != session.expectedSeq {
				session.corrupted++
				if s.verbose {
					log.Printf("Out of sequence packet from %s, expected %d, got %d",
						addr.String(), session.expectedSeq, seq)
				}
			}
			session.expectedSeq = seq + 1
		}

		if flags&1 != 0 {
			// Exclude the control datagram from the throughput and loss totals.
			session.bytesReceived -= int64(n)
			session.packetsReceived--
			result := common.TestResult{
				Type:            common.UDPTest,
				StartTime:       session.startTime,
				EndTime:         time.Now(),
				Duration:        time.Since(session.startTime).Seconds(),
				BytesReceived:   session.bytesReceived,
				PacketsReceived: session.packetsReceived,
				Corrupted:       session.corrupted,
			}

			if n >= 12 {
				// The sender includes its final packet count after the flags word.
				expectedPackets := binary.BigEndian.Uint32(buffer[8:12])
				if expectedPackets > 0 {
					packetLoss := 100.0 * (1.0 - float64(session.packetsReceived)/float64(expectedPackets))
					result.PacketLoss = math.Round(packetLoss*100) / 100
				}
			}

			resultBytes, err := json.Marshal(result)
			switch {
			case err != nil:
				log.Printf("Error encoding UDP result: %v", err)

			default:
				_, err = s.udpConn.WriteToUDP(resultBytes, addr)
				if err != nil {
					log.Printf("Error sending UDP result: %v", err)
				}
			}

			delete(sessions, clientID)
			if s.verbose {
				log.Printf("UDP test completed for %s", addr.String())
			}
		}

		sessionsMu.Unlock()
	}
}

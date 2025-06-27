package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// Server owns measurement listeners and their session state.
type Server struct {
	address      string
	tcpPort      int
	udpPort      int
	quicPort     int
	tcpListener  net.Listener
	udpConn      *net.UDPConn
	quicListener *quic.Listener
	running      bool
	mu           sync.Mutex
	verbose      bool
	useTLS       bool
	tlsCertFile  string
	tlsKeyFile   string
}

// NewServer constructs the configured measurement server.
func NewServer(address string, tcpPort int, udpPort int, quicPort int, verbose bool, useTLS bool, tlsCertFile, tlsKeyFile string) *Server {
	return &Server{
		address:     address,
		tcpPort:     tcpPort,
		udpPort:     udpPort,
		quicPort:    quicPort,
		verbose:     verbose,
		useTLS:      useTLS,
		tlsCertFile: tlsCertFile,
		tlsKeyFile:  tlsKeyFile,
	}
}

// Start opens the configured measurement listeners.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return fmt.Errorf("server already running")
	}

	tcpAddr := net.JoinHostPort(strings.Trim(s.address, "[]"), fmt.Sprint(s.tcpPort))
	var listener net.Listener
	var err error

	switch {
	case s.useTLS:
		if s.tlsCertFile == "" || s.tlsKeyFile == "" {
			return fmt.Errorf("TLS cert and key files must be provided when TLS is enabled")
		}

		cert, err := tls.LoadX509KeyPair(s.tlsCertFile, s.tlsKeyFile)
		if err != nil {
			return fmt.Errorf("failed to load TLS certificates: %w", err)
		}

		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}

		listener, err = tls.Listen("tcp", tcpAddr, tlsConfig)
		if err != nil {
			return fmt.Errorf("failed to start TLS listener: %w", err)
		}

	default:
		listener, err = net.Listen("tcp", tcpAddr)
		if err != nil {
			return fmt.Errorf("failed to start TCP listener: %w", err)
		}
	}
	s.tcpListener = listener

	var udpNetwork string
	var ipAddress string
	switch {
	case len(s.address) > 2 && s.address[0] == '[' && s.address[len(s.address)-1] == ']':
		ipAddress = s.address[1 : len(s.address)-1]
		udpNetwork = "udp6"

	case s.address == "0.0.0.0":
		ipAddress = s.address
		udpNetwork = "udp"

	case s.address == "::" || s.address == "::0":
		ipAddress = s.address
		udpNetwork = "udp6"

	default:
		ipAddress = s.address
		ip := net.ParseIP(ipAddress)
		switch {
		case ip != nil && ip.To4() == nil:
			udpNetwork = "udp6"

		default:
			udpNetwork = "udp4"
		}
	}

	var udpAddrStr string
	switch {
	case len(s.address) > 2 && s.address[0] == '[' && s.address[len(s.address)-1] == ']':
		udpAddrStr = fmt.Sprintf("[%s]:%d", ipAddress, s.udpPort)

	default:
		udpAddrStr = tcpAddr
	}

	udpAddr, err := net.ResolveUDPAddr(udpNetwork, udpAddrStr)
	if err != nil {
		s.tcpListener.Close()
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	udpConn, err := net.ListenUDP(udpNetwork, udpAddr)
	if err != nil {
		s.tcpListener.Close()
		return fmt.Errorf("failed to start UDP listener: %w", err)
	}
	s.udpConn = udpConn

	if err := s.handleQUICConnections(); err != nil {
		s.tcpListener.Close()
		s.udpConn.Close()
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}

	s.running = true

	go s.handleTCPConnections()
	go s.handleUDPPackets()

	log.Printf("NetSplain server started on %s:%d (TCP), %s:%d (UDP), %s:%d (QUIC)", s.address, s.tcpPort, s.address, s.udpPort, s.address, s.quicPort)
	return nil
}

// Stop closes the measurement listeners and ends server operation.
func (s *Server) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return nil
	}

	if s.tcpListener != nil {
		s.tcpListener.Close()
	}

	if s.udpConn != nil {
		s.udpConn.Close()
	}

	if s.quicListener != nil {
		s.quicListener.Close()
	}

	s.running = false
	log.Println("NetSplain server stopped")
	return nil
}

func (s *Server) handleTCPConnections() {
	for {
		conn, err := s.tcpListener.Accept()
		if err != nil {
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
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
	log.Printf("New TCP connection from %s", clientAddr)

	var testParams common.TCPTestParams

	decoder := json.NewDecoder(conn)
	if err := decoder.Decode(&testParams); err != nil {
		log.Printf("Error decoding test parameters: %v", err)
		return
	}

	log.Printf("TCP test started: Size=%s, Parallel=%d, Duration=%ds, Buffer=%dKB",
		testParams.Size, testParams.Parallel, testParams.Duration, testParams.BufferSize)

	if err := json.NewEncoder(conn).Encode(map[string]string{"status": "ready", "upload-eof": fmt.Sprint(testParams.UploadEOF)}); err != nil {
		log.Printf("Error sending acknowledgment: %v", err)
		return
	}

	if testParams.BufferSize > 0 {
		bufSize := testParams.BufferSize * 1024
		if err := tcpSocket(conn).SetReadBuffer(bufSize); err != nil {
			log.Printf("Error setting read buffer size: %v", err)
		}
	}

	startTime := time.Now()
	firstByteTime := time.Time{}
	bytesReceived := int64(0)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(testParams.Duration)*time.Second)
	defer cancel()

	buffer := make([]byte, 64*1024)

	finish := func() {
		endTime := time.Now()
		duration := time.Since(startTime).Seconds()
		throughput := float64(bytesReceived) / duration / 1024 / 1024

		log.Printf("TCP test completed: Size=%s, Parallel=%d, Duration=%.2fs, Received=%.2f MB, Throughput=%.2f MB/s",
			testParams.Size, testParams.Parallel, duration, float64(bytesReceived)/1024/1024, throughput)

		result := common.TestResult{
			Type:          common.TCPTest,
			Size:          testParams.Size,
			Parallel:      testParams.Parallel,
			StartTime:     startTime,
			EndTime:       endTime,
			Duration:      duration,
			BytesReceived: bytesReceived,
		}

		if !firstByteTime.IsZero() {
			result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000
		}

		if err := json.NewEncoder(conn).Encode(result); err != nil {
			log.Printf("Error sending result: %v", err)
		}
		return

	}

	for {
		select {
		case <-ctx.Done():
			graceEnd := time.Now().Add(5 * time.Second)
			for time.Now().Before(graceEnd) {
				deadline := graceEnd
				if !testParams.UploadEOF {
					quiet := time.Now().Add(100 * time.Millisecond)
					if quiet.Before(deadline) {
						deadline = quiet
					}
				}
				_ = conn.SetReadDeadline(deadline)
				n, err := conn.Read(buffer)
				if n > 0 {
					if bytesReceived == 0 {
						firstByteTime = time.Now()
					}
					bytesReceived += int64(n)
				}
				if err != nil {
					break
				}
			}
			finish()
			return

		default:
			if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				log.Printf("Error setting read deadline: %v", err)
			}

			n, err := conn.Read(buffer)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}

				if err == io.EOF {
					if s.verbose {
						log.Printf("Client %s closed connection, received %d bytes", clientAddr, bytesReceived)
					}
					finish()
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
		isQoSTest       bool
		dscpReceived    int
		dscpSent        int
	}

	sessions := make(map[string]*clientSession)
	var sessionsMu sync.Mutex

	go func() {
		for {
			time.Sleep(5 * time.Second)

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
		if err := s.udpConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			log.Printf("Error setting UDP read deadline: %v", err)
		}
		n, addr, err := s.udpConn.ReadFromUDP(buffer)

		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}

			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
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

			log.Printf("New UDP session from %s", addr.String())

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
			var testType common.TestType = common.UDPTest

			if n >= 16 {
				dscpSent := int(binary.BigEndian.Uint32(buffer[12:16]))
				if dscpSent >= 0 && dscpSent <= 63 {
					session.isQoSTest = true
					session.dscpSent = dscpSent
					testType = common.QoSTest

					var network string
					switch {
					case s.udpConn.LocalAddr().(*net.UDPAddr).IP.To4() == nil:
						network = "udp6"

					default:
						network = "udp4"
					}

					switch dscpReceived, err := s.getDSCP(s.udpConn, network); {
					case err == nil && dscpReceived >= 0:
						session.dscpReceived = dscpReceived

					default:
						session.dscpReceived = -1 // Unknown/failed to detect
						if s.verbose && err != nil {
							log.Printf("Failed to detect DSCP for %s: %v", addr.String(), err)
						}
					}
				}
			}

			result := common.TestResult{
				Type:            testType,
				StartTime:       session.startTime,
				EndTime:         time.Now(),
				Duration:        time.Since(session.startTime).Seconds(),
				BytesReceived:   session.bytesReceived,
				PacketsReceived: session.packetsReceived,
				Corrupted:       session.corrupted,
			}

			if session.isQoSTest {
				result.DSCPSent = session.dscpSent
				result.DSCPReceived = session.dscpReceived
				result.DSCPRemarked = (session.dscpSent != session.dscpReceived)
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
			packetLossStr := "N/A"
			if result.PacketLoss > 0 {
				packetLossStr = fmt.Sprintf("%.2f%%", result.PacketLoss)
			}

			switch {
			case session.isQoSTest:
				dscpStatus := "unchanged"
				if result.DSCPRemarked {
					dscpStatus = fmt.Sprintf("remarked (%d→%d)", result.DSCPSent, result.DSCPReceived)
				}
				log.Printf("QoS test completed for %s: Duration=%.2fs, Received=%.2f MB, Packets=%d, Corrupted=%d, Loss=%s, DSCP=%s",
					addr.String(), result.Duration, float64(result.BytesReceived)/1024/1024,
					result.PacketsReceived, result.Corrupted, packetLossStr, dscpStatus)

			default:
				log.Printf("UDP test completed for %s: Duration=%.2fs, Received=%.2f MB, Packets=%d, Corrupted=%d, Loss=%s",
					addr.String(), result.Duration, float64(result.BytesReceived)/1024/1024,
					result.PacketsReceived, result.Corrupted, packetLossStr)
			}
		}

		sessionsMu.Unlock()
	}
}

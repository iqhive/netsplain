package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/quic-go/quic-go"
)

// Server owns measurement listeners and their session state.
type Server struct {
	address      string
	tcpPort      int
	tlsPort      int
	udpPort      int
	quicPort     int
	tcpListener  net.Listener
	tlsListener  net.Listener
	udpConn      *net.UDPConn
	quicListener *quic.Listener
	running      bool
	mu           sync.Mutex
	verbose      bool
	useTLS       bool
	tlsCertFile  string
	tlsKeyFile   string
	pcapCapture  *pcap.LiveCapture

	dlMu     sync.Mutex
	dlGlobal int
	dlPerIP  map[netip.Addr]int
	dlCtx    context.Context
	dlCancel context.CancelFunc
}

// NewServer constructs the configured measurement server.
func NewServer(address string, tcpPort int, tlsPort int, udpPort int, quicPort int, verbose bool, useTLS bool, tlsCertFile, tlsKeyFile string) *Server {
	return &Server{
		address:     address,
		tcpPort:     tcpPort,
		tlsPort:     tlsPort,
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
	tcpListener, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		return fmt.Errorf("failed to start TCP listener: %w", err)
	}
	s.tcpListener = tcpListener

	if s.tcpPort == 0 {
		s.tcpPort = tcpListener.Addr().(*net.TCPAddr).Port
	}

	switch err := enableTCPFastOpenListener(tcpListener); {
	case err != nil:
		if s.verbose {
			log.Printf("Warning: Failed to enable TCP Fast Open on TCP listener: %v", err)
		}

	case s.verbose && isTCPFastOpenSupported():
		log.Printf("TCP Fast Open enabled on TCP listener")
	}

	if s.useTLS {
		var cert tls.Certificate
		var err error

		switch {
		case s.tlsCertFile == "" || s.tlsKeyFile == "":
			if s.verbose {
				log.Printf("No TLS cert/key files provided, generating self-signed certificate")
			}
			cert, err = s.generateSelfSignedCert()
			if err != nil {
				s.tcpListener.Close()
				return fmt.Errorf("failed to generate self-signed certificate: %w", err)
			}

		default:
			cert, err = tls.LoadX509KeyPair(s.tlsCertFile, s.tlsKeyFile)
			if err != nil {
				s.tcpListener.Close()
				return fmt.Errorf("failed to load TLS certificates: %w", err)
			}
		}

		tlsConfig := &tls.Config{
			Certificates:           []tls.Certificate{cert},
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: false,
			ClientSessionCache:     nil,
		}

		tlsAddr := net.JoinHostPort(strings.Trim(s.address, "[]"), fmt.Sprint(s.tlsPort))
		tlsListener, err := tls.Listen("tcp", tlsAddr, tlsConfig)
		if err != nil {
			s.tcpListener.Close()
			return fmt.Errorf("failed to start TLS listener: %w", err)
		}
		s.tlsListener = tlsListener

		if s.tlsPort == 0 {
			s.tlsPort = tlsListener.Addr().(*net.TCPAddr).Port
		}

		switch err := enableTCPFastOpenListener(tlsListener); {
		case err != nil:
			if s.verbose {
				log.Printf("Warning: Failed to enable TCP Fast Open on TLS listener: %v", err)
			}

		case s.verbose && isTCPFastOpenSupported():
			log.Printf("TCP Fast Open enabled on TLS listener")
		}
	}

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
		udpAddrStr = net.JoinHostPort(strings.Trim(s.address, "[]"), fmt.Sprint(s.udpPort))
	}

	udpAddr, err := net.ResolveUDPAddr(udpNetwork, udpAddrStr)
	if err != nil {
		s.tcpListener.Close()
		if s.tlsListener != nil {
			s.tlsListener.Close()
		}
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	udpConn, err := net.ListenUDP(udpNetwork, udpAddr)
	if err != nil {
		s.tcpListener.Close()
		if s.tlsListener != nil {
			s.tlsListener.Close()
		}
		return fmt.Errorf("failed to start UDP listener: %w", err)
	}
	s.udpConn = udpConn

	if s.udpPort == 0 {
		s.udpPort = udpConn.LocalAddr().(*net.UDPAddr).Port
	}

	if err := s.handleQUICConnections(); err != nil {
		s.tcpListener.Close()
		if s.tlsListener != nil {
			s.tlsListener.Close()
		}
		s.udpConn.Close()
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}

	s.dlCtx, s.dlCancel = context.WithCancel(context.Background())
	s.running = true

	go s.handleTCPConnections(s.tcpListener, false)
	if s.tlsListener != nil {
		go s.handleTCPConnections(s.tlsListener, true)
	}
	go s.handleUDPPackets()

	logMsg := fmt.Sprintf("NetSplain server started on %s:%d (TCP)", s.address, s.tcpPort)
	if s.tlsListener != nil {
		logMsg += fmt.Sprintf(", %s:%d (TLS)", s.address, s.tlsPort)
	}
	logMsg += fmt.Sprintf(", %s:%d (UDP), %s:%d (QUIC)", s.address, s.udpPort, s.address, s.quicPort)
	log.Print(logMsg)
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

	if s.tlsListener != nil {
		s.tlsListener.Close()
	}

	if s.udpConn != nil {
		s.udpConn.Close()
	}

	if s.quicListener != nil {
		s.quicListener.Close()
	}

	s.dlCancel()
	s.running = false
	log.Println("NetSplain server stopped")
	return nil
}

func (s *Server) handleTCPConnections(listener net.Listener, isTLS bool) {
	protocol := "TCP"
	if isTLS {
		protocol = "TLS"
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
				return
			}
			log.Printf("Error accepting %s connection: %v", protocol, err)
			continue
		}

		go s.handleTCPConnection(conn)
	}
}

func (s *Server) handleTCPConnection(conn net.Conn) {
	defer conn.Close()

	clientAddr := conn.RemoteAddr().String()

	connectionStart := time.Now()

	log.Printf("New TCP connection from %s", clientAddr)

	var testParams struct {
		Type        common.TestType `json:"type"`
		Size        common.TestSize `json:"size"`
		Parallel    int             `json:"parallel"`
		Duration    int             `json:"duration"`
		BufferSize  int             `json:"buffer-size"`
		UploadEOF   bool            `json:"upload-eof,omitempty"`
		UseFastOpen bool            `json:"use-fast-open,omitempty"`
		MTUHint     int             `json:"mtu-hint,omitempty"`
		Mode        string          `json:"mode,omitempty"`
	}

	decoder := json.NewDecoder(conn)
	if err := decoder.Decode(&testParams); err != nil {
		log.Printf("Error decoding test parameters: %v", err)
		return
	}

	tcpParams := common.TCPTestParams{
		Size:        testParams.Size,
		Parallel:    testParams.Parallel,
		Duration:    testParams.Duration,
		BufferSize:  testParams.BufferSize,
		UseFastOpen: testParams.UseFastOpen,
		MTUHint:     testParams.MTUHint,
	}

	testTypeStr := "TCP"
	switch {
	case testParams.Type == common.TCPFastOpenTest:
		testTypeStr = "TCP Fast Open"

	case testParams.Type == common.TLSFastOpenTest:
		testTypeStr = "TLS Fast Open"
	}

	if testParams.Type == common.TCPTest && testParams.Size == "" && testParams.Parallel == 0 && testParams.Duration == 0 {
		s.handleTCPEchoTest(conn)
		return
	}

	log.Printf("%s test started: Size=%s, Parallel=%d, Duration=%ds, Buffer=%dKB, FastOpen=%v, MTUHint=%d",
		testTypeStr, tcpParams.Size, tcpParams.Parallel, tcpParams.Duration, tcpParams.BufferSize, tcpParams.UseFastOpen, tcpParams.MTUHint)

	if err := json.NewEncoder(conn).Encode(map[string]string{"status": "ready", "upload-eof": fmt.Sprint(testParams.UploadEOF)}); err != nil {
		log.Printf("Error sending acknowledgment: %v", err)
		return
	}
	if testParams.Mode == "download" {
		if tcpConn, ok := conn.(*net.TCPConn); ok && testParams.BufferSize > 0 {
			_ = tcpConn.SetWriteBuffer(testParams.BufferSize * 1024)
		}
		startTime := time.Now()
		bytesSent := int64(0)
		buf := make([]byte, 64*1024)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(tcpParams.Duration)*time.Second)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				endTime := time.Now()
				duration := time.Since(startTime).Seconds()
				result := common.TestResult{
					Type:      testParams.Type,
					Size:      tcpParams.Size,
					Parallel:  tcpParams.Parallel,
					StartTime: startTime,
					EndTime:   endTime,
					Duration:  duration,
					BytesSent: bytesSent,
					MTUHint:   tcpParams.MTUHint,
				}
				_ = json.NewEncoder(conn).Encode(result)
				switch tcpConn, ok := conn.(*net.TCPConn); {
				case ok:
					_ = tcpConn.CloseWrite()
					time.Sleep(200 * time.Millisecond)

				default:
					time.Sleep(200 * time.Millisecond)
				}
				return
			default:
				if _, err := conn.Write(buf); err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
				bytesSent += int64(len(buf))
			}
		}
	}

	if tcpParams.BufferSize > 0 {
		bufSize := tcpParams.BufferSize * 1024
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			if err := tcpConn.SetReadBuffer(bufSize); err != nil {
				log.Printf("Error setting read buffer size: %v", err)
			}
		}
	}

	startTime := time.Now()
	firstByteTime := time.Time{}
	bytesReceived := int64(0)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(tcpParams.Duration)*time.Second)
	defer cancel()

	buffer := make([]byte, 64*1024)

	finish := func() {
		endTime := time.Now()
		duration := time.Since(startTime).Seconds()

		log.Printf("%s test completed: Size=%s, Parallel=%d, Duration=%.2fs, Received=%.2f MB, Average Speed=%s",
			testTypeStr, tcpParams.Size, tcpParams.Parallel, duration, float64(bytesReceived)/1024/1024, common.FormatThroughputDual(bytesReceived, duration))

		result := common.TestResult{
			Type:          testParams.Type,
			Size:          tcpParams.Size,
			Parallel:      tcpParams.Parallel,
			StartTime:     startTime,
			EndTime:       endTime,
			Duration:      duration,
			BytesReceived: bytesReceived,
			MTUHint:       tcpParams.MTUHint,
		}

		if tcpParams.UseFastOpen {
			fastOpenDetected := !firstByteTime.IsZero() && firstByteTime.Sub(connectionStart) < 5*time.Millisecond
			result.FastOpenSuccessful = fastOpenDetected
			result.FastOpenDataSent = bytesReceived // Server perspective: data received

			if s.verbose {
				log.Printf("Fast Open detection: first byte at %v after connection, detected=%v",
					firstByteTime.Sub(connectionStart), fastOpenDetected)
			}
		}

		if !firstByteTime.IsZero() {
			result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000
		}

		if err := json.NewEncoder(conn).Encode(result); err != nil {
			log.Printf("Error sending result: %v", err)
		}

		switch tcpConn, ok := conn.(*net.TCPConn); {
		case ok:

			if err := tcpConn.CloseWrite(); err != nil {
				log.Printf("Error closing write side of TCP connection: %v", err)
			}

			time.Sleep(200 * time.Millisecond)

		default:

			time.Sleep(200 * time.Millisecond)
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
				conn.SetReadDeadline(deadline)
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

func (s *Server) generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate private key: %w", err)
	}

	notBefore := time.Now()
	notAfter := notBefore.Add(24 * time.Hour)

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"NetSplain Server"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:              []string{"localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create certificate: %w", err)
	}

	certFile, err := os.CreateTemp("", "netsplain-cert-*.pem")
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create temp cert file: %w", err)
	}
	defer os.Remove(certFile.Name())

	keyFile, err := os.CreateTemp("", "netsplain-key-*.pem")
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create temp key file: %w", err)
	}
	defer os.Remove(keyFile.Name())

	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to write certificate: %w", err)
	}
	certFile.Close()

	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to marshal private key: %w", err)
	}
	if err := pem.Encode(keyFile, &pem.Block{Type: "PRIVATE KEY", Bytes: privBytes}); err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to write private key: %w", err)
	}
	keyFile.Close()

	cert, err := tls.LoadX509KeyPair(certFile.Name(), keyFile.Name())
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to load generated certificate: %w", err)
	}

	return cert, nil
}

func (s *Server) handleUDPPackets() {
	type clientSession struct {
		addr             *net.UDPAddr
		startTime        time.Time
		lastPacketTime   time.Time
		bytesReceived    int64
		packetsReceived  int64
		expectedSeq      uint32
		corrupted        int64
		jitter           udpJitter
		payloadCorrupted int64
		isQoSTest        bool
		dscpReceived     int
		dscpSent         int
		burstRecvSeq     map[int]int
		burstPackets     []common.PacketInfo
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

				if flags&common.FlagQoSBurst != 0 {
					if n >= 24 {
						burstIdx := int(binary.BigEndian.Uint32(buffer[8:12]))
						dscpVal := int(binary.BigEndian.Uint32(buffer[12:16]))
						uniqID := binary.BigEndian.Uint64(buffer[16:24])

						if session.burstRecvSeq == nil {
							session.burstRecvSeq = make(map[int]int)
						}
						recvSeq := session.burstRecvSeq[burstIdx]
						session.burstRecvSeq[burstIdx] = recvSeq + 1

						session.burstPackets = append(session.burstPackets, common.PacketInfo{
							ID:         uniqID,
							DSCP:       dscpVal,
							BurstIndex: burstIdx,
							SendSeq:    int(seq),
							RecvSeq:    recvSeq,
						})
					}
					_, _ = s.udpConn.WriteToUDP(buffer[:n], addr)
					sessionsMu.Unlock()
					continue
				}

			}
			session.expectedSeq = seq + 1
		}

		if flags&common.FlagUDPControl == 0 && flags&common.FlagUDPTimestamp != 0 && n >= 16 {
			sendTime := int64(binary.BigEndian.Uint64(buffer[8:16]))
			session.jitter.observe(time.Now().UnixNano() - sendTime)
		}

		if flags&common.FlagUDPControl == 0 && flags&common.FlagUDPChecksum != 0 && n >= common.UDPDataHeaderLen {
			want := binary.BigEndian.Uint32(buffer[16:20])
			if common.ChecksumUDPPayload(buffer[common.UDPDataHeaderLen:n]) != want {
				session.payloadCorrupted++
			}
		}

		switch {
		case flags&1 != 0:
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
				Type:             testType,
				StartTime:        session.startTime,
				EndTime:          time.Now(),
				Duration:         time.Since(session.startTime).Seconds(),
				BytesReceived:    session.bytesReceived,
				PacketsReceived:  session.packetsReceived,
				Corrupted:        session.corrupted + session.payloadCorrupted,
				PayloadCorrupted: session.payloadCorrupted,
			}
			session.jitter.apply(&result)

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

			if len(session.burstPackets) > 0 {
				sum := common.AnalyzeOrdering(session.burstPackets)
				if result.QoSResults == nil {
					result.QoSResults = make(map[string]interface{})
				}
				result.QoSResults["ordering_server"] = map[string]int{
					"total":              sum.Total,
					"out_of_order":       sum.OutOfOrder,
					"priority_scheduled": sum.PriorityScheduled,
					"misordered":         sum.Misordered,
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
				log.Printf("QoS test completed for %s: Duration=%.2fs, Received=%.2f MB, Throughput=%s, Packets=%d, Corrupted=%d, Loss=%s, DSCP=%s",
					addr.String(), result.Duration, float64(result.BytesReceived)/1024/1024,
					common.FormatThroughputDual(result.BytesReceived, result.Duration), result.PacketsReceived, result.Corrupted, packetLossStr, dscpStatus)

			default:
				log.Printf("UDP test completed for %s: Duration=%.2fs, Received=%.2f MB, Throughput=%s, Packets=%d, Corrupted=%d, Loss=%s",
					addr.String(), result.Duration, float64(result.BytesReceived)/1024/1024,
					common.FormatThroughputDual(result.BytesReceived, result.Duration), result.PacketsReceived, result.Corrupted, packetLossStr)
			}

		case flags&2 != 0:

			if s.verbose {
				log.Printf("MTU test packet received from %s, size: %d bytes", addr.String(), n)
			}

			response := make([]byte, 4)
			binary.BigEndian.PutUint32(response[0:4], 1) // Status 1 = success

			_, err := s.udpConn.WriteToUDP(response, addr)
			switch {
			case err != nil:
				log.Printf("Error sending MTU test response to %s: %v", addr.String(), err)

			case s.verbose:
				log.Printf("MTU test response sent to %s", addr.String())
			}
		}

		sessionsMu.Unlock()
	}
}

func (s *Server) StartPCAPCapture(outputFile string, enabledTests []common.TestType) error {
	return s.startCapture(outputFile, enabledTests, nil)
}

func (s *Server) StartPCAPRing(rot pcap.RotationConfig, enabledTests []common.TestType) error {
	return s.startCapture(rot.Prefix+"*.pcap", enabledTests, &rot)
}

func (s *Server) startCapture(outputFile string, enabledTests []common.TestType, rotation *pcap.RotationConfig) error {
	if s.pcapCapture != nil {
		return fmt.Errorf("PCAP capture already active")
	}

	enabledTestStrings := make([]string, len(enabledTests))
	for i, test := range enabledTests {
		enabledTestStrings[i] = string(test)
	}
	filter := pcap.GenerateAutoFilter(s.tcpPort, s.udpPort, s.quicPort, s.address, enabledTestStrings)

	config := pcap.CaptureConfig{
		OutputFile:     outputFile,
		Rotation:       rotation,
		Filter:         filter,
		RingBufferSize: 10000,
		MaxFileSize:    100 * 1024 * 1024,
	}

	liveCapture, err := pcap.NewLiveCapture(config)
	if err != nil {
		return fmt.Errorf("failed to create PCAP capture: %w", err)
	}

	if err := liveCapture.StartLiveCapture(); err != nil {
		return fmt.Errorf("failed to start PCAP capture: %w", err)
	}

	s.pcapCapture = liveCapture

	if s.verbose {
		log.Printf("Started server PCAP capture to %s with filter: %s", outputFile, filter)
	}

	return nil
}

// StopPCAPCapture stops the server capture. It also succeeds when no capture was started.
func (s *Server) StopPCAPCapture() error {
	if s.pcapCapture == nil {
		return nil
	}

	if err := s.pcapCapture.StopLiveCapture(); err != nil {
		return fmt.Errorf("failed to stop PCAP capture: %w", err)
	}

	if s.verbose {
		packetCount, fileSize := s.pcapCapture.GetStats()
		log.Printf("Stopped server PCAP capture: %d packets, %d bytes written", packetCount, fileSize)
	}

	s.pcapCapture = nil
	return nil
}

// IsPCAPActive reports whether the server is currently capturing packets.
func (s *Server) IsPCAPActive() bool {
	return s.pcapCapture != nil && s.pcapCapture.IsActive()
}

// GetTCPPort returns the actual TCP port the server is listening on
func (s *Server) GetTCPPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcpPort
}

// GetUDPPort returns the actual UDP port the server is listening on
func (s *Server) GetUDPPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udpPort
}

// GetQUICPort returns the actual QUIC port the server is listening on
func (s *Server) GetQUICPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.quicPort
}

// GetTLSPort returns the actual TLS port the server is listening on
func (s *Server) GetTLSPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tlsPort
}

func (s *Server) handleTCPEchoTest(conn net.Conn) {
	if err := json.NewEncoder(conn).Encode(map[string]string{"status": "ready"}); err != nil {
		log.Printf("Error sending TCP echo acknowledgment: %v", err)
		return
	}

	if s.verbose {
		log.Printf("TCP echo test started for %s", conn.RemoteAddr().String())
	}

	for {
		var packet struct {
			Timestamp int64 `json:"timestamp"`
		}

		if err := json.NewDecoder(conn).Decode(&packet); err != nil {
			if s.verbose {
				log.Printf("TCP echo session ended: %v", err)
			}
			break
		}

		response := struct {
			Received  int64 `json:"received"`
			Timestamp int64 `json:"timestamp"`
		}{
			Received:  time.Now().UnixNano(),
			Timestamp: packet.Timestamp,
		}

		if err := json.NewEncoder(conn).Encode(response); err != nil {
			if s.verbose {
				log.Printf("Error sending TCP echo response: %v", err)
			}
			break
		}
	}

	if s.verbose {
		log.Printf("TCP echo test completed for %s", conn.RemoteAddr().String())
	}
}

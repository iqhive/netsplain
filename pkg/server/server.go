package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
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

	useTLS bool

	tlsRequired bool
	tlsCertFile string
	tlsKeyFile  string

	selfSigned  *tls.Certificate
	serverCert  *tls.Certificate
	pcapCapture *pcap.LiveCapture

	caps atomic.Pointer[listenerCaps]

	quicTransport *quic.Transport
	quicConn      *net.UDPConn

	connsMu      sync.Mutex
	conns        map[net.Conn]struct{}
	quicSessions map[*quic.Conn]struct{}
	connsClosed  bool

	dlMu       sync.Mutex
	dlGlobal   int
	dlPerIP    map[netip.Addr]int
	dlCtx      context.Context
	dlCancel   context.CancelFunc
	udpSenders sync.WaitGroup
}

// bindHost returns the configured bind address without IPv6 brackets.
func (s *Server) bindHost() string {
	if len(s.address) > 2 && s.address[0] == '[' && s.address[len(s.address)-1] == ']' {
		return s.address[1 : len(s.address)-1]
	}
	return s.address
}

// hostPort uses net.JoinHostPort to bracket IPv6 literals, accepting both
// "[::]" and "::" as input.
func (s *Server) hostPort(port int) string {
	return net.JoinHostPort(s.bindHost(), strconv.Itoa(port))
}

// udpListenNetwork picks the UDP socket family for the bind address. A
// wildcard address ("0.0.0.0", "::", "[::]") must produce a dual-stack
// socket like the TCP, TLS and QUIC listeners on the same wildcard;
// "udp6" would set IPV6_V6ONLY and cut IPv4 clients off from every
// UDP-based test.
func (s *Server) udpListenNetwork() string {
	ip := net.ParseIP(s.bindHost())
	switch {
	case ip == nil, ip.IsUnspecified():
		return "udp"
	case ip.To4() == nil:
		return "udp6"
	default:
		return "udp4"
	}
}

// desiredUDPSocketBuffer is the requested UDP receive queue capacity.
// High-rate traffic needs enough headroom between reads; the kernel may
// grant less than requested.
const desiredUDPSocketBuffer = 8 * 1024 * 1024

// applyUDPSocketBuffers requests UDP buffers and reports the granted sizes.
// Linux can clamp SO_RCVBUF to net.core.rmem_max without an error. Warn on a
// shortfall and name the sysctl so receive-queue drops can be distinguished
// from path loss.
func applyUDPSocketBuffers(conn *net.UDPConn) {
	if err := conn.SetReadBuffer(desiredUDPSocketBuffer); err != nil {
		iqlog.Warnf("Could not set UDP receive buffer to %d bytes: %v", desiredUDPSocketBuffer, err)
	}
	if err := conn.SetWriteBuffer(desiredUDPSocketBuffer); err != nil {
		iqlog.Warnf("Could not set UDP send buffer to %d bytes: %v", desiredUDPSocketBuffer, err)
	}

	effective, ok := common.UDPReceiveBufferBytes(conn)
	if !ok {
		return
	}

	usable := effective / 2
	if usable >= desiredUDPSocketBuffer {
		iqlog.Debugf("UDP receive buffer: %d bytes", usable)
		return
	}
	iqlog.Warnf("UDP receive buffer is %d bytes, well below the %d requested: high-rate UDP tests will report loss that is this host dropping packets in its socket queue, not the network. Raise it with: sysctl -w net.core.rmem_max=%d",
		usable, desiredUDPSocketBuffer, desiredUDPSocketBuffer)
}

// enableFastOpen applies TCP Fast Open to a plain TCP listener, logs the
// outcome and reports whether it was applied (advertised to clients in
// ServerInfo); platforms without the option stay silent.
func enableFastOpen(listener net.Listener, name string) bool {
	if !isTCPFastOpenSupported() {
		return false
	}
	if err := enableTCPFastOpenListener(listener); err != nil {
		iqlog.Warnf("Warning: Failed to enable TCP Fast Open on %s listener: %v", name, err)
		return false
	}
	iqlog.Infof("TCP Fast Open enabled on %s listener", name)
	return true
}

// listenTCP opens a plain TCP listener for the TCP and TLS test ports.
// Since Go 1.24 net.Listen creates an MPTCP socket on Linux, whose accepted
// connections fall back to TCP one by one underneath it. An MPTCP listener
// rejects the TCP options it does not mirror to its subflows - TCP_SAVE_SYN
// always, TCP_FASTOPEN on kernels before 6.2 - and a TCP measurement
// endpoint should measure TCP itself rather than a fallback path below an
// MPTCP socket. Clients never dial MPTCP, so nothing they see changes.
func listenTCP(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// enableSavedSYN applies TCP_SAVE_SYN to a listener (see conninfo_linux.go)
// and reports whether it was applied. A failure only costs the SYN in
// ServerConnInfo, so it is logged at debug level.
func enableSavedSYN(listener net.Listener, name string) bool {
	if err := enableSaveSYN(listener); err != nil {
		iqlog.Debugf("TCP_SAVE_SYN not enabled on %s listener: %v", name, err)
		return false
	}
	return true
}

// warnFastOpenServerDisabled logs, once per Start, when this kernel will
// not accept TCP Fast Open: the listener option still succeeds, but every
// client's SYN data is then ignored and its TFO tests silently measure a
// normal handshake.
func warnFastOpenServerDisabled() {
	if msg := fastOpenServerDisabledWarning(common.ReadFastOpenHostInfo()); msg != "" {
		iqlog.Warnf("%s", msg)
	}
}

// fastOpenServerDisabledWarning is the warning for fo, or "" when the
// kernel accepts TFO or its setting is unknown.
func fastOpenServerDisabledWarning(fo common.FastOpenHostInfo) string {
	if fo.ServerEnabled == nil || *fo.ServerEnabled {
		return ""
	}

	hint := strings.TrimPrefix(fo.ServerFixHint(), "on the server: ")
	return fmt.Sprintf("TCP Fast Open: this kernel will not accept TFO (net.ipv4.tcp_fastopen=%d lacks 0x2); clients fall back to a normal handshake. Fix: %s",
		fo.Sysctl, hint)
}

// startTLSListener opens the TLS-over-TCP listener: a raw TCP socket with
// TCP Fast Open and TCP_SAVE_SYN applied, wrapped in TLS 1.3. On error
// nothing is left open. Callers hold s.mu.
func (s *Server) startTLSListener(caps *listenerCaps) error {
	cert, source, err := s.loadServerCertificate()
	if err != nil {
		return err
	}

	rawTLSListener, err := listenTCP(s.hostPort(s.tlsPort))
	if err != nil {
		return fmt.Errorf("failed to start TLS listener: %w", err)
	}
	caps.fastOpenTLS = enableFastOpen(rawTLSListener, "TLS")
	enableSavedSYN(rawTLSListener, "TLS")
	s.tlsListener = tls.NewListener(rawTLSListener, tlsListenerConfig(cert))
	s.serverCert = &cert

	if s.tlsPort == 0 {
		s.tlsPort = rawTLSListener.Addr().(*net.TCPAddr).Port
	}
	caps.tlsPort = s.tlsPort
	iqlog.Infof("TLS listener on %s (%s)", rawTLSListener.Addr(), source)
	return nil
}

// closeTLSListener closes the TLS listener, if any, and forgets it so
// TLSListening reports the truth after a failed Start or a Stop. The accept
// loop holds its own reference and exits on the close. Callers hold s.mu.
func (s *Server) closeTLSListener() {
	if s.tlsListener != nil {
		_ = s.tlsListener.Close()
		s.tlsListener = nil
	}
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

	tcpListener, err := listenTCP(s.hostPort(s.tcpPort))
	if err != nil {
		return fmt.Errorf("failed to start TCP listener: %w", err)
	}
	s.tcpListener = tcpListener

	if s.tcpPort == 0 {
		s.tcpPort = tcpListener.Addr().(*net.TCPAddr).Port
	}

	caps := &listenerCaps{hostCounters: common.ReadHostCounters().OK}
	caps.fastOpenTCP = enableFastOpen(tcpListener, "TCP")
	caps.savedSYN = enableSavedSYN(tcpListener, "TCP")
	warnFastOpenServerDisabled()

	s.serverCert = nil
	if s.useTLS {
		if err := s.startTLSListener(caps); err != nil {
			if s.tlsRequired {
				s.tcpListener.Close()
				return err
			}
			iqlog.Warnf("TLS listener disabled: %v (TLS tests will be skipped by clients; use --use-tls to make this fatal)", err)
		}
	}

	udpNetwork := s.udpListenNetwork()
	udpAddr, err := net.ResolveUDPAddr(udpNetwork, s.hostPort(s.udpPort))
	if err != nil {
		s.tcpListener.Close()
		s.closeTLSListener()
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	udpConn, err := net.ListenUDP(udpNetwork, udpAddr)
	if err != nil {
		s.tcpListener.Close()
		s.closeTLSListener()
		return fmt.Errorf("failed to start UDP listener: %w", err)
	}
	s.udpConn = udpConn
	applyUDPSocketBuffers(udpConn)

	if err := s.enableRecvTOS(udpConn, udpNetwork); err != nil {
		iqlog.Warnf("Warning: Failed to enable per-packet TOS reception: %v", err)
	}

	if s.udpPort == 0 {
		s.udpPort = udpConn.LocalAddr().(*net.UDPAddr).Port
	}

	if err := s.handleQUICConnections(); err != nil {
		s.tcpListener.Close()
		s.closeTLSListener()
		s.udpConn.Close()
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}

	s.connsMu.Lock()
	s.connsClosed = false
	s.connsMu.Unlock()

	s.dlCtx, s.dlCancel = context.WithCancel(context.Background())
	s.caps.Store(caps)
	s.running = true

	go s.handleTCPConnections(s.tcpListener, false)
	if s.tlsListener != nil {
		go s.handleTCPConnections(s.tlsListener, true)
	}
	go s.handleUDPPackets(udpConn, s.dlCtx)

	logMsg := fmt.Sprintf("NetSplain server started on %s:%d (TCP)", s.address, s.tcpPort)
	if s.tlsListener != nil {
		logMsg += fmt.Sprintf(", %s:%d (TLS)", s.address, s.tlsPort)
	}
	logMsg += fmt.Sprintf(", %s:%d (UDP), %s:%d (QUIC)", s.address, s.udpPort, s.address, s.quicPort)
	iqlog.Infof("%s", logMsg)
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

	if s.dlCancel != nil {
		s.dlCancel()
	}
	s.caps.Store(nil)

	if s.tcpListener != nil {
		s.tcpListener.Close()
	}

	s.closeTLSListener()

	if s.udpConn != nil {
		s.udpConn.Close()
	}

	s.udpSenders.Wait()

	if s.quicListener != nil {
		s.quicListener.Close()
	}

	s.closeConns()

	if s.quicTransport != nil {
		_ = s.quicTransport.Close()
		s.quicTransport = nil
	}
	if s.quicConn != nil {
		_ = s.quicConn.Close()
		s.quicConn = nil
	}

	iqlog.Infof("NetSplain server stopped")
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
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
				return
			}
			iqlog.Errorf("Error accepting %s connection: %v", protocol, err)

			time.Sleep(acceptErrorBackoff)
			continue
		}

		if !s.trackConn(conn) {
			_ = conn.Close()
			return
		}
		go func() {
			defer s.untrackConn(conn)
			s.handleTCPConnection(conn)
		}()
	}
}

// acceptErrorBackoff is the pause after a failed Accept.
const acceptErrorBackoff = 50 * time.Millisecond

// closeDrainTimeout bounds how long a finished upload handler waits for the
// client's half-close before closing the socket.
const closeDrainTimeout = 2 * time.Second

// halfCloseConn shuts the write side of a TCP or TLS connection.
func halfCloseConn(conn net.Conn) {
	switch v := conn.(type) {
	case *net.TCPConn:
		if err := v.CloseWrite(); err != nil {
			iqlog.Debugf("Error closing write side of TCP connection: %v", err)
		}
	case *tls.Conn:
		_ = v.CloseWrite()
	}
}

// drainUntilEOF reads and discards from conn until the peer half-closes, an
// error occurs or limit elapses.
func drainUntilEOF(conn net.Conn, limit time.Duration) {
	_ = conn.SetReadDeadline(time.Now().Add(limit))
	buf := make([]byte, 32*1024)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// maxTestDurationSeconds caps the client-supplied test duration so a single
// connection cannot pin a handler goroutine indefinitely.
const maxTestDurationSeconds = common.MaxTestDurationSeconds

// trackConn registers an accepted connection for Stop(). It reports false
// once Stop() has closed the tracked set; the caller must close the
// connection instead of serving it.
func (s *Server) trackConn(conn net.Conn) bool {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.connsClosed {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	s.conns[conn] = struct{}{}
	return true
}

func (s *Server) untrackConn(conn net.Conn) {
	s.connsMu.Lock()
	delete(s.conns, conn)
	s.connsMu.Unlock()
}

func (s *Server) trackQUIC(session *quic.Conn) bool {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.connsClosed {
		return false
	}
	if s.quicSessions == nil {
		s.quicSessions = make(map[*quic.Conn]struct{})
	}
	s.quicSessions[session] = struct{}{}
	return true
}

func (s *Server) untrackQUIC(session *quic.Conn) {
	s.connsMu.Lock()
	delete(s.quicSessions, session)
	s.connsMu.Unlock()
}

func (s *Server) closeConns() {
	s.connsMu.Lock()
	s.connsClosed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.conns = nil
	sessions := make([]*quic.Conn, 0, len(s.quicSessions))
	for session := range s.quicSessions {
		sessions = append(sessions, session)
	}
	s.quicSessions = nil
	s.connsMu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
	for _, session := range sessions {
		_ = session.CloseWithError(0, "server stopped")
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (s *Server) handleTCPConnection(conn net.Conn) {
	defer conn.Close()

	diag := s.beginConnDiag(conn)

	clientAddr := conn.RemoteAddr().String()

	connectionStart := time.Now()

	iqlog.Debugf("New TCP connection from %s", clientAddr)

	var testParams struct {
		Type        common.TestType `json:"type"`
		Size        common.TestSize `json:"size"`
		Parallel    int             `json:"parallel"`
		Duration    int             `json:"duration"`
		BufferSize  int             `json:"buffer-size"`
		UseFastOpen bool            `json:"use-fast-open,omitempty"`
		MTUHint     int             `json:"mtu-hint,omitempty"`
		Mode        string          `json:"mode,omitempty"`

		DownloadDuration int `json:"download-duration,omitempty"`

		WantInfo bool `json:"want-info,omitempty"`

		UploadEOF bool `json:"upload-eof,omitempty"`
	}

	paramsReader := &countingReader{r: conn}
	decoder := json.NewDecoder(io.LimitReader(paramsReader, maxControlSessionBytes))

	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		iqlog.Errorf("Error setting read deadline: %v", err)
	}
	if err := decoder.Decode(&testParams); err != nil {
		switch {
		case errors.Is(err, io.EOF):

			iqlog.Debugf("Connection from %s closed before sending test parameters", clientAddr)
		case paramsReader.n == 0 && errors.Is(err, syscall.ECONNRESET):

			iqlog.Debugf("Connection from %s reset before sending test parameters", clientAddr)
		default:
			iqlog.Errorf("Error decoding test parameters: %v", err)
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if testParams.Type == common.ProbeTest {
		iqlog.Debugf("Fast Open probe from %s (want-info=%v)", clientAddr, testParams.WantInfo)
		if !testParams.WantInfo {
			_ = json.NewEncoder(conn).Encode(map[string]string{"status": "ready"})
			return
		}

		probeConn := diag.finish(conn)

		_ = json.NewEncoder(conn).Encode(common.ProbeReply{Status: "ready", ServerInfo: s.serverInfo(probeConn)})
		return
	}

	if testParams.Duration > maxTestDurationSeconds {
		testParams.Duration = maxTestDurationSeconds
	}
	if testParams.Duration < 0 {
		testParams.Duration = 0
	}

	bidir := testParams.Mode == common.TCPBidirMode
	downloadDuration := testParams.DownloadDuration
	if downloadDuration <= 0 {
		downloadDuration = testParams.Duration
	}
	if downloadDuration > maxTestDurationSeconds {
		downloadDuration = maxTestDurationSeconds
	}
	if downloadDuration < 1 {
		downloadDuration = 1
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
		s.handleTCPEchoTest(conn, decoder)
		return
	}

	iqlog.Debugf("%s test started: Size=%s, Parallel=%d, Duration=%ds, Buffer=%dKB, FastOpen=%v, MTUHint=%d, Bidir=%v, DownloadDuration=%ds",
		testTypeStr, tcpParams.Size, tcpParams.Parallel, tcpParams.Duration, tcpParams.BufferSize, tcpParams.UseFastOpen, tcpParams.MTUHint, bidir, downloadDuration)

	diag.startBaseline()

	ack := map[string]string{"status": "ready"}
	if testParams.UploadEOF {
		ack["upload-eof"] = "true"
	}
	if testParams.Mode == "download" {
		tcpCongestionAck(ack, common.LocalTCPCongestion(conn, common.CCSideServer))
	}
	if err := json.NewEncoder(conn).Encode(ack); err != nil {
		iqlog.Errorf("Error sending acknowledgment: %v", err)
		return
	}
	if testParams.Mode == "download" {
		if tcpConn, ok := conn.(*net.TCPConn); ok && testParams.BufferSize > 0 {
			_ = tcpConn.SetWriteBuffer(testParams.BufferSize * 1024)
		}
		startTime := time.Now()
		bytesSent := int64(0)

		buf := make([]byte, 64*1024)
		_, _ = rand.Read(buf)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(tcpParams.Duration)*time.Second)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				endTime := time.Now()
				duration := time.Since(startTime).Seconds()
				result := common.TestResult{
					Type:              testParams.Type,
					Size:              tcpParams.Size,
					Parallel:          tcpParams.Parallel,
					StartTime:         startTime,
					EndTime:           endTime,
					Duration:          duration,
					BytesSent:         bytesSent,
					MTUHint:           tcpParams.MTUHint,
					ServerConn:        diag.finish(conn),
					CongestionControl: common.LocalTCPCongestion(conn, common.CCSideServer),
				}
				if fa := result.ServerConn.FastOpenAccepted; fa != nil {
					result.FastOpenSuccessful = *fa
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

				if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
					iqlog.Errorf("Error setting write deadline: %v", err)
				}
				n, err := conn.Write(buf)
				bytesSent += int64(n)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						if _, isTLS := conn.(*tls.Conn); isTLS {
							return
						}
						continue
					}
					return
				}
			}
		}
	}

	if tcpParams.BufferSize > 0 {
		bufSize := tcpParams.BufferSize * 1024
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			if err := tcpConn.SetReadBuffer(bufSize); err != nil {
				iqlog.Errorf("Error setting read buffer size: %v", err)
			}
		}
	}

	startTime := time.Now()
	firstByteTime := time.Time{}
	bytesReceived := int64(0)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(tcpParams.Duration)*time.Second)
	defer cancel()

	buffer := make([]byte, 64*1024)

	sendResult := func() {
		endTime := time.Now()
		duration := time.Since(startTime).Seconds()

		iqlog.Debugf("%s test completed: Size=%s, Parallel=%d, Duration=%.2fs, Received=%.2f MB, Average Speed=%s",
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

		result.ServerConn = diag.finish(conn)

		switch fa := result.ServerConn.FastOpenAccepted; {
		case fa != nil:
			result.FastOpenSuccessful = *fa

		case tcpParams.UseFastOpen:
			result.FastOpenSuccessful = !firstByteTime.IsZero() && firstByteTime.Sub(connectionStart) < 5*time.Millisecond
		}
		if tcpParams.UseFastOpen {
			result.FastOpenDataSent = bytesReceived // Server perspective: data received
			iqlog.Debugf("Fast Open detection: first byte at %v after connection, detected=%v",
				firstByteTime.Sub(connectionStart), result.FastOpenSuccessful)
		}

		if !firstByteTime.IsZero() {
			result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000
		}

		switch err := json.NewEncoder(conn).Encode(result); {
		case err != nil:
			iqlog.Errorf("Error sending result: %v", err)

		case bidir:

			s.tcpDownloadPhase(conn, tcpParams, testParams.Type, downloadDuration, diag)
			return
		}

		halfCloseConn(conn)
		drainUntilEOF(conn, closeDrainTimeout)
	}

	for {
		select {
		case <-ctx.Done():
			if testParams.UploadEOF {
				deadline := time.Now().Add(5 * time.Second)
				_ = conn.SetReadDeadline(deadline)
				for time.Now().Before(deadline) {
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
			}
			sendResult()
			return

		default:
			if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				iqlog.Errorf("Error setting read deadline: %v", err)
			}

			n, err := conn.Read(buffer)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}

				if err == io.EOF {
					iqlog.Debugf("Client %s finished sending, received %d bytes", clientAddr, bytesReceived)
					sendResult()
					return
				}

				iqlog.Errorf("Error reading from TCP connection: %v", err)
				return
			}

			if bytesReceived == 0 && n > 0 {
				firstByteTime = time.Now()
			}

			bytesReceived += int64(n)
		}
	}
}

// maxBurstSequence and maxBurstIndex bound the wire-supplied burst position
// and burst number accepted into per-session bookkeeping (a burst holds at
// most 64 DSCP values; the client sends at most a few hundred bursts).
const (
	maxBurstSequence = 4096
	maxBurstIndex    = 1 << 20
)

// Per-session bounds on the burst bookkeeping an unauthenticated sender can
// grow. A legitimate burst holds one packet per tested DSCP value (at most
// 64) and a run has num-dscp-packets bursts, so these caps sit far above
// real traffic while keeping the ordering analysis, which is quadratic in
// the packets of one burst, to a few million comparisons at worst. Without
// the per-burst cap 65536 forged packets sharing one burst index stalled the
// single UDP goroutine for about ten seconds.
const (
	maxBurstPacketsPerSession = common.MaxQoSBurstPackets
	maxBurstRecordsPerBurst   = 256
	maxBurstsPerSession       = 1024
)

// maxUDPSessions bounds the per-source session table: a spoofed-source
// flood evicts an existing session instead of growing memory without limit.
const maxUDPSessions = 4096

// finishedSessionTTL is how long a completed UDP session (and its cached
// result) is retained for duplicate control packets.
const finishedSessionTTL = 30 * time.Second

// recvTOSOOBBufferLen is the size of the reusable ancillary-data buffer used
// with ReadMsgUDP. A single IP_RECVTOS or IPV6_TCLASS control message needs
// at most ~32 bytes on the supported platforms; 64 leaves ample headroom.
const recvTOSOOBBufferLen = 64

// udpNetworkName returns "udp6" when the server's UDP socket is IPv6, or
// "udp4" otherwise.
func (s *Server) udpNetworkName() string {
	return udpNetworkOf(s.udpConn)
}

func udpNetworkOf(conn *net.UDPConn) string {
	if conn.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		return "udp6"
	}
	return "udp4"
}

// udpSession is the per-source state of one UDP, QoS or QoS burst test. The
// embedded UDPReceiveStats is the same receiver accounting the client applies
// to a download leg, so both directions of a test are judged by one set of
// rules (loss, reordering, payload corruption, jitter).
type udpSession struct {
	common.UDPReceiveStats
	addr           netip.AddrPort
	startTime      time.Time
	lastPacketTime time.Time
	isQoSTest      bool
	dscpReceived   int
	dscpSent       int
	burstRecvSeq   map[int]int
	burstPackets   []common.PacketInfo
	dscpMatch      map[int]*common.DSCPMatchStat
	// finalResult caches the JSON result sent for the control packet
	// so a retransmitted control packet (the client retries over the
	// lossy path under test) receives the same answer instead of a
	// fresh, empty session's result.
	finalResult []byte
	// burstSeen outlives the burst bookkeeping (cleared once the result is
	// sent) so a burst session is still refused a download afterwards.
	burstSeen bool
	// dl is the download leg, once the source has asked for one.
	dl *udpDownloadState
}

// observeData accounts one received data packet. A QoS burst packet only
// adds to the byte and packet totals: its sequence field is a position
// inside the burst and reordering is the very signal that test measures, so
// the gap, timestamp and checksum rules would misread it as loss or
// corruption. The first packet of a session still seeds the sequence mark
// whichever kind it is, as it always has.
func (u *udpSession) observeData(addr netip.AddrPort, seq, flags uint32, pkt []byte, now time.Time) {
	if flags&common.FlagQoSBurst != 0 {
		if u.Started() {
			u.Bytes += int64(len(pkt))
			u.Packets++
			u.LastAt = now
			return
		}
		flags = 0
	}
	mark, gaps, bad := u.ExpectedSeq, u.NeverArrived+u.OutOfOrder, u.PayloadCorrupted
	u.Observe(seq, flags, pkt, now)
	if u.NeverArrived+u.OutOfOrder != gaps {
		iqlog.Debugf("Out-of-sequence packet from %s: high-water %d, got %d", addr, mark, seq)
	}
	if u.PayloadCorrupted != bad {
		iqlog.Debugf("Payload checksum mismatch from %s: seq %d", addr, seq)
	}
}

// handleUDPPackets is the single receive loop of the UDP listener. dlCtx is
// the download context of the Start that spawned it, passed in rather than
// read from the Server so a later restart cannot race with this loop.
func (s *Server) handleUDPPackets(conn *net.UDPConn, dlCtx context.Context) {
	sessions := make(map[netip.AddrPort]*udpSession)
	var sessionsMu sync.Mutex
	network := udpNetworkOf(conn)

	cleanupDone := make(chan struct{})
	defer close(cleanupDone)

	defer func() {
		sessionsMu.Lock()
		dropAllUDPSessions(sessions)
		sessionsMu.Unlock()
	}()

	go func() {
		janitor := time.NewTicker(5 * time.Second)
		defer janitor.Stop()
		for {
			select {
			case <-cleanupDone:
				return
			case <-janitor.C:
			}

			sessionsMu.Lock()
			now := time.Now()
			for id, session := range sessions {
				switch {
				case now.Sub(session.lastPacketTime) > finishedSessionTTL:
					dropUDPSession(sessions, id)
					iqlog.Debugf("Removed inactive UDP session from %s", id)
				case session.dl != nil && session.dl.expired(now):

					session.dl = nil
				}
			}
			sessionsMu.Unlock()
		}
	}()

	buffer := make([]byte, 65536)

	oob := make([]byte, recvTOSOOBBufferLen)
	mtuResponse := make([]byte, 4)
	binary.BigEndian.PutUint32(mtuResponse[0:4], 1)

	for {
		n, oobn, msgFlags, addr, err := conn.ReadMsgUDPAddrPort(buffer, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}

			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
				return
			}

			iqlog.Errorf("Error reading UDP packet: %v", err)
			continue
		}

		if n < 8 {
			continue
		}

		now := time.Now()
		// The UDP header starts with a sequence number and a flags word.
		seq := binary.BigEndian.Uint32(buffer[0:4])
		flags := binary.BigEndian.Uint32(buffer[4:8]) // bit 0 marks the end of a throughput run

		if flags&common.FlagUDPMTUProbe != 0 {
			iqlog.Debugf("MTU test packet received from %s, size: %d bytes", addr, n)
			if _, err := conn.WriteToUDPAddrPort(mtuResponse, addr); err != nil {
				iqlog.Errorf("Error sending MTU test response to %s: %v", addr, err)
			}
			continue
		}

		if flags&common.FlagUDPDownloadAny != 0 {
			sessionsMu.Lock()
			s.handleUDPDownloadControl(dlCtx, conn, sessions, addr, flags, buffer[:n], now)
			sessionsMu.Unlock()
			continue
		}

		isControl := flags&common.FlagUDPControl != 0

		sessionsMu.Lock()
		session, exists := sessions[addr]

		switch {
		case !exists:
			if isControl {
				if n >= common.MinUnsolicitedControlLen {
					empty := &udpSession{addr: addr, startTime: now, lastPacketTime: now}
					s.sendUDPResult(conn, empty, buffer[:n], now, oob[:oobn], msgFlags, network)
				}
				sessionsMu.Unlock()
				continue
			}
			if len(sessions) >= maxUDPSessions {
				evictUDPSession(sessions)
			}
			session = &udpSession{addr: addr, startTime: now, lastPacketTime: now}
			sessions[addr] = session

			iqlog.Debugf("New UDP session from %s", addr)

		default:
			session.lastPacketTime = now
		}
		if !isControl {
			session.observeData(addr, seq, flags, buffer[:n], now)
		}

		if flags&common.FlagQoSBurst != 0 {
			session.burstSeen = true
			if n >= 24 {
				burstIdx := int(binary.BigEndian.Uint32(buffer[8:12]))
				dscpVal := int(binary.BigEndian.Uint32(buffer[12:16]))
				uniqID := binary.BigEndian.Uint64(buffer[16:24])

				dscpValid := dscpVal >= 0 && dscpVal <= 63 && seq < maxBurstSequence && burstIdx >= 0 && burstIdx < maxBurstIndex

				if dscpValid {
					if session.burstRecvSeq == nil {
						session.burstRecvSeq = make(map[int]int)
					}
					recvSeq, seen := session.burstRecvSeq[burstIdx]
					if seen || len(session.burstRecvSeq) < maxBurstsPerSession {
						session.burstRecvSeq[burstIdx] = recvSeq + 1
						if recvSeq < maxBurstRecordsPerBurst && len(session.burstPackets) < maxBurstPacketsPerSession {
							session.burstPackets = append(session.burstPackets, common.PacketInfo{
								ID:         uniqID,
								DSCP:       dscpVal,
								BurstIndex: burstIdx,
								SendSeq:    int(seq),
								RecvSeq:    recvSeq,
							})

							if session.dscpMatch == nil {
								session.dscpMatch = make(map[int]*common.DSCPMatchStat)
							}
							parseOOB := oob[:oobn]
							if oobTruncated(msgFlags) {
								parseOOB = nil
							}
							wireDSCP, wireKnown := parseRecvTOS(parseOOB, network)
							common.UpdateDSCPMatch(session.dscpMatch, dscpVal, wireDSCP, wireKnown)
						}
					}
				}
			}
			_, _ = conn.WriteToUDPAddrPort(buffer[:n], addr)
			sessionsMu.Unlock()
			continue
		}

		if isControl {
			switch {
			case n < common.MinUnsolicitedControlLen:

			case session.finalResult != nil:

				_, _ = conn.WriteToUDPAddrPort(session.finalResult, addr)

			default:
				s.sendUDPResult(conn, session, buffer[:n], now, oob[:oobn], msgFlags, network)

				session.burstPackets = nil
				session.burstRecvSeq = nil
				session.dscpMatch = nil
			}
		}

		sessionsMu.Unlock()
	}
}

// sendUDPResult builds the end-of-test result for the control packet pkt,
// sends it to the session's source and caches it on the session for
// retransmitted control packets. oobData is the ancillary data received with
// the control packet.
func (s *Server) sendUDPResult(conn *net.UDPConn, session *udpSession, pkt []byte, now time.Time, oobData []byte, msgFlags int, network string) {
	var testType common.TestType = common.UDPTest

	if len(pkt) >= 16 {
		dscpSent := int(binary.BigEndian.Uint32(pkt[12:16]))
		if dscpSent >= 0 && dscpSent <= 63 {
			session.isQoSTest = true
			session.dscpSent = dscpSent
			testType = common.QoSTest

			if oobTruncated(msgFlags) {
				oobData = nil
			}
			switch wireDSCP, known := parseRecvTOS(oobData, network); {
			case known:
				session.dscpReceived = wireDSCP

			default:
				session.dscpReceived = -1 // Unknown/failed to detect
			}
		}
	}

	result := common.TestResult{
		Type:      testType,
		StartTime: session.startTime,
		EndTime:   now,
		Duration:  now.Sub(session.startTime).Seconds(),
	}

	if len(pkt) >= 12 && !session.burstSeen {
		if claimed := binary.BigEndian.Uint32(pkt[8:12]); claimed > session.ExpectedSeq {
			session.NeverArrived += int64(claimed - session.ExpectedSeq)
		}
	}
	session.Apply(&result)

	if session.isQoSTest {
		result.DSCPSent = session.dscpSent
		result.DSCPReceived = session.dscpReceived

		result.DSCPRemarked = session.dscpReceived >= 0 && session.dscpSent != session.dscpReceived
	}

	if len(pkt) >= 12 {
		result.PacketLoss = session.LossPct(binary.BigEndian.Uint32(pkt[8:12]))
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

		stats := make([]common.DSCPMatchStat, 0, len(session.dscpMatch))
		for _, st := range session.dscpMatch {
			stats = append(stats, *st)
		}
		sort.Slice(stats, func(i, j int) bool { return stats[i].DSCP < stats[j].DSCP })
		result.QoSResults["dscp_match"] = common.EncodeDSCPMatch(stats)

		result.DSCPSent = -1
		result.DSCPReceived = -1
		result.DSCPRemarked = false
	}

	resultBytes, err := json.Marshal(result)
	if err != nil {
		iqlog.Errorf("Error encoding UDP result: %v", err)
		return
	}
	if _, err := conn.WriteToUDPAddrPort(resultBytes, session.addr); err != nil {
		iqlog.Errorf("Error sending UDP result: %v", err)
	}
	session.finalResult = resultBytes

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
		iqlog.Debugf("QoS test completed for %s: Duration=%.2fs, Received=%.2f MB, Throughput=%s, Packets=%d, Lost=%d OutOfOrder=%d PayloadCorrupted=%d, Loss=%s, DSCP=%s",
			session.addr, result.Duration, float64(result.BytesReceived)/1024/1024,
			common.FormatThroughputDual(result.BytesReceived, result.Duration), result.PacketsReceived, result.PacketsLost, result.PacketsReordered, result.PayloadCorrupted, packetLossStr, dscpStatus)

	default:
		iqlog.Debugf("UDP test completed for %s: Duration=%.2fs, Received=%.2f MB, Throughput=%s, Packets=%d, Lost=%d OutOfOrder=%d PayloadCorrupted=%d, Loss=%s, Jitter=%.3fms",
			session.addr, result.Duration, float64(result.BytesReceived)/1024/1024,
			common.FormatThroughputDual(result.BytesReceived, result.Duration), result.PacketsReceived, result.PacketsLost, result.PacketsReordered, result.PayloadCorrupted, packetLossStr, result.MeanJitter)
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
	filter := pcap.GenerateCaptureFilter(pcap.FilterOptions{
		TCPPort: s.tcpPort, TLSPort: s.tlsPort, UDPPort: s.udpPort, QUICPort: s.quicPort,
		ServerAddr: s.address, EnabledTests: enabledTestStrings,
	})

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

	deviceName := liveCapture.DeviceName()
	if deviceName == "" {
		deviceName = "unknown"
	}
	iqlog.Infof("Started server PCAP capture to %s on %s with filter: %s", outputFile, deviceName, filter)

	return nil
}

// StopPCAPCapture stops the server capture. It also succeeds when no capture was started.
func (s *Server) StopPCAPCapture() error {
	if s.pcapCapture == nil {
		return nil
	}

	capture := s.pcapCapture
	s.pcapCapture = nil

	if err := capture.StopLiveCapture(); err != nil {
		return fmt.Errorf("failed to stop PCAP capture: %w", err)
	}

	packetCount, fileSize := capture.GetStats()
	iqlog.Infof("Stopped server PCAP capture: %d packets, %d bytes written", packetCount, fileSize)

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

// SetTLSRequired makes Start fail when the TLS listener cannot be opened
// (--use-tls). Without it the TLS listener, which NewServer's useTLS
// argument turns on, is best effort: Start warns and serves without TLS.
// It must be called before Start.
func (s *Server) SetTLSRequired(required bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tlsRequired = required
}

// TLSListening reports whether the TLS listener is open. GetTLSPort keeps
// returning the configured port either way.
func (s *Server) TLSListening() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tlsListener != nil
}

// maxControlSessionBytes bounds the bytes a control/echo session may feed
// the JSON decoder (a 10-minute probe session uses well under 1 MiB).
const maxControlSessionBytes = 16 << 20

// Handle TCP echo tests (used for bufferbloat latency testing). decoder is
// the session's (bounded) JSON decoder: one decoder for the whole session,
// because a json.Decoder buffers ahead of the object it returns and a fresh
// decoder per probe silently discarded any probe that arrived in the same
// TCP segment.
func (s *Server) handleTCPEchoTest(conn net.Conn, decoder *json.Decoder) {
	if err := json.NewEncoder(conn).Encode(map[string]string{"status": "ready"}); err != nil {
		iqlog.Errorf("Error sending TCP echo acknowledgment: %v", err)
		return
	}

	iqlog.Debugf("TCP echo test started for %s", conn.RemoteAddr().String())

	encoder := json.NewEncoder(conn)

	for {
		var packet struct {
			Timestamp int64 `json:"timestamp"`
		}

		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			iqlog.Errorf("Error setting read deadline: %v", err)
		}

		if err := decoder.Decode(&packet); err != nil {
			iqlog.Debugf("TCP echo session ended: %v", err)
			break
		}

		response := struct {
			Received  int64 `json:"received"`
			Timestamp int64 `json:"timestamp"`
		}{
			Received:  time.Now().UnixNano(),
			Timestamp: packet.Timestamp,
		}

		if err := encoder.Encode(response); err != nil {
			iqlog.Errorf("Error sending TCP echo response: %v", err)
			break
		}
	}

	iqlog.Debugf("TCP echo test completed for %s", conn.RemoteAddr().String())
}

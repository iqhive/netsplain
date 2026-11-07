//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type PacketObserver interface {
	Observe(packet gopacket.Packet)
}

// LiveCaptureSupported reports whether this build can capture packets.
func LiveCaptureSupported() bool { return true }

type LiveCapture struct {
	*PacketCapture
	handle *pcap.Handle

	linkType layers.LinkType
	stopChan chan bool

	stopOnce   sync.Once
	handleOnce sync.Once

	handleMu     sync.Mutex
	handleClosed bool

	loopDone chan struct{}
	started  bool

	observersMu sync.RWMutex
	observers   []PacketObserver

	deviceName string

	loopTID  atomic.Int32
	pressure *pressureMonitor

	lastPacketNs atomic.Int64
}

// pcapReadTimeout is the libpcap read timeout: the kernel may hold packets
// back for up to this long before handing them to userspace.
const pcapReadTimeout = 100 * time.Millisecond

// DeviceName returns the name of the interface the live capture opened, or ""
// when the capture has not started. It is a build-agnostic accessor so callers
// do not need to know how the device was selected on each platform.
func (lc *LiveCapture) DeviceName() string {
	lc.mutex.RLock()
	defer lc.mutex.RUnlock()
	return lc.deviceName
}

func NewLiveCapture(config CaptureConfig) (*LiveCapture, error) {
	pc, err := NewPacketCapture(config)
	if err != nil {
		return nil, err
	}

	lc := &LiveCapture{
		PacketCapture: pc,
		stopChan:      make(chan bool),
		loopDone:      make(chan struct{}),
	}

	return lc, nil
}

func (lc *LiveCapture) AddObserver(obs PacketObserver) {
	lc.observersMu.Lock()
	lc.observers = append(lc.observers, obs)
	lc.observersMu.Unlock()
}

// notifyObservers delivers a captured packet to every registered observer
// and reports whether there was one. The packet is only decoded when
// someone observes it, and lazily: the automatic capture has no observer
// and only writes the bytes out. data is a private copy (ReadPacketData),
// and the observers run on the capture goroutine before the ring takes
// it, so the packet wraps it without copying.
func (lc *LiveCapture) notifyObservers(data []byte, ci gopacket.CaptureInfo) bool {
	lc.observersMu.RLock()
	observers := lc.observers
	lc.observersMu.RUnlock()
	if len(observers) == 0 {
		return false
	}
	packet := gopacket.NewPacket(data, lc.linkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	md := packet.Metadata()
	md.CaptureInfo = ci

	md.Truncated = md.Truncated || ci.CaptureLength < ci.Length
	for _, obs := range observers {
		obs.Observe(packet)
	}
	return true
}

// openDevice opens the capture interface: the one that routes to the
// configured peer when known, otherwise loopback if the filter names a
// loopback address, otherwise the first non-loopback interface that opens.
// It returns the handle, the device name and, when none opens, the first
// candidate's error: the interface that routes to the peer comes first,
// and the last one tried is often a pseudo-device (dbus, bluetooth) whose
// error would hide why the real one failed (no permission).
func (lc *LiveCapture) openDevice() (*pcap.Handle, string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return nil, "", fmt.Errorf("failed to find network devices: %w", err)
	}

	var candidates []string
	if name := deviceForPeer(devices, lc.config.Peer); name != "" {
		candidates = append(candidates, name)
	}
	if filterNeedsLoopback(lc.config.Filter) {
		if lo := loopbackDevice(devices); lo != "" {
			candidates = append(candidates, lo)
		}
	}
	for _, device := range devices {
		if isLoopbackDevice(device) || device.Name == "any" {
			continue
		}
		candidates = append(candidates, device.Name)
	}

	var firstErr error
	for _, name := range candidates {
		handle, err := pcap.OpenLive(name, int32(lc.config.snapLen()), true, pcapReadTimeout)
		if err == nil {
			return handle, name, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no capture device found")
	}
	return nil, "", fmt.Errorf("failed to open any network device: %w", firstErr)
}

// deviceForPeer returns the interface owning the kernel-selected source
// address for peer, including loopback for a local peer, or "" if unknown.
func deviceForPeer(devices []pcap.Interface, peer string) string {
	peer = strings.TrimSpace(peer)
	if peer == "" {
		return ""
	}
	host := strings.TrimSuffix(strings.TrimPrefix(peer, "["), "]")
	if h, _, err := net.SplitHostPort(peer); err == nil {
		host = h
	}
	peerIP := net.ParseIP(host)
	if peerIP == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return ""
		}
		peerIP = ips[0]
	}
	if peerIP.IsLoopback() {
		return loopbackDevice(devices)
	}
	conn, err := net.Dial("udp", net.JoinHostPort(peerIP.String(), "9"))
	if err != nil {
		return ""
	}
	local := conn.LocalAddr().(*net.UDPAddr).IP
	conn.Close()
	if local.IsLoopback() {
		return loopbackDevice(devices)
	}
	for _, device := range devices {
		for _, addr := range device.Addresses {
			if addr.IP.Equal(local) {
				return device.Name
			}
		}
	}
	return ""
}

// pcapIfLoopback is PCAP_IF_LOOPBACK in pcap/pcap.h.
const pcapIfLoopback = 0x1

// isLoopbackDevice reports whether a capture device is the loopback
// interface: "lo" on Linux, "lo0" on macOS, \Device\NPF_Loopback for
// Npcap on Windows. libpcap flags it on all three; the address check
// covers a libpcap that does not.
func isLoopbackDevice(d pcap.Interface) bool {
	if d.Flags&pcapIfLoopback != 0 {
		return true
	}
	for _, a := range d.Addresses {
		if a.IP.IsLoopback() {
			return true
		}
	}
	return false
}

// loopbackDevice returns the loopback capture device's name, "" when there
// is none (Npcap installed without loopback support).
func loopbackDevice(devices []pcap.Interface) string {
	for _, d := range devices {
		if isLoopbackDevice(d) {
			return d.Name
		}
	}
	return ""
}

func (lc *LiveCapture) StartLiveCapture() error {
	handle, openedName, err := lc.openDevice()
	if err != nil {
		return err
	}

	if lc.config.Filter != "" {
		if err := handle.SetBPFFilter(lc.config.Filter); err != nil {
			handle.Close()
			return fmt.Errorf("failed to set BPF filter '%s': %w", lc.config.Filter, err)
		}
	}

	lc.SetLinkType(handle.LinkType())
	if err := lc.Start(); err != nil {
		handle.Close()
		return err
	}

	lc.mutex.Lock()
	lc.deviceName = openedName
	lc.started = true
	lc.mutex.Unlock()

	lc.handle = handle
	lc.linkType = handle.LinkType()

	go lc.captureLoop()
	lc.pressure = startPressureMonitor(lc.pressureSample)

	return nil
}

// closeHandle closes the capture handle once; captureLoop's next read then
// returns io.EOF and the loop exits.
func (lc *LiveCapture) closeHandle() {
	lc.handleOnce.Do(func() {
		lc.handleMu.Lock()
		defer lc.handleMu.Unlock()
		lc.handleClosed = true
		if lc.handle != nil {
			lc.handle.Close()
		}
	})
}

// kernelStats returns libpcap's counters for the open handle: packets that
// passed the filter and packets the kernel dropped because the capture's
// buffer was full, both since the handle was opened. ok is false once the
// handle is closed or when libpcap cannot say.
func (lc *LiveCapture) kernelStats() (received, dropped uint32, ok bool) {
	lc.handleMu.Lock()
	defer lc.handleMu.Unlock()
	if lc.handleClosed || lc.handle == nil {
		return 0, 0, false
	}
	st, err := lc.handle.Stats()
	if err != nil || st == nil {
		return 0, 0, false
	}

	return uint32(st.PacketsReceived), uint32(st.PacketsDropped), true
}

// StopLiveCapture drains pending packets, closes the capture handle and
// releases the output file. It is safe to call repeatedly. The kernel gets
// a read timeout to deliver buffered packets before captureLoop exits.
func (lc *LiveCapture) StopLiveCapture() error {
	lc.stopOnce.Do(func() {
		close(lc.stopChan)

		lc.mutex.RLock()
		started := lc.started
		lc.mutex.RUnlock()
		if !started {
			return
		}

		time.Sleep(pcapReadTimeout + 50*time.Millisecond)
		lc.pressure.stop()

		lc.closeHandle()

		select {
		case <-lc.loopDone:
		case <-time.After(drainTimeout):

		}
	})

	return lc.Stop()
}

// Sync flushes packets through the call time and returns the capture files.
// Libpcap delivers blocks when full or after a read timeout. Sync waits for
// a packet stamped after the call, or a read timeout plus margin on quiet
// links, before flushing the ring. This includes pending data and control
// records in post-run analysis.
func (lc *LiveCapture) Sync() ([]string, error) {
	lc.mutex.RLock()
	started := lc.started
	lc.mutex.RUnlock()
	if started {
		lc.awaitDelivery(time.Now(), pcapReadTimeout+50*time.Millisecond)
	}
	return lc.PacketCapture.Sync()
}

// awaitDelivery returns once captureLoop has recorded a packet stamped at
// or after since, the loop has exited, or limit has passed.
func (lc *LiveCapture) awaitDelivery(since time.Time, limit time.Duration) {
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for lc.lastPacketNs.Load() < since.UnixNano() {
		select {
		case <-deadline.C:
			return
		case <-lc.loopDone:
			return
		case <-tick.C:
		}
	}
}

// drainTimeout bounds how long StopLiveCapture waits for captureLoop to
// finish writing after the handle has been closed.
const drainTimeout = 5 * time.Second

func (lc *LiveCapture) captureLoop() {
	defer close(lc.loopDone)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tid := captureThreadID()
	lc.loopTID.Store(tid)
	defer func() {
		lc.loopTID.Store(0)
		releaseCaptureThread(tid)
	}()
	for {
		data, ci, err := lc.handle.ReadPacketData()
		if err != nil {
			if captureReadDone(err) {
				return
			}
			if !captureReadRetry(err) {
				time.Sleep(5 * time.Millisecond)
			}
			continue
		}
		observed := lc.notifyObservers(data, ci)

		if err := lc.capturePacketOwned(data, ci.Timestamp, ci.Length); err != nil {
			continue
		}
		lc.lastPacketNs.Store(ci.Timestamp.UnixNano())
		if !observed && lc.FileFull() {
			lc.closeHandle()
		}
	}
}

// captureReadDone reports whether a ReadPacketData error ends the capture:
// the handle was closed or the source is exhausted.
func captureReadDone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.EBADF) ||
		errors.Is(err, pcap.NextErrorNoMorePackets) || strings.Contains(err.Error(), "use of closed file")
}

// captureReadRetry reports whether a ReadPacketData error is the read
// timeout or another one worth retrying at once.
func captureReadRetry(err error) bool {
	return errors.Is(err, pcap.NextErrorTimeoutExpired) || errors.Is(err, syscall.EAGAIN)
}

// filterNeedsLoopback reports whether a BPF filter targets the loopback
// interface: it names "localhost" or has a "host <addr>" clause whose address
// is a loopback address (127.0.0.0/8 or ::1). Matching is done on parsed
// addresses, not substrings, so an IPv6 host such as 2001:db8::1 (which
// contains "::1") is not mistaken for loopback.
func filterNeedsLoopback(filter string) bool {
	if filter == "" {
		return false
	}
	tokens := strings.FieldsFunc(filter, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '(' || r == ')'
	})
	for i, tok := range tokens {
		switch strings.ToLower(tok) {
		case "localhost":
			return true
		case "host":
			if i+1 >= len(tokens) {
				continue
			}
			if ip := net.ParseIP(tokens[i+1]); ip != nil && ip.IsLoopback() {
				return true
			}
		}
	}
	return false
}

// GenerateAutoFilter is the pre-TLS-port entry point kept for existing
// callers; it delegates to GenerateCaptureFilter, which holds the single
// implementation shared by every platform.
func GenerateAutoFilter(tcpPort, udpPort, quicPort int, serverAddr string, enabledTests []string) string {
	return GenerateCaptureFilter(FilterOptions{
		TCPPort:      tcpPort,
		UDPPort:      udpPort,
		QUICPort:     quicPort,
		ServerAddr:   serverAddr,
		EnabledTests: enabledTests,
	})
}

//go:build linux && cgo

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

const pcapReadTimeout = 100 * time.Millisecond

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
		candidates = append(candidates, "lo")
	}
	for _, device := range devices {
		// Probe individual interfaces for the live link-layer type.
		if device.Name == "lo" || device.Name == "any" {
			continue
		}
		candidates = append(candidates, device.Name)
	}

	var lastErr error
	for _, name := range candidates {
		handle, err := pcap.OpenLive(name, int32(lc.config.snapLen()), true, pcapReadTimeout)
		if err == nil {
			return handle, name, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no capture device found")
	}
	return nil, "", fmt.Errorf("failed to open any network device: %w", lastErr)
}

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
		return "lo"
	}
	conn, err := net.Dial("udp", net.JoinHostPort(peerIP.String(), "9"))
	if err != nil {
		return ""
	}
	local := conn.LocalAddr().(*net.UDPAddr).IP
	conn.Close()
	if local.IsLoopback() {
		return "lo"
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

func (lc *LiveCapture) Sync() ([]string, error) {
	lc.mutex.RLock()
	started := lc.started
	lc.mutex.RUnlock()
	if started {
		lc.awaitDelivery(time.Now(), pcapReadTimeout+50*time.Millisecond)
	}
	return lc.PacketCapture.Sync()
}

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

const drainTimeout = 5 * time.Second

func (lc *LiveCapture) captureLoop() {
	defer close(lc.loopDone)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	lc.loopTID.Store(int32(syscall.Gettid()))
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

func captureReadDone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.EBADF) ||
		errors.Is(err, pcap.NextErrorNoMorePackets) || strings.Contains(err.Error(), "use of closed file")
}

func captureReadRetry(err error) bool {
	return errors.Is(err, pcap.NextErrorTimeoutExpired) || errors.Is(err, syscall.EAGAIN)
}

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

func GenerateAutoFilter(tcpPort, udpPort, quicPort int, serverAddr string, enabledTests []string) string {
	return GenerateCaptureFilter(FilterOptions{
		TCPPort:      tcpPort,
		UDPPort:      udpPort,
		QUICPort:     quicPort,
		ServerAddr:   serverAddr,
		EnabledTests: enabledTests,
	})
}

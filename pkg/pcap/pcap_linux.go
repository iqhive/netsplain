//go:build linux && cgo

package pcap

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

type PacketObserver interface {
	Observe(packet gopacket.Packet)
}

func LiveCaptureSupported() bool { return true }

type LiveCapture struct {
	*PacketCapture
	handle       *pcap.Handle
	packetSource *gopacket.PacketSource

	packets  <-chan gopacket.Packet
	stopChan chan bool

	stopOnce   sync.Once
	handleOnce sync.Once

	loopDone chan struct{}
	started  bool

	observersMu sync.RWMutex
	observers   []PacketObserver

	deviceName string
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

func (lc *LiveCapture) notifyObservers(packet gopacket.Packet) bool {
	lc.observersMu.RLock()
	observers := lc.observers
	lc.observersMu.RUnlock()
	for _, obs := range observers {
		obs.Observe(packet)
	}
	return len(observers) > 0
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
		handle, err := pcap.OpenLive(name, captureSnapLen, true, pcapReadTimeout)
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
	lc.packetSource = gopacket.NewPacketSource(handle, handle.LinkType())

	lc.packetSource.DecodeOptions = gopacket.DecodeOptions{Lazy: true, NoCopy: true}
	lc.packets = lc.packetSource.Packets()

	go lc.captureLoop()

	return nil
}

func (lc *LiveCapture) closeHandle() {
	lc.handleOnce.Do(func() {
		if lc.handle != nil {
			lc.handle.Close()
		}
	})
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
		lc.closeHandle()

		select {
		case <-lc.loopDone:
		case <-time.After(drainTimeout):

			drainPackets(lc.packets, time.Second)
		}
	})

	return lc.Stop()
}

const drainTimeout = 5 * time.Second

func drainPackets(ch <-chan gopacket.Packet, timeout time.Duration) {
	if ch == nil {
		return
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline.C:
			return
		}
	}
}

func (lc *LiveCapture) captureLoop() {
	defer close(lc.loopDone)
	for packet := range lc.packets {
		observed := lc.notifyObservers(packet)

		if err := lc.capturePacketOwned(packet.Data(), packet.Metadata().Timestamp); err != nil {
			continue
		}
		if !observed && lc.FileFull() {
			lc.closeHandle()
		}
	}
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

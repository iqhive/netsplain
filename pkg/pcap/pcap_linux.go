//go:build linux

package pcap

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

type PacketObserver interface {
	Observe(packet gopacket.Packet)
}

type LiveCapture struct {
	*PacketCapture
	handle       *pcap.Handle
	packetSource *gopacket.PacketSource
	stopChan     chan bool
	observers    []PacketObserver
}

func NewLiveCapture(config CaptureConfig) (*LiveCapture, error) {
	pc, err := NewPacketCapture(config)
	if err != nil {
		return nil, err
	}

	lc := &LiveCapture{
		PacketCapture: pc,
		stopChan:      make(chan bool),
	}

	return lc, nil
}

func (lc *LiveCapture) AddObserver(obs PacketObserver) {
	lc.observers = append(lc.observers, obs)
}

func (lc *LiveCapture) StartLiveCapture() error {
	if err := lc.Start(); err != nil {
		return err
	}

	devices, err := pcap.FindAllDevs()
	if err != nil {
		return fmt.Errorf("failed to find network devices: %w", err)
	}

	var handle *pcap.Handle
	needsLoopback := false
	if lc.config.Filter != "" {
		if strings.Contains(lc.config.Filter, "127.0.0.1") || strings.Contains(lc.config.Filter, "::1") || strings.Contains(strings.ToLower(lc.config.Filter), "localhost") {
			needsLoopback = true
		}
	}

	switch {
	case needsLoopback:
		for _, device := range devices {
			if device.Name == "lo" {
				handle, err = pcap.OpenLive(device.Name, 1600, true, 100*time.Millisecond)
				if err == nil {
					break
				}
			}
		}

	default:
		for _, device := range devices {
			// Probe individual interfaces for the live link-layer type.
			if device.Name == "lo" || device.Name == "any" {
				continue
			}
			handle, err = pcap.OpenLive(device.Name, 1600, true, 100*time.Millisecond)
			if err == nil {
				break
			}
		}
	}

	if handle == nil {
		return fmt.Errorf("failed to open any network device")
	}

	if lc.config.Filter != "" {
		if err := handle.SetBPFFilter(lc.config.Filter); err != nil {
			handle.Close()
			return fmt.Errorf("failed to set BPF filter '%s': %w", lc.config.Filter, err)
		}
	}

	lc.handle = handle
	lc.packetSource = gopacket.NewPacketSource(handle, handle.LinkType())

	go lc.captureLoop()

	return nil
}

func (lc *LiveCapture) StopLiveCapture() error {
	if lc.stopChan != nil {
		close(lc.stopChan)
	}

	if lc.handle != nil {
		lc.handle.Close()
		lc.handle = nil
	}

	return lc.Stop()
}

func (lc *LiveCapture) captureLoop() {
	for {
		select {
		case packet := <-lc.packetSource.Packets():
			if packet != nil {
				for _, obs := range lc.observers {
					obs.Observe(packet)
				}
				if err := lc.CapturePacket(packet.Data(), packet.Metadata().Timestamp); err != nil {
					continue
				}
			}
		case <-lc.stopChan:
			return
		}
	}
}

func GenerateAutoFilter(tcpPort, udpPort, quicPort int, serverAddr string, enabledTests []string) string {
	var tcpFilter, udpFilter, quicFilter string

	for _, test := range enabledTests {
		switch test {
		case "tcp", "tcp_fastopen", "tls_fastopen":
			if tcpPort > 0 && tcpFilter == "" {
				tcpFilter = fmt.Sprintf("tcp port %d", tcpPort)
			}
		case "udp":
			if udpPort > 0 && udpFilter == "" {
				udpFilter = fmt.Sprintf("udp port %d", udpPort)
			}
		case "quic":
			if quicPort > 0 && quicFilter == "" {
				quicFilter = fmt.Sprintf("udp port %d", quicPort)
			}
		}
	}

	var filters []string
	if tcpFilter != "" {
		filters = append(filters, tcpFilter)
	}
	if udpFilter != "" {
		filters = append(filters, udpFilter)
	}
	if quicFilter != "" {
		filters = append(filters, quicFilter)
	}

	if serverAddr != "" {
		if ip := net.ParseIP(serverAddr); ip != nil {
			hostFilter := fmt.Sprintf("host %s", serverAddr)
			if len(filters) > 0 {
				return fmt.Sprintf("(%s) and (%s)", strings.Join(filters, " or "), hostFilter)
			}
			return hostFilter
		}
	}

	if len(filters) == 0 {
		return "tcp or udp"
	}

	return strings.Join(filters, " or ")
}

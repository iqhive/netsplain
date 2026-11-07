//go:build !((cgo && (linux || darwin)) || (windows && (386 || amd64)))

package pcap

import (
	"fmt"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

type LiveCapture struct {
	*PacketCapture
	// deviceName mirrors the linux implementation's field so the
	// DeviceName accessor is available on every platform. It is always
	// empty here because live capture is unsupported.
	deviceName string
}

// DeviceName returns the interface the live capture opened. It is always ""
// on platforms without live capture support.
func (lc *LiveCapture) DeviceName() string {
	lc.mutex.RLock()
	defer lc.mutex.RUnlock()
	return lc.deviceName
}

// AddObserver accepts an observer on platforms where live packet capture is unavailable.
func (lc *LiveCapture) AddObserver(_ any) {}

// NewLiveCapture initialises the capture buffer on platforms without a live capture backend.
func NewLiveCapture(config CaptureConfig) (*LiveCapture, error) {
	pc, err := NewPacketCapture(config)
	if err != nil {
		return nil, err
	}

	lc := &LiveCapture{
		PacketCapture: pc,
	}

	return lc, nil
}

// StartLiveCapture returns an error because this platform has no live capture backend.
func (lc *LiveCapture) StartLiveCapture() error {
	return fmt.Errorf("live packet capture not supported on this platform")
}

// StopLiveCapture closes the underlying packet capture.
func (lc *LiveCapture) StopLiveCapture() error {
	return lc.Stop()
}

// CaptureLoad reports nothing: there is no live capture on this platform.
func (lc *LiveCapture) CaptureLoad(from, to time.Time) (common.CaptureLoad, bool) {
	return common.CaptureLoad{}, false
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

// LiveCaptureSupported reports whether this build can capture packets.
func LiveCaptureSupported() bool { return false }

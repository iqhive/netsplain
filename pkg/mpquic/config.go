package mpquic

import (
	"fmt"
	"time"

	mpq "github.com/qoke/mp-quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

// HandshakeTimeout bounds the handshake of an MP-QUIC dial: a closed port
// surfaces only as this idle timeout (ICMP unreachable is not reported).
const HandshakeTimeout = 5 * time.Second

// minRTTBias is the MinRTT scheduler's preference for the fastest path
// (the fork's documented example value).
const minRTTBias = 0.7

// newController returns a multipath controller with the named scheduler,
// wrapped to record each leg's peak congestion window (statsController).
func newController(scheduler string) (*statsController, error) {
	f, err := controllerFactory(scheduler)
	if err != nil {
		return nil, err
	}
	return f(), nil
}

// controllerFactory validates the scheduler and constructs a fresh controller
// for each connection. Config.MultipathControllerFactory retains the wrapper
// that records congestion peaks.
func controllerFactory(scheduler string) (func() *statsController, error) {
	var mk func() mpq.PathScheduler
	switch scheduler {
	case common.MPQUICSchedulerRoundRobin, "":
		mk = func() mpq.PathScheduler { return mpq.NewRoundRobinScheduler() }
	case common.MPQUICSchedulerMinRTT:
		mk = func() mpq.PathScheduler { return mpq.NewMinRTTScheduler(minRTTBias) }
	case common.MPQUICSchedulerLowLatency:
		mk = func() mpq.PathScheduler { return mpq.NewLowLatencyScheduler() }
	default:
		return nil, fmt.Errorf("unknown MP-QUIC scheduler %q", scheduler)
	}
	return func() *statsController { return newStatsController(mpq.NewDefaultMultipathController(mk())) }, nil
}

// baseConfig supplies bulk-transfer stream and connection windows.
// Duplication, reinjection, address advertisement and 0-RTT are disabled.
// The default congestion controller is uncoupled NewReno per path.
// MaxPaths includes the handshake path; initial_max_path_id is MaxPaths-1.
func baseConfig(maxPaths int) *mpq.Config {
	return &mpq.Config{
		HandshakeIdleTimeout:           HandshakeTimeout,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                5 * time.Second,
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		MaxPaths:                       maxPaths,
	}
}

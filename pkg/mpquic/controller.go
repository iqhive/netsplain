package mpquic

import (
	"sync"

	mpq "github.com/qoke/mp-quic-go"
)

// statsController is the fork's DefaultMultipathController with a record
// of each path's highest congestion window and bytes in flight since the
// last leg boundary. The controller itself keeps only the latest values
// (the fork's observer pushes them with every ack-eliciting packet sent or
// acknowledged), and at a leg's end the window has usually drained, so the
// end sample alone says little about how much the path was allowed to
// carry during the leg.
//
// It also keeps the addresses each path was registered with, the fallback
// for a path the connection's own path list (Conn.Paths) no longer holds.
//
// Every other method is the embedded controller's: the fork finds its
// optional interfaces (the path notifications and the packet counters)
// through the promoted methods, including the unexported ones. Only
// RegisterPath, RemovePath and UpdatePathState are wrapped.
type statsController struct {
	*mpq.DefaultMultipathController

	mu    sync.Mutex
	peaks map[mpq.PathID]pathPeak
	infos map[mpq.PathID]mpq.PathInfo
}

// pathPeak is one path's highest congestion window and bytes in flight
// since peaksSince last reset the counters.
type pathPeak struct {
	cwnd, inFlight uint64
}

func newStatsController(c *mpq.DefaultMultipathController) *statsController {
	return &statsController{DefaultMultipathController: c, peaks: map[mpq.PathID]pathPeak{}, infos: map[mpq.PathID]mpq.PathInfo{}}
}

// RegisterPath records addresses and passes the validation notification to
// the controller. The connection owns path creation and validation.
func (c *statsController) RegisterPath(info mpq.PathInfo) {
	c.DefaultMultipathController.RegisterPath(info)
	c.mu.Lock()
	c.infos[info.ID] = info
	c.mu.Unlock()
}

// RemovePath passes the notification on (an abandoned path, whose
// statistics the embedded controller drops) and forgets its addresses.
func (c *statsController) RemovePath(id mpq.PathID) {
	c.DefaultMultipathController.RemovePath(id)
	c.mu.Lock()
	delete(c.infos, id)
	c.mu.Unlock()
}

// registered returns the addresses path id was registered with.
func (c *statsController) registered(id mpq.PathID) (mpq.PathInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, ok := c.infos[id]
	return info, ok
}

// UpdatePathState passes the update on and records the peaks it carries.
// It runs for every ack-eliciting packet sent or acknowledged, so the
// bookkeeping is a map update under an uncontended lock.
func (c *statsController) UpdatePathState(id mpq.PathID, u mpq.PathStateUpdate) {
	c.DefaultMultipathController.UpdatePathState(id, u)
	if u.CongestionWindow == nil && u.BytesInFlight == nil {
		return
	}
	c.mu.Lock()
	p := c.peaks[id]
	if u.CongestionWindow != nil {
		p.cwnd = max(p.cwnd, uint64(*u.CongestionWindow))
	}
	if u.BytesInFlight != nil {
		p.inFlight = max(p.inFlight, uint64(*u.BytesInFlight))
	}
	c.peaks[id] = p
	c.mu.Unlock()
}

// peaksSince returns the peaks recorded since the last reset, and starts a
// new period when reset is set (a leg boundary).
func (c *statsController) peaksSince(reset bool) map[mpq.PathID]pathPeak {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[mpq.PathID]pathPeak, len(c.peaks))
	for id, p := range c.peaks {
		out[id] = p
	}
	if reset {
		clear(c.peaks)
	}
	return out
}

// Package server accepts measurement sessions and reports receiver-side results.
package server

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
)

// lossPinRatio is the share of retransmitted bytes (download) or
// out-of-order data segments (upload) from which a connection is pinned.
const lossPinRatio = 0.01

// maxTrial is more than an investigation trial takes. A client gives up after
// 3 seconds to connect, 3 to judge the connection and 2 for its result.
const maxTrial = 15 * time.Second

// pinConnCapture pins the capture segments covering the connection d
// describes when it was a trial or showed loss. It runs as the handler
// returns; without a rotating capture it does nothing.
func (s *Server) pinConnCapture(d *connDiag, trial bool) {
	capture := s.pinCapture.Load()
	if capture == nil || d == nil {
		return
	}
	class, why := captureInterest(trial, d.last.Load())
	if class == pcap.PinNone {
		return
	}
	to := time.Now()
	// Any client can call its connection a trial and keep it open for hours.
	if end := d.start.Add(maxTrial); trial && to.After(end) {
		to = end
	}
	capture.Pin(d.start, to, class, fmt.Sprintf("%s from %s", why, d.clientAddr), clientNetwork(d.clientAddr))
}

// clientNetwork is the address of a client without its port. For IPv6 it is the
// /64, in which a client can have any address.
func clientNetwork(clientAddr string) string {
	client, err := netip.ParseAddrPort(clientAddr)
	if err != nil {
		return clientAddr
	}
	addr := client.Addr().Unmap().WithZone("")
	if network, err := addr.Prefix(64); err == nil && addr.Is6() {
		return network.String()
	}
	return addr.String()
}

// captureInterest decides whether a connection's capture is worth keeping
// (see the notes above) and says why.
func captureInterest(trial bool, info *common.ServerConnInfo) (pcap.PinClass, string) {
	if trial {
		return pcap.PinInvestigation, "investigation trial"
	}
	if info == nil {
		return pcap.PinNone, ""
	}
	var why []string
	if st := info.TCP; st != nil {
		if st.TotalRTO > 0 {
			why = append(why, fmt.Sprintf("%d RTOs", st.TotalRTO))
		}
		if st.Lost > 0 {
			why = append(why, fmt.Sprintf("%d segments lost", st.Lost))
		}
		if st.BytesRetrans > 0 && st.RetransRatio() >= lossPinRatio {
			why = append(why, fmt.Sprintf("%.1f%% retransmitted", 100*st.RetransRatio()))
		}
		if st.DataSegsIn > 0 && float64(st.RcvOOOPack) >= lossPinRatio*float64(st.DataSegsIn) && st.RcvOOOPack > 0 {
			why = append(why, fmt.Sprintf("%d out-of-order segments received", st.RcvOOOPack))
		}
	}

	if h := info.Host; h != nil && h.ConcurrentConns == 0 && info.OverIPv4() {
		if dropped := h.HostDroppedPackets(); dropped > 0 {
			why = append(why, fmt.Sprintf("%d packets dropped on the server host", dropped))
		}
	}
	if len(why) == 0 {
		return pcap.PinNone, ""
	}
	return pcap.PinLoss, strings.Join(why, ", ")
}

// capturePressure assesses the server's capture over one leg it served,
// from from to to (common.AssessCapturePressure), for the result frame it
// sends the client: nil without a capture or when the capture did not get
// in the way. The client shows it under the leg; a peer may ignore
// the field. UDP legs are not covered: their results travel in a single
// datagram.
func (s *Server) capturePressure(from, to time.Time) []common.CapturePressure {
	capture := s.pinCapture.Load()
	if capture == nil {
		return nil
	}
	load, ok := capture.CaptureLoad(from, to)
	if !ok {
		return nil
	}
	iqlog.Debugf("Server capture load over the leg from %s to %s: %s", from.Format(time.TimeOnly), to.Format(time.TimeOnly), load)
	p := common.AssessCapturePressure(common.CaptureSideServer, load)
	if p == nil {
		return nil
	}
	iqlog.Infof("Capture pressure on the leg from %s to %s: %s", from.Format(time.TimeOnly), to.Format(time.TimeOnly), p.Note)
	return []common.CapturePressure{*p}
}

// Package bpfmetrics collects kernel-level figures about a test's own flows
// with eBPF (--use-bpf): TCP smoothed RTT and retransmissions, the time
// packets wait in this host's queue disciplines, the packets its kernel
// drops and why, and the packets that reach the interface before the
// network stack (XDP, only with --use-xdp). It runs on Linux; elsewhere, and without the
// privileges it needs, it reports what is missing and the run goes on.
package bpfmetrics

import (
	"net/netip"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// Config names the flows to count: those between this host and Server on
// the given server ports. XDP adds the count of frames from the server at
// XDP, which turns GRO off on that interface while it is attached.
type Config struct {
	Label    string
	Server   netip.Addr
	TCPPorts []uint16
	UDPPorts []uint16
	XDP      bool
}

// Collector is a running collection. Stop ends it.
type Collector struct {
	report  common.BPFMetrics
	started time.Time
	kernel  kernelState
}

// Start attaches every collector this host allows. It does not fail: a
// collector that cannot attach is reported by name with the reason, and
// with none attached Unavailable says why.
func Start(cfg Config) *Collector {
	c := &Collector{report: common.BPFMetrics{Label: cfg.Label, Address: cfg.Server.String()}}
	c.report.UnavailableReason = c.attach(cfg)
	if c.report.UnavailableReason == "" {
		c.report.UnavailableReason = commonReason(c.report.Probes)
	}
	c.report.Available = c.report.UnavailableReason == ""
	c.started = time.Now()
	return c
}

// Unavailable says why nothing is being collected, or "".
func (c *Collector) Unavailable() string { return c.report.UnavailableReason }

// Stop detaches every program and returns what they counted.
func (c *Collector) Stop() common.BPFMetrics {
	if c.report.Available {
		c.report.DurationSeconds = time.Since(c.started).Seconds()
	}
	c.detach()
	return c.report
}

// commonReason is why no probe attached, or "" when at least one did.
func commonReason(probes []common.BPFProbe) string {
	reason := ""
	for _, p := range probes {
		switch {
		case p.Attached:
			return ""
		case reason == "":
			reason = p.Reason
		case reason != p.Reason:
			reason = "no collector could attach (" + probes[0].Name + ": " + probes[0].Reason + ")"
		}
	}
	return reason
}

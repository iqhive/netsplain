package main

import (
	"net/netip"
	"sync"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/bpfmetrics"
	"github.com/iqhive/netsplain/pkg/config"
)

// bpfNotice says once per run that no kernel metrics can be collected (a
// dual-stack client tries once per address).
var bpfNotice sync.Once

// startBPFMetrics starts the kernel collectors of --use-bpf and --use-xdp for one address
// pass. Where they cannot run, the tests go on without them.
func startBPFMetrics(cfg *config.Config, label, addr string) *bpfmetrics.Collector {
	server, err := netip.ParseAddr(addr)
	if err != nil {
		iqlog.Debugf("eBPF metrics: %v", err)
	}
	udp := []uint16{uint16(cfg.UDPPort()), uint16(cfg.QUICPort())}
	if cfg.MPQUICEnabled() {
		udp = append(udp, uint16(cfg.MPQUICPort()))
	}
	c := bpfmetrics.Start(bpfmetrics.Config{
		Label:    label,
		Server:   server,
		TCPPorts: []uint16{uint16(cfg.TCPPort()), uint16(cfg.TLSPort())},
		UDPPorts: udp,
		XDP:      cfg.UseXDP(),
	})
	if reason := c.Unavailable(); reason != "" {
		bpfNotice.Do(func() { iqlog.Warnf("No kernel metrics (eBPF): %s; the tests run without them", reason) })
	}
	return c
}

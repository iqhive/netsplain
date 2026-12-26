package bpfmetrics

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

// detach ends the collection and reads the counters into the report. The
// programs go first, so nothing is added while the maps are read.
func (c *Collector) detach() {
	if c.kernel.maps == nil {
		return
	}
	for _, p := range c.kernel.attached {
		p.detach()
	}
	for i := range c.report.Probes {
		probe := &c.report.Probes[i]
		p := c.kernel.attached[probe.Name]
		if p == nil {
			continue
		}
		probe.SkippedEvents = skippedEvents(p.programs)
		if err := c.read(probe.Name); err != nil {
			probe.Attached = false
			probe.Reason = "reading its counters: " + shortError(err)
		}
		p.programs.Close()
	}
	ports, err := portsSeen(c.kernel.maps.Maps[probesMapTestPorts])
	if err != nil {
		for _, name := range packetProbes {
			withdraw(&c.report, name, "reading which ports were used: "+shortError(err))
		}
	}
	withdrawUnseen(&c.report, ports)
	c.kernel.maps.Close()
	c.kernel.maps = nil
}

// packetProbes are the collectors that find the tests' packets by the
// addresses and ports in them, not by their sockets.
var packetProbes = []string{common.BPFProbeQueueDelay, common.BPFProbeDrops, common.BPFProbeXDP}

func portsSeen(m *ebpf.Map) (map[probesPortKey]probesPortSeen, error) {
	ports := map[probesPortKey]probesPortSeen{}
	var key probesPortKey
	var seen probesPortSeen
	entries := m.Iterate()
	for entries.Next(&key, &seen) {
		ports[key] = seen
	}
	return ports, entries.Err()
}

// withdrawUnseen takes the packet figures back where the tests' packets did
// not pass as the collectors look for them. A host that translates the
// server's address, as kube-proxy does for a service, sends them under
// another one, and their zeros would read as a measurement.
func withdrawUnseen(r *common.BPFMetrics, ports map[probesPortKey]probesPortSeen) {
	nothing := sawNothingSent(r)
	nothingReason := "no test packet to the server's address was seen: the tests sent none, or this host translates the address"
	if r.QueueDelay == nil {
		nothingReason = "it counted nothing, and without " + common.BPFProbeQueueDelay + " nothing shows that it could have: this host may translate the server's address"
	}
	var unsent, unreceived []uint16
	for key, seen := range ports {
		if seen.Answered == 0 {
			continue
		}
		if seen.Queued == 0 {
			unsent = append(unsent, networkOrder(key.Port))
		}
		if seen.Xdp == 0 {
			unreceived = append(unreceived, networkOrder(key.Port))
		}
	}
	if r.QueueDelay != nil && len(unsent) > 0 {
		reason := fmt.Sprintf("connections to %s worked, but none of their packets left under the server's address: this host translates it or encrypts them (IPsec), so they cannot be followed", portList(unsent))
		withdraw(r, common.BPFProbeQueueDelay, reason)
		withdraw(r, common.BPFProbeDrops, reason)
	}
	if r.XDPIngress != nil && len(unreceived) > 0 {
		withdraw(r, common.BPFProbeXDP, fmt.Sprintf("connections to %s worked, but none of their packets reached %s under the server's address: they came by another interface, translated or encrypted", portList(unreceived), r.XDPIngress.Interface))
	}
	if nothing {
		for _, name := range packetProbes {
			withdraw(r, name, nothingReason)
		}
	}
}

// sawNothingSent reports whether no collector saw a test packet on its way
// to the server, nor a frame coming back. A dropped reply proves nothing: a
// host that translates the server's address translates replies back before
// it drops them.
//
// Only the queue delay collector sees every packet leave. Without it, that
// none was seen leaving says nothing, and the drops that were counted, in
// either direction, are test packets like any others.
func sawNothingSent(r *common.BPFMetrics) bool {
	if r.XDPIngress != nil && r.XDPIngress.Packets > 0 {
		return false
	}
	if r.QueueDelay == nil {
		return r.Drops == nil || r.Drops.Packets == 0
	}
	droppedSending := r.Drops != nil && slices.ContainsFunc(r.Drops.Reasons, func(d common.BPFDropReason) bool {
		return d.Direction == "to_server"
	})
	return !droppedSending && len(r.QueueDelay.Interfaces) == 0
}

func portList(ports []uint16) string {
	slices.Sort(ports)
	names := make([]string, len(ports))
	for i, p := range ports {
		names[i] = strconv.Itoa(int(p))
	}
	return "TCP port " + strings.Join(names, " and ")
}

// withdraw replaces a packet collector's figure with the reason there is
// none. One that has no figure keeps the reason it has.
func withdraw(r *common.BPFMetrics, name, reason string) {
	for i := range r.Probes {
		p := &r.Probes[i]
		if p.Name != name || !p.Attached {
			continue
		}
		p.Attached, p.Reason = false, reason
		switch name {
		case common.BPFProbeQueueDelay:
			r.QueueDelay = nil
		case common.BPFProbeDrops:
			r.Drops = nil
		case common.BPFProbeXDP:
			r.XDPIngress = nil
		}
	}
}

func skippedEvents(programs *ebpf.Collection) uint64 {
	var n uint64
	for _, p := range programs.Programs {
		if st, err := p.Stats(); err == nil {
			n += st.RecursionMisses
		}
	}
	return n
}

// read fills one collector's part of the report.
func (c *Collector) read(name string) error {
	maps := c.kernel.maps.Maps
	switch name {
	case common.BPFProbeRTT:
		var cpus []probesHist
		if err := maps[probesMapRtt].Lookup(uint32(0), &cpus); err != nil {
			return err
		}
		d := distribution(cpus)
		c.report.TCPSmoothedRTT = &d

	case common.BPFProbeRetransmits:
		var cpus []probesRetransmits
		if err := maps[probesMapRetrans].Lookup(uint32(0), &cpus); err != nil {
			return err
		}
		c.report.Retransmits = retransmits(cpus)

	case common.BPFProbeQueueDelay:
		q, err := queueDelay(maps[probesMapQueues])
		if err != nil {
			return err
		}
		c.report.QueueDelay = q

	case common.BPFProbeDrops:
		d, err := c.drops(maps[probesMapDrops], maps[probesMapDropMiss])
		if err != nil {
			return err
		}
		c.report.Drops = d

	case common.BPFProbeXDP:
		var cpus []probesXdpStats
		if err := maps[probesMapXdpRx].Lookup(uint32(0), &cpus); err != nil {
			return err
		}
		x := c.kernel.xdp
		for _, s := range cpus {
			x.Packets += s.Packets
			x.Bytes += s.Bytes
		}
		c.report.XDPIngress = &x
	}
	return nil
}

// distribution merges the CPUs' histograms.
func distribution(cpus []probesHist) common.BPFDistribution {
	var all probesHist
	for _, h := range cpus {
		if h.Count == 0 {
			continue
		}
		if all.Count == 0 || h.MinNs < all.MinNs {
			all.MinNs = h.MinNs
		}
		all.MaxNs = max(all.MaxNs, h.MaxNs)
		all.Count += h.Count
		all.SumNs += h.SumNs
		for i, n := range h.Slots {
			all.Slots[i] += n
		}
	}
	d := common.BPFDistribution{Samples: all.Count}
	if all.Count == 0 {
		return d
	}
	minUs, maxUs := float64(all.MinNs)/1000, float64(all.MaxNs)/1000
	meanUs := float64(all.SumNs) / float64(all.Count) / 1000
	d.MinUs, d.MeanUs, d.MaxUs = &minUs, &meanUs, &maxUs
	for i, n := range all.Slots {
		if n == 0 {
			continue
		}
		b := common.BPFBucket{Count: n}
		if i > 0 {
			b.FromUs = 1 << (i - 1)
		}
		if i < len(all.Slots)-1 {
			to := uint64(1) << i
			b.ToUs = &to
		}
		d.Histogram = append(d.Histogram, b)
	}
	return d
}

func retransmits(cpus []probesRetransmits) *common.BPFRetransmits {
	r := &common.BPFRetransmits{}
	for _, s := range cpus {
		r.SYN += s.Syn
		r.FastRecovery += s.FastRecovery
		r.LossRecovery += s.LossRecovery
		r.Other += s.Other
	}
	r.Segments = r.SYN + r.FastRecovery + r.LossRecovery + r.Other
	return r
}

func queueDelay(m *ebpf.Map) (*common.BPFQueueDelay, error) {
	q := &common.BPFQueueDelay{Interfaces: []common.BPFInterfaceDelay{}}
	var index uint32
	var cpus []probesQueueStats
	entries := m.Iterate()
	for entries.Next(&index, &cpus) {
		i := common.BPFInterfaceDelay{Interface: interfaceLabel(int(index))}
		delays := make([]probesHist, 0, len(cpus))
		for _, s := range cpus {
			i.QueuedBuffers += s.Queued
			delays = append(delays, s.Delay)
		}
		i.Delay = distribution(delays)
		q.Interfaces = append(q.Interfaces, i)
	}
	slices.SortFunc(q.Interfaces, func(a, b common.BPFInterfaceDelay) int { return cmp.Compare(a.Interface, b.Interface) })
	return q, entries.Err()
}

func interfaceLabel(index int) string {
	if i, err := net.InterfaceByIndex(index); err == nil {
		return i.Name
	}
	return fmt.Sprintf("interface %d", index)
}

func (c *Collector) drops(m, misses *ebpf.Map) (*common.BPFDrops, error) {
	counts := map[probesDropKey]uint64{}
	var key probesDropKey
	var cpus []probesDropStats
	entries := m.Iterate()
	for entries.Next(&key, &cpus) {
		for _, s := range cpus {
			counts[key] += s.Packets
		}
	}
	if err := entries.Err(); err != nil {
		return nil, err
	}
	var missed []probesDropMisses
	if err := misses.Lookup(uint32(0), &missed); err != nil {
		return nil, err
	}
	return dropReport(counts, missed, c.kernel.reasons), nil
}

// dropReport names and orders the drop counts. names is nil when the
// kernel gives no reasons.
func dropReport(counts map[probesDropKey]uint64, missed []probesDropMisses, names map[uint32]string) *common.BPFDrops {
	d := &common.BPFDrops{ReasonsKnown: names != nil}
	for key, n := range counts {
		r := common.BPFDropReason{Protocol: "udp", Direction: "from_server", Packets: n}
		if names != nil {
			r.Reason = reasonName(names, key.Reason)
		}
		if key.Proto == unix.IPPROTO_TCP {
			r.Protocol = "tcp"
		}
		if key.ToServer != 0 {
			r.Direction = "to_server"
		}
		d.Packets += n
		d.Reasons = append(d.Reasons, r)
	}
	for _, m := range missed {
		d.UnattributedPackets += m.Unattributed
		d.UntrackedPackets += m.Untracked
	}
	d.Packets += d.UntrackedPackets
	slices.SortFunc(d.Reasons, func(a, b common.BPFDropReason) int {
		return cmp.Or(cmp.Compare(b.Packets, a.Packets), cmp.Compare(a.Reason, b.Reason),
			cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Direction, b.Direction))
	})
	return d
}

// reasonName is the kernel's name for a reason. Subsystems such as
// mac80211 and Open vSwitch number their own above 0xffff, in modules whose
// names are not in the kernel's enum.
func reasonName(names map[uint32]string, reason uint32) string {
	if name, ok := names[reason]; ok {
		return name
	}
	return fmt.Sprintf("reason %#x", reason)
}

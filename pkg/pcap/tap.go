//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// maxTaps bounds the interfaces a server capture reads. Each takes a thread
// and a kernel buffer, and a host has an interface for every container
// network it runs.
const maxTaps = 16

// tapSpec says which interface a live capture reads, and what it records of
// it.
type tapSpec struct {
	name string
	// index is the interface's number, which a later interface of the same
	// name does not share. It is 0 where it is unknown, as on Windows.
	index int
	scope packetScope
	// vlan is the tag that frames on this interface have (see link.vlan).
	vlan uint16
	// down is set for an interface that is down. Reading it can fail then, and
	// works again once it is up.
	down bool
}

// packetScope says which packets of an interface are recorded.
type packetScope int

const (
	// hostPackets are from or to this host.
	hostPackets packetScope = iota
	// allPackets include those that this host passes on for others.
	allPackets
	// directPackets are the host's packets in frames with equal MAC
	// addresses (see link.direct).
	directPackets
	// selfPackets are those that this host sends to itself in a VRF. Their
	// frames have equal MAC addresses too, but so do the VRF's copies of
	// what comes in through a tunnel.
	selfPackets
)

// hostView is what a scan of the interfaces says about the packets on them.
type hostView struct {
	// scopes holds what to record of each tap. Of others nothing is.
	scopes map[*tap]packetScope
	// addresses and ranges are what this host accepts packets for: the
	// addresses of all interfaces, and those that only a route gives it (ip
	// route add local).
	addresses map[netip.Addr]bool
	ranges    []netip.Prefix
}

// hostViews are the latest view of the interfaces and the one before it.
type hostViews struct {
	now, before *hostView
	// since is when now took over. What came in earlier is still judged by
	// before: a packet can show on an interface that is about to be closed
	// and on the one that has taken its place. The kernel stamps it on each in
	// turn, so one that is on its way at that very moment can count on both.
	since time.Time
	// asked holds what the kernel answered about addresses that neither view
	// has, and ranges what it accepts around them. An address can have moved
	// here since, and a routing rule can name other tables than the one that the
	// views have been read from.
	mu     sync.Mutex
	asked  map[netip.Addr]bool
	ranges []netip.Prefix
}

func newHostViews(now, before *hostView) *hostViews {
	return &hostViews{now: now, before: before, asked: map[netip.Addr]bool{}}
}

// followedBy returns the views to use now that a scan has found next. What the
// kernel accepted is asked about again, which leaves half of the questions.
func (v *hostViews) followedBy(next *hostView) *hostViews {
	var accepted []netip.Addr
	v.mu.Lock()
	for _, r := range v.ranges {
		accepted = append(accepted, r.Addr())
	}
	for ip, mine := range v.asked {
		if mine {
			accepted = append(accepted, ip)
		}
	}
	v.mu.Unlock()
	views := newHostViews(next, v.now)
	for _, ip := range accepted[:min(len(accepted), maxAsked/2)] {
		views.kernelHas(ip)
	}
	// A moment ahead: until the result is in use, v judges what comes in.
	views.since = time.Now().Add(time.Millisecond)
	return views
}

// maxAsked bounds the questions to the kernel between two scans.
const maxAsked = 1024

// maxHeld is more than the kernel takes to hand over a packet, also on a
// busy host. One that seems older was stamped after the clock was set back.
const maxHeld = time.Second

// records reports whether to record an Ethernet frame that t read, and that
// came in at stamped.
func (v *hostViews) records(t *tap, stamped time.Time, ethernet []byte) bool {
	scope, ok := v.now.scopes[t]
	longest := maxHeld
	if !ok {
		longest += lateRoom // it is about to be closed, and awaitLast waits for a slow drive
	}
	if held := v.since.Sub(stamped); held > 0 && held < longest {
		scope, ok = v.before.scopes[t]
	}
	if !ok || scope == allPackets {
		return ok
	}
	if scope != hostPackets && !hasEqualMACs(ethernet) {
		return false
	}
	src, dst, ok := ipAddresses(ethernet)
	if !ok {
		return true
	}
	if scope == selfPackets {
		return v.has(src) && v.has(dst)
	}
	return v.has(src) || v.has(dst) || v.kernelHas(dst) || v.kernelHas(src)
}

// has includes the addresses of before, because an interface can be without
// its own for a moment.
func (v *hostViews) has(ip netip.Addr) bool { return v.now.addresses[ip] || v.before.addresses[ip] }

func (v *hostViews) kernelHas(ip netip.Addr) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, ranges := range [][]netip.Prefix{v.now.ranges, v.before.ranges, v.ranges} {
		if slices.ContainsFunc(ranges, func(r netip.Prefix) bool { return r.Contains(ip) }) {
			return true
		}
	}
	mine, answered := v.asked[ip]
	if answered || len(v.asked) >= maxAsked {
		return mine
	}
	to, mine := routeToHost(ip)
	v.asked[ip] = mine
	if !mine {
		return false
	}
	if r := acceptedAround(ip, to); !r.IsSingleIP() {
		v.ranges = append(v.ranges, r)
	}
	return true
}

// routeToHost asks the kernel whether this host accepts packets for ip, and
// returns what the route that says so is for.
func routeToHost(ip netip.Addr) (to netip.Prefix, accepts bool) {
	r, err := lookUpRoute(netip.Addr{}, ip, 0, true)
	return r.to, err == nil && r.toHost
}

// acceptedAround returns what this host accepts around ip, given what the route
// to it is for. A routing rule can lead to that route for fewer addresses, so
// it is the widest range with both ends accepted.
func acceptedAround(ip netip.Addr, to netip.Prefix) netip.Prefix {
	within := func(bits int) netip.Prefix { return netip.PrefixFrom(ip, bits).Masked() }
	if !to.Contains(ip) {
		return within(ip.BitLen())
	}
	return within(to.Bits() + sort.Search(ip.BitLen()-to.Bits(), func(n int) bool {
		r := within(to.Bits() + n)
		_, first := routeToHost(r.Addr())
		_, last := routeToHost(lastOf(r))
		return first && last
	}))
}

// lastOf returns the last address of a range.
func lastOf(r netip.Prefix) netip.Addr {
	ip := r.Addr().AsSlice()
	for bit := r.Bits(); bit < len(ip)*8; bit++ {
		ip[bit/8] |= 0x80 >> (bit % 8)
	}
	last, _ := netip.AddrFromSlice(ip) // it has the length of the first
	return last
}

// tapLoad is what reading an interface has taken so far.
type tapLoad struct {
	// recv and drop are libpcap's counters (mod 2^32).
	recv, drop     uint32
	cpu            time.Duration
	statsOK, cpuOK bool
}

// tap reads one interface for a live capture.
type tap struct {
	spec     tapSpec
	handle   *pcap.Handle
	linkType layers.LinkType
	// queue is the tap's place in the merge of a capture with several.
	queue *frameQueue
	// ready is closed once the loop has recorded its thread, before it reads
	// a packet; done when it has returned.
	ready, done chan struct{}
	// lastPacketNs is the timestamp (UnixNano) of the newest packet the loop
	// has handed on, so Sync can tell when the kernel has delivered
	// everything that arrived before it was called.
	lastPacketNs atomic.Int64
	// failing is set while reads fail, as they do once the interface is gone,
	// and with some versions of libpcap when it is down under another name.
	failing atomic.Bool

	// mu guards the rest. It also keeps sample off a closed handle:
	// pcap_stats on a closed libpcap handle is a use after free.
	mu     sync.Mutex
	closed bool
	// thread is the OS thread the loop is locked to, 0 when it does not run.
	// Its CPU time is the capture's own cost, but for what the thread had
	// used before.
	thread    int32
	cpuBefore time.Duration
	load      tapLoad
}

func newTap(spec tapSpec, handle *pcap.Handle) *tap {
	return &tap{
		spec:     spec,
		handle:   handle,
		linkType: handle.LinkType(),
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// enter notes the calling thread as the one that reads the tap.
func (t *tap) enter() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.thread = captureThreadID()
	t.cpuBefore, t.load.cpuOK = threadCPU(t.thread)
}

// leave ends what enter began, on the same thread.
func (t *tap) leave() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sampleLocked()
	releaseCaptureThread(t.thread)
	t.thread = 0
}

// close closes the handle; the loop's next read then returns io.EOF and the
// loop ends. It is safe to call more than once.
func (t *tap) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.sampleLocked()
	t.closed = true
	t.handle.Close()
}

// sample returns the tap's load; a closed one's no longer changes.
func (t *tap) sample() tapLoad {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sampleLocked()
	return t.load
}

func (t *tap) sampleLocked() {
	if !t.closed {
		if st, err := t.handle.Stats(); err == nil && st != nil {
			t.load.recv, t.load.drop, t.load.statsOK = uint32(st.PacketsReceived), uint32(st.PacketsDropped), true
		}
	}
	if t.thread != 0 && t.load.cpuOK {
		if cpu, ok := threadCPU(t.thread); ok {
			t.load.cpu = cpu - t.cpuBefore
		}
	}
}

func (t *tap) ended() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

// reads reports whether the tap reads the interface that spec asks for, with
// the filter for its frames. One that fails though the interface is up reads
// one that is gone, and this is another like it.
func (t *tap) reads(spec tapSpec) bool {
	return t.spec.sameInterface(spec.name, spec.index) && t.spec.vlan == spec.vlan && !t.ended() && (spec.down || !t.failing.Load())
}

// sameInterface tells an interface by its number, because its name can change
// while it is read. Without a number the name has to do.
func (s tapSpec) sameInterface(name string, index int) bool {
	return s.index == index && (index != 0 || s.name == name)
}

// deviceOf returns the place of a tap's interface in devices, -1 if it is not
// there.
func deviceOf(s tapSpec, devices []pcap.Interface, links map[string]link) int {
	return slices.IndexFunc(devices, func(d pcap.Interface) bool { return s.sameInterface(d.Name, links[d.Name].index) })
}

// tapChanges compares the open taps with those wanted now. It returns what to
// record of the ones to keep, and which are missing.
func tapChanges(open []*tap, want []tapSpec) (keep map[*tap]packetScope, missing []tapSpec) {
	keep = map[*tap]packetScope{}
	for _, spec := range want {
		i := slices.IndexFunc(open, func(t *tap) bool { return t.reads(spec) })
		if i < 0 {
			missing = append(missing, spec)
			continue
		}
		keep[open[i]] = spec.scope
	}
	return keep, missing
}

// closeTaps closes taps all at once, because each close waits for the loop's
// read to time out.
func closeTaps(taps []*tap) {
	var closing sync.WaitGroup
	for _, t := range taps {
		closing.Go(t.close)
	}
	closing.Wait()
}

// awaitEnd waits for the loops of closed taps.
func awaitEnd(taps []*tap) {
	limit := time.After(drainTimeout)
	for _, t := range taps {
		select {
		case <-t.done:
		case <-limit:
			return
		}
	}
}

// failedTap is an interface that could not be opened.
type failedTap struct {
	tapSpec
	err error
}

func openServerTaps(specs []tapSpec, config CaptureConfig) (taps []*tap, failed []failedTap) {
	for _, spec := range specs {
		t, err := openServerTap(spec, config)
		if err != nil {
			failed = append(failed, failedTap{spec, err})
			continue
		}
		taps = append(taps, t)
	}
	return taps, failed
}

// openServerTap opens an interface for a server capture. The error names it,
// as libpcap's do. The server's own traffic reaches it without promiscuous
// mode, which on several interfaces would add other hosts' traffic to the
// file.
func openServerTap(spec tapSpec, config CaptureConfig) (*tap, error) {
	handle, err := pcap.OpenLive(spec.name, int32(config.snapLen()), false, pcapReadTimeout)
	if err != nil {
		return nil, err
	}
	lt := handle.LinkType() // libpcap crashes when asked after Close
	if _, ok := linkHeaderLen(lt); !ok {
		handle.Close()
		return nil, fmt.Errorf("%s: cannot read link type %d", spec.name, lt)
	}
	if filter := config.Filter; filter != "" {
		if spec.vlan != 0 {
			filter = fmt.Sprintf("(%s) or (vlan %d and (%s))", filter, spec.vlan, filter)
		}
		if err := handle.SetBPFFilter(filter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("%s: failed to set BPF filter '%s': %w", spec.name, filter, err)
		}
	}
	return newTap(spec, handle), nil
}

// link is what the system says of an interface and libpcap does not. Only
// Linux says more than its number and whether it is up.
type link struct {
	index int
	down  bool
	// port is set when what passes through the interface shows on the bridge
	// or bond it belongs to.
	port bool
	// nic is the interface that shows what passes through a macvlan or an
	// ipvlan on it.
	nic string
	// vrf is the routing table of a VRF, 0 for other interfaces. A VRF shows
	// a second time what passes through the interfaces in it.
	vrf uint32
	// direct is set for an ipvlan in L2 mode. What it exchanges with others
	// on its NIC shows on no other interface. Those frames have equal MAC
	// addresses, and no others there do.
	direct bool
	// routed is set when this host sends to others through the interface
	// though it has no address, as with the containers of Kubernetes.
	routed bool
	// vlan is the number of a VLAN whose frames keep their tag on its own
	// interface too (reorder_hdr off), 0 for other interfaces.
	vlan uint16
}

// route is where a packet goes.
type route struct {
	// to has the addresses that the route is for.
	to netip.Prefix
	// toHost is set when the destination is this host.
	toHost bool
	// interfaces are the numbers of those it can leave by.
	interfaces []int
}

// serverTaps returns the taps of a server its clients can reach through any
// interface, given those being read now, and the interfaces there is no room
// for.
//
// A packet captured twice reads as a retransmission, and one that is missing
// as lost, so each is recorded from one interface. What the host passes on
// from one interface to another is recorded from the first one only. Packets
// with a VLAN tag are dropped later (see ethernetFrame).
func serverTaps(devices []pcap.Interface, links map[string]link, defaults []string, reading []tapSpec) (specs []tapSpec, left []string) {
	names := clientInterfaces(devices, links, defaults)
	if len(names) > maxTaps {
		names, left = names[:maxTaps], names[maxTaps:]
	}
	loopback := loopbackDevice(devices)
	for i, name := range names {
		spec := tapSpec{name: name, index: links[name].index, scope: hostPackets, vlan: links[name].vlan}
		switch {
		case links[name].vrf != 0:
			spec.scope = selfPackets
		case links[name].direct:
			spec.scope = directPackets
		case i == 0 || name == loopback:
			spec.scope = allPackets
		}
		specs = append(specs, spec)
	}
	// An interface can be down or without its address for a moment, when its
	// settings change. Closing it would lose what comes in until the next
	// scan.
	for _, r := range reading {
		i := deviceOf(r, devices, links)
		if i < 0 {
			continue
		}
		name := devices[i].Name
		if l := links[name]; !l.port && l.nic == "" && l.vrf == 0 && len(specs) < maxTaps && !slices.Contains(names, name) {
			specs = append(specs, tapSpec{name: name, index: l.index, scope: hostPackets, vlan: l.vlan, down: l.down})
		}
	}
	return specs, left
}

// clientInterfaces returns the interfaces a server's clients can come in
// by, the likeliest first: the defaults, loopback, then every other one that
// has an address, and those that only have a route, the oldest first. NICs
// are older than the networks of containers, and a later interface of the
// same kind never takes the place of one that is being read. An IPv6
// link-local address does not count: the kernel gives one also to interfaces
// that only see copies of packets, such as the target of a mirror.
func clientInterfaces(devices []pcap.Interface, links map[string]link, defaults []string) []string {
	candidates := append(slices.Clone(defaults), loopbackDevice(devices))
	byAge := slices.Clone(devices)
	slices.SortStableFunc(byAge, func(a, b pcap.Interface) int { return links[a.Name].index - links[b.Name].index })
	for _, d := range byAge {
		if links[d.Name].vrf != 0 || hasClientFacing(d) {
			candidates = append(candidates, d.Name)
		}
	}
	for _, d := range byAge {
		if links[d.Name].routed {
			candidates = append(candidates, d.Name)
		}
	}

	var names []string
	add := func(name string) {
		if name != "" && !links[name].down && !links[name].port && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, name := range candidates {
		add(shownBy(name, links))
		if links[name].direct {
			add(name)
		}
	}
	return names
}

// maxStacked is how deep the kernel lets interfaces be stacked.
const maxStacked = 8

// shownBy returns the interface that shows what passes through name: the NIC
// of a macvlan or ipvlan, or name itself.
func shownBy(name string, links map[string]link) string {
	for range maxStacked {
		if links[name].nic == "" {
			break
		}
		name = links[name].nic
	}
	return name
}

// defaultInterfaces returns the interfaces with the default route, the one
// that a connection would take now first. A host can share out what it sends
// among several.
func defaultInterfaces(devices []pcap.Interface, links map[string]link) []string {
	var names []string
	for _, outside := range outsideHosts {
		names = append(names, deviceForPeer(devices, outside))
	}
	for _, outside := range outsideHosts {
		r, err := lookUpRoute(netip.Addr{}, netip.MustParseAddr(outside), boundInterface(), true)
		if err != nil {
			continue
		}
		for _, d := range devices {
			if index := links[d.Name].index; index != 0 && slices.Contains(r.interfaces, index) {
				names = append(names, d.Name)
			}
		}
	}
	return names
}

// hasClientFacing reports whether clients can come to an address of d.
func hasClientFacing(d pcap.Interface) bool {
	return slices.ContainsFunc(d.Addresses, func(a pcap.InterfaceAddress) bool {
		linkLocal6 := a.IP.To4() == nil && a.IP.IsLinkLocalUnicast()
		return a.IP != nil && !linkLocal6 && !a.IP.IsUnspecified()
	})
}

// maxRouteSearch is how long a scan asks about routes. The kernel goes through
// them all for each question, and a router can have a million.
const maxRouteSearch = 50 * time.Millisecond

// routeAnswer is what the kernel said about an interface.
type routeAnswer struct {
	routed bool
	asked  time.Time
}

// findRouted marks the interfaces that have a route and no address. before
// holds the answers of the last scan, by the interface's number, and the
// result those of this one. Whoever was not asked about for the longest time
// comes first.
func findRouted(devices []pcap.Interface, links map[string]link, before map[int]routeAnswer) map[int]routeAnswer {
	answers := map[int]routeAnswer{}
	var open []int
	for _, d := range devices {
		// The rest are read anyway, or in no case.
		if l := links[d.Name]; !l.down && !l.port && l.vrf == 0 && !hasClientFacing(d) {
			answers[l.index] = before[l.index]
			if !answers[l.index].routed {
				open = append(open, l.index)
			}
		}
	}
	slices.SortStableFunc(open, func(a, b int) int { return answers[a].asked.Compare(answers[b].asked) })
	for began, i := time.Now(), 0; i < len(open) && time.Since(began) < maxRouteSearch; i++ {
		answers[open[i]] = routeAnswer{routed: hasRoute(open[i]), asked: time.Now()}
	}
	for name, l := range links {
		l.routed = answers[l.index].routed
		links[name] = l
	}
	return answers
}

// newHostView returns what the host accepts packets for, given the routes to
// itself. The scopes of the taps are left for the caller to fill in.
func newHostView(devices []pcap.Interface, toHost []netip.Prefix) *hostView {
	v := &hostView{scopes: map[*tap]packetScope{}, addresses: map[netip.Addr]bool{}}
	for _, d := range devices {
		for _, a := range d.Addresses {
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				v.addresses[ip.Unmap()] = true
			}
		}
	}
	for _, to := range toHost {
		if to.IsSingleIP() {
			v.addresses[to.Addr()] = true
			continue
		}
		v.ranges = append(v.ranges, to)
	}
	return v
}

const ethernetHeaderLen = 14

// linkHeaderLen returns the size of the link type's header; ok is false for
// link types that carry no IP this package can find.
func linkHeaderLen(lt layers.LinkType) (n int, ok bool) {
	switch lt {
	case layers.LinkTypeEthernet:
		return ethernetHeaderLen, true
	case layers.LinkTypeLinuxSLL:
		return 16, true
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		return 4, true
	case layers.LinkTypeRaw, 12, 14, layers.LinkTypeIPv4, layers.LinkTypeIPv6:
		return 0, true
	}
	return 0, false
}

// ethernetFrame returns a packet of link type lt as an Ethernet frame of at
// most snapLen bytes, so that the packets of a NIC, a tunnel and a loopback
// device fit in one file. ok is false for a packet to leave out: one that is
// not IP, or one with a VLAN tag. The VLAN's own interface gets that one
// too, without the tag, or with it if own is the VLAN's number.
func ethernetFrame(lt layers.LinkType, own uint16, data []byte, info gopacket.CaptureInfo, snapLen int) (frame []byte, out gopacket.CaptureInfo, ok bool) {
	header, ok := linkHeaderLen(lt)
	if !ok || len(data) <= header {
		return nil, info, false
	}
	if lt == layers.LinkTypeEthernet {
		if own != 0 && vlanOf(data) == own {
			data = slices.Concat(data[:12], data[12+vlanTagLen:])
			info.CaptureLength -= vlanTagLen
			info.Length -= vlanTagLen
		}
		return data, info, vlanOf(data) == 0
	}
	ip := data[header:]
	etherType := layers.EthernetTypeIPv4
	switch ip[0] >> 4 {
	case 4:
	case 6:
		etherType = layers.EthernetTypeIPv6
	default:
		return nil, info, false
	}
	frame = make([]byte, ethernetHeaderLen, ethernetHeaderLen+len(ip))
	binary.BigEndian.PutUint16(frame[ethernetHeaderLen-2:], uint16(etherType))
	frame = append(frame, ip...)
	frame = frame[:min(len(frame), snapLen)]
	info.Length += ethernetHeaderLen - header
	info.CaptureLength = len(frame)
	return frame, info, true
}

// ipAddresses returns the addresses of the IP packet in an Ethernet frame;
// ok is false when there is none.
func ipAddresses(ethernet []byte) (src, dst netip.Addr, ok bool) {
	if len(ethernet) < ethernetHeaderLen {
		return src, dst, false
	}
	ip := ethernet[ethernetHeaderLen:]
	if layers.EthernetType(binary.BigEndian.Uint16(ethernet[ethernetHeaderLen-2:])) == layers.EthernetTypeDot1Q && len(ip) > 4 {
		ip = ip[4:]
	}
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(ip[12:])), netip.AddrFrom4([4]byte(ip[16:])), true
	case len(ip) >= 40 && ip[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(ip[8:])), netip.AddrFrom16([16]byte(ip[24:])), true
	}
	return src, dst, false
}

func hasEqualMACs(ethernet []byte) bool {
	return len(ethernet) >= 12 && bytes.Equal(ethernet[:6], ethernet[6:12])
}

const vlanTagLen = 4

// vlanOf returns the number of the VLAN that a frame has a tag for, or 0. A tag
// for VLAN 0 only carries a priority.
func vlanOf(ethernet []byte) uint16 {
	if len(ethernet) < ethernetHeaderLen+vlanTagLen {
		return 0
	}
	switch layers.EthernetType(binary.BigEndian.Uint16(ethernet[ethernetHeaderLen-2:])) {
	case layers.EthernetTypeDot1Q, layers.EthernetTypeQinQ:
		return binary.BigEndian.Uint16(ethernet[ethernetHeaderLen:]) & 0x0fff
	}
	return 0
}

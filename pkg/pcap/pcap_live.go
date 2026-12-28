//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/iqhive/iqlog"
)

type PacketObserver interface {
	Observe(packet gopacket.Packet)
}

// LiveCaptureSupported reports whether this build can capture packets.
func LiveCaptureSupported() bool { return true }

type LiveCapture struct {
	*PacketCapture
	// linkType is the output's, and what observers are given: the opened
	// device's, or Ethernet when several are read.
	linkType layers.LinkType
	stopChan chan bool
	// stopOnce guards StopLiveCapture so that calling it more than once
	// cannot panic with "close of closed channel".
	stopOnce sync.Once
	// lifecycle keeps StopLiveCapture from meeting a StartLiveCapture that
	// is not done.
	lifecycle sync.Mutex
	started   bool
	// tapsMu guards taps, the interfaces being read, and gone, what those
	// that no longer are had taken.
	tapsMu sync.Mutex
	taps   []*tap
	gone   tapLoad
	// merge puts the packets of several interfaces in order; nil for a
	// capture of one.
	merge *frameMerger
	// host says which packets of a server capture's interfaces to record.
	// routes is what the latest scan of them learnt.
	host   atomic.Pointer[hostViews]
	routes map[int]routeAnswer
	// leftOut holds the interfaces that are not read, which a warning named.
	leftOut map[string]bool
	// watchDone is closed when watchInterfaces has returned; nil when it was
	// not started.
	watchDone chan struct{}
	// scanInterval is how often watchInterfaces looks for changes.
	scanInterval time.Duration
	// patience is for how long writes can hold up the end of the capture.
	patience time.Duration
	// observersMu guards observers: AddObserver is called while captureLoop
	// is already iterating the slice (the bufferbloat test attaches its loss
	// analyzer to a running capture), which raced without it.
	observersMu sync.RWMutex
	observers   []PacketObserver
	// pressure samples what the capture takes: the CPU time of its threads,
	// next to the process's, and the kernel's statistics (pressure.go).
	pressure *pressureMonitor
}

// pcapReadTimeout is the libpcap read timeout: the kernel may hold packets
// back for up to this long before handing them to userspace.
const pcapReadTimeout = 100 * time.Millisecond

// deliveryTimeout is how long the kernel can take to hand over a packet that
// has arrived: a read timeout, plus a margin for the loop to run.
const deliveryTimeout = pcapReadTimeout + 50*time.Millisecond

// tapScanInterval is how often a server capture looks for interfaces that
// came up or went away: at boot, with a VPN, or with a container network.
const tapScanInterval = 10 * time.Second

// scanPause is how much longer than a look the time between two is at least. A
// host can have thousands of interfaces, or a million routes.
const scanPause = 50

// DeviceName returns the name of the interface the live capture reads, those
// of all of them separated by commas, or "" when the capture has not started.
// It is a build-agnostic accessor so callers do not need to know how the
// device was selected on each platform.
func (lc *LiveCapture) DeviceName() string {
	var names []string
	for _, t := range lc.openTaps() {
		names = append(names, t.spec.name)
	}
	return strings.Join(names, ", ")
}

func (lc *LiveCapture) openTaps() []*tap {
	lc.tapsMu.Lock()
	defer lc.tapsMu.Unlock()
	return slices.Clone(lc.taps)
}

func NewLiveCapture(config CaptureConfig) (*LiveCapture, error) {
	pc, err := NewPacketCapture(config)
	if err != nil {
		return nil, err
	}

	lc := &LiveCapture{
		PacketCapture: pc,
		stopChan:      make(chan bool),
		scanInterval:  tapScanInterval,
		patience:      lateRoom,
		leftOut:       map[string]bool{},
	}

	return lc, nil
}

func (lc *LiveCapture) AddObserver(obs PacketObserver) {
	lc.observersMu.Lock()
	lc.observers = append(lc.observers, obs)
	lc.observersMu.Unlock()
}

// notifyObservers delivers a captured packet to every registered observer
// and reports whether there was one. The packet is only decoded when
// someone observes it, and lazily: the automatic capture has no observer
// and only writes the bytes out. data is a private copy (ReadPacketData),
// and the observers run on the capture goroutine before the ring takes
// it, so the packet wraps it without copying.
func (lc *LiveCapture) notifyObservers(data []byte, ci gopacket.CaptureInfo) bool {
	lc.observersMu.RLock()
	observers := lc.observers
	lc.observersMu.RUnlock()
	if len(observers) == 0 {
		return false
	}
	packet := gopacket.NewPacket(data, lc.linkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	md := packet.Metadata()
	md.CaptureInfo = ci

	md.Truncated = md.Truncated || ci.CaptureLength < ci.Length
	for _, obs := range observers {
		obs.Observe(packet)
	}
	return true
}

// openDevice opens the first of captureDevices that can be opened. It
// returns the handle, the device name and, when none opens, the first
// candidate's error: the last one tried can be a pseudo-device whose error
// would hide why the real one failed (no permission).
func (lc *LiveCapture) openDevice() (*pcap.Handle, string, error) {
	devices, _, err := listInterfaces()
	if err != nil {
		return nil, "", fmt.Errorf("failed to list capture devices: %w", err)
	}

	var firstErr error
	for _, name := range captureDevices(devices, lc.config) {
		handle, err := pcap.OpenLive(name, int32(lc.config.snapLen()), true, pcapReadTimeout)
		if err == nil {
			return handle, name, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no capture device found")
	}
	return nil, "", fmt.Errorf("failed to open any network device: %w", firstErr)
}

// captureDevices returns the interfaces to try for config, best first. The
// one that carries the traffic, when config says which that is, is the only
// one: a capture on any other opens and records nothing, and its analysis
// then reads as a clean network. Otherwise it is loopback if the filter
// names a loopback address, then the interface with the default route, then
// every other one.
func captureDevices(devices []pcap.Interface, config CaptureConfig) []string {
	if name := deviceForPeer(devices, config.Peer); name != "" {
		return []string{name}
	}
	if name := listenDevice(devices, config.Listen); name != "" {
		return []string{name}
	}

	var names []string
	add := func(name string) {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if FilterNeedsLoopback(config.Filter) {
		add(loopbackDevice(devices))
	}
	for _, outside := range outsideHosts {
		add(deviceForPeer(devices, outside))
	}
	for _, device := range devices {
		if !isLoopbackDevice(device) && device.Name != "any" {
			add(device.Name)
		}
	}
	return names
}

// listenDevice returns the one interface a server on this address can be
// reached by, "" if there are more (see listensEverywhere).
func listenDevice(devices []pcap.Interface, listen string) string {
	ip := resolveCaptureHost(listen)
	switch {
	case ip == nil:
		return ""
	case ip.IP.IsLoopback():
		return loopbackDevice(devices)
	case ip.Zone == "":
		return ""
	}
	if name := zoneDevice(devices, ip.Zone); name != "" {
		return name
	}
	// On Windows the zone and the capture device have different names.
	addr, _ := netip.AddrFromSlice(ip.IP)
	return deviceWithAddress(devices, addr.Unmap())
}

// outsideHosts stand for any host out on the internet when asking which
// interface leads there. They are documentation addresses (RFC 5737,
// RFC 3849), and asking sends no packet.
var outsideHosts = []string{"192.0.2.1", "2001:db8::1"}

// deviceForPeer returns the interface that carries this host's traffic to
// peer, or "" if unknown.
func deviceForPeer(devices []pcap.Interface, peer string) string {
	ip := resolveCaptureHost(peer)
	if ip == nil {
		return ""
	}
	// Connecting a UDP socket sends nothing, and makes the kernel pick the
	// source address a connection would get.
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip.IP, Port: 9, Zone: ip.Zone})
	if err != nil {
		return ""
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	remote := conn.RemoteAddr().(*net.UDPAddr).AddrPort().Addr()
	return deviceForPath(devices, local.Unmap(), remote.Unmap())
}

// DeviceForPath returns the capture device that carries this host's traffic
// from local, one of its addresses, to remote.
func DeviceForPath(local, remote netip.Addr) (string, error) {
	devices, _, err := listInterfaces()
	if err != nil {
		return "", fmt.Errorf("failed to list capture devices: %w", err)
	}
	if name := deviceForPath(devices, local.Unmap(), remote.Unmap()); name != "" {
		return name, nil
	}
	return "", fmt.Errorf("no capture device carries traffic from %s to %s", local, remote)
}

func deviceForPath(devices []pcap.Interface, local, remote netip.Addr) string {
	// A link-local address can be this host's on one link and the peer's on
	// another.
	if name := zoneDevice(devices, remote.Zone()); name != "" && local != remote {
		return name
	}
	if name := routedDevice(devices, local, remote); name != "" {
		return name
	}
	// Traffic to any address of this host's own goes over loopback, never
	// through the interface that has the address.
	own := remote.Zone() == "" && deviceWithAddress(devices, remote) != ""
	if local.IsLoopback() || local == remote || own {
		return loopbackDevice(devices)
	}
	return deviceWithAddress(devices, local)
}

// routedDevice asks the kernel for the interface, "" if it does not say. The
// one that has the source address is another when the host keeps its address
// on loopback and announces it with a routing protocol, and one of several
// when links share an address. In a VRF the answer is another than outside.
func routedDevice(devices []pcap.Interface, local, remote netip.Addr) string {
	r, err := lookUpRoute(local, remote, boundInterface(), false)
	if err != nil || len(r.interfaces) == 0 {
		return ""
	}
	iface, err := net.InterfaceByIndex(r.interfaces[0])
	if err != nil || !hasDevice(devices, iface.Name) {
		return ""
	}
	return iface.Name
}

func hasDevice(devices []pcap.Interface, name string) bool {
	return slices.ContainsFunc(devices, func(d pcap.Interface) bool { return d.Name == name })
}

// listensEverywhere reports whether clients of a server on this address can
// come in by any interface. Traffic from this host to any of its addresses
// goes over loopback, and a host answers on one interface for the address of
// another, so that is so for all but a loopback address and a link-local one
// that names its interface.
func listensEverywhere(listen string) bool {
	if listen == "" {
		return false
	}
	ip := resolveCaptureHost(listen)
	return ip == nil || (!ip.IP.IsLoopback() && ip.Zone == "")
}

// resolveCaptureHost resolves a host or IP, with or without brackets and a
// port, as the net package does when it connects or listens; nil if it
// cannot.
func resolveCaptureHost(host string) *net.IPAddr {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return nil
	}
	ip, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return nil
	}
	return ip
}

// zoneDevice returns the interface a link-local address's zone means, by
// name or number. Every link has the same prefix, and VLANs on one NIC the
// same address, so only the zone tells them apart.
func zoneDevice(devices []pcap.Interface, zone string) string {
	if hasDevice(devices, zone) {
		return zone
	}
	index, err := strconv.Atoi(zone)
	if err != nil {
		return ""
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil || !hasDevice(devices, iface.Name) {
		return ""
	}
	return iface.Name
}

func deviceWithAddress(devices []pcap.Interface, ip netip.Addr) string {
	for _, device := range devices {
		if slices.ContainsFunc(device.Addresses, func(a pcap.InterfaceAddress) bool { return a.IP.Equal(ip.AsSlice()) }) {
			return device.Name
		}
	}
	return ""
}

// pcapIfLoopback is PCAP_IF_LOOPBACK in pcap/pcap.h.
const pcapIfLoopback = 0x1

// isLoopbackDevice reports whether a capture device is the loopback
// interface: "lo" on Linux, "lo0" on macOS, \Device\NPF_Loopback for
// Npcap on Windows. libpcap flags it on all three; the address check
// covers a libpcap that does not.
func isLoopbackDevice(d pcap.Interface) bool {
	return hasLoopbackFlag(d) || hasLoopbackAddress(d)
}

func hasLoopbackFlag(d pcap.Interface) bool { return d.Flags&pcapIfLoopback != 0 }

func hasLoopbackAddress(d pcap.Interface) bool {
	return slices.ContainsFunc(d.Addresses, func(a pcap.InterfaceAddress) bool { return a.IP.IsLoopback() })
}

// loopbackDevice returns the loopback capture device's name, "" when there
// is none (Npcap installed without loopback support). The flag comes before
// the address, because a VRF can have 127.0.0.1 too.
func loopbackDevice(devices []pcap.Interface) string {
	i := slices.IndexFunc(devices, hasLoopbackFlag)
	if i < 0 {
		i = slices.IndexFunc(devices, hasLoopbackAddress)
	}
	if i < 0 {
		return ""
	}
	return devices[i].Name
}

// StartLiveCapture opens the interfaces to read and starts recording.
func (lc *LiveCapture) StartLiveCapture() error {
	lc.lifecycle.Lock()
	defer lc.lifecycle.Unlock()
	select {
	case <-lc.stopChan:
		return errors.New("the capture has been stopped already")
	default:
	}

	open := lc.openOne
	if listensEverywhere(lc.config.Listen) {
		open = lc.openAll
	}
	taps, err := open()
	if err != nil {
		return err
	}

	lc.SetLinkType(lc.linkType)
	if err := lc.Start(); err != nil {
		for _, t := range taps {
			t.close()
		}
		return err
	}

	lc.mutex.Lock()
	lc.started = true
	lc.mutex.Unlock()

	for _, t := range taps {
		lc.read(t)
	}
	lc.pressure = startPressureMonitor(lc.pressureSample)
	if lc.merge != nil {
		lc.watchDone = make(chan struct{})
		go lc.watchInterfaces()
	}

	return nil
}

// openOne opens the one interface that carries the traffic.
func (lc *LiveCapture) openOne() ([]*tap, error) {
	handle, name, err := lc.openDevice()
	if err != nil {
		return nil, err
	}
	if lc.config.Filter != "" {
		if err := handle.SetBPFFilter(lc.config.Filter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("failed to set BPF filter '%s': %w", lc.config.Filter, err)
		}
	}
	lc.linkType = handle.LinkType()
	return []*tap{newTap(tapSpec{name: name}, handle)}, nil
}

// openAll opens every interface the server's clients can come in by. It
// fails only when none opens: the error is then the first one's, as in
// openDevice.
func (lc *LiveCapture) openAll() ([]*tap, error) {
	specs, left, view, err := lc.scanInterfaces()
	if err != nil {
		return nil, err
	}
	taps, failed := openServerTaps(specs, lc.config)
	if len(taps) == 0 {
		if len(failed) == 0 {
			return nil, errors.New("failed to open any network device: no capture device found")
		}
		return nil, fmt.Errorf("failed to open any network device: %w", failed[0].err)
	}
	lc.warnLeftOut(left, failed)
	for _, t := range taps {
		view.scopes[t] = t.spec.scope
	}
	lc.host.Store(newHostViews(view, &hostView{}))
	lc.mergeInto()
	return taps, nil
}

// warnLeftOut names the interfaces that the capture does without, each once:
// what their clients send is missing from it.
func (lc *LiveCapture) warnLeftOut(tooMany []string, failed []failedTap) {
	leftOut := map[string]bool{}
	var names []string
	for _, name := range tooMany {
		leftOut[name] = true
		if !lc.leftOut[name] {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		iqlog.Warnf("Packet capture: it reads %d interfaces at most, and leaves out %s", maxTaps, strings.Join(names, ", "))
	}
	for _, f := range failed {
		leftOut[f.name] = true
		if !lc.leftOut[f.name] {
			iqlog.Warnf("Packet capture: it leaves out %v", f.err)
		}
	}
	lc.leftOut = leftOut
}

// scanInterfaces returns what the capture is to read, given the interfaces
// there are now, those there is no room for, and what the host accepts packets
// for.
func (lc *LiveCapture) scanInterfaces() (specs []tapSpec, left []string, view *hostView, err error) {
	taps := lc.openTaps()
	devices, links, err := listInterfaces()
	for again := 0; again < 2 && err == nil && lacksOne(taps, devices, links); again++ {
		devices, links, err = listInterfaces()
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list capture devices: %w", err)
	}
	reading := make([]tapSpec, 0, len(taps))
	for _, t := range taps {
		reading = append(reading, t.spec)
	}
	lc.routes = findRouted(devices, links, lc.routes)
	specs, left = serverTaps(devices, links, defaultInterfaces(devices, links), reading)
	return specs, left, newHostView(devices, routesToHost()), nil
}

// lacksOne reports whether a list has no entry for an interface that can still
// be read. Lists can miss one while others come and go. Reads fail once it is
// gone, but libpcap before 1.10 says so only once.
func lacksOne(taps []*tap, devices []pcap.Interface, links map[string]link) bool {
	return slices.ContainsFunc(taps, func(t *tap) bool {
		return t.spec.index != 0 && t.reads(t.spec) && deviceOf(t.spec, devices, links) < 0
	})
}

// mergeInto makes the output one Ethernet capture of several interfaces.
func (lc *LiveCapture) mergeInto() {
	lc.linkType = layers.LinkTypeEthernet
	lc.merge = &frameMerger{record: func(f capturedFrame) {
		lc.notifyObservers(f.data, f.info)
		_ = lc.capturePacketOwned(f.data, f.info.Timestamp, f.info.Length)
	}}
}

// read starts the tap's loop.
func (lc *LiveCapture) read(t *tap) {
	if lc.merge != nil {
		t.queue = lc.merge.join()
	}
	lc.tapsMu.Lock()
	lc.taps = append(lc.taps, t)
	lc.tapsMu.Unlock()
	go lc.captureLoop(t)
	<-t.ready
}

// watchInterfaces keeps a server capture on every interface its clients can
// come in by, as interfaces come up and go away.
func (lc *LiveCapture) watchInterfaces() {
	defer close(lc.watchDone)
	next := time.NewTimer(lc.scanInterval)
	defer next.Stop()
	for {
		select {
		case <-lc.stopChan:
			return
		case <-next.C:
			var took time.Duration
			if !lc.FileFull() {
				took = lc.updateTaps()
			}
			next.Reset(max(lc.scanInterval, scanPause*took))
		}
	}
}

// updateTaps looks for changes and follows them. It returns how long it took to
// look.
func (lc *LiveCapture) updateTaps() (took time.Duration) {
	began := time.Now()
	want, left, view, err := lc.scanInterfaces()
	took = time.Since(began)
	if err != nil {
		iqlog.Debugf("Packet capture: looking for interfaces: %v", err)
		return took
	}
	var missing []tapSpec
	view.scopes, missing = tapChanges(lc.openTaps(), want)
	fresh, failed := openServerTaps(missing, lc.config)
	lc.warnLeftOut(left, failed)
	for _, t := range fresh {
		view.scopes[t] = t.spec.scope
	}
	lc.host.Store(lc.host.Load().followedBy(view))
	for _, t := range fresh {
		lc.read(t)
		iqlog.Infof("Packet capture: also capturing on %s", t.spec.name)
	}
	var stale []*tap
	for _, t := range lc.openTaps() {
		if _, ok := view.scopes[t]; !ok {
			stale = append(stale, t)
		}
	}
	if len(stale) > 0 {
		lc.awaitLast(stale)
		lc.retire(stale)
	}
	return took
}

// retire ends taps and keeps what they counted.
func (lc *LiveCapture) retire(taps []*tap) {
	closeTaps(taps)
	awaitEnd(taps)
	// The other interfaces can still hand over packets older than the last
	// ones of these.
	time.Sleep(mergeDelay)
	for _, t := range taps {
		lc.merge.leave(t.queue)
	}

	lc.tapsMu.Lock()
	defer lc.tapsMu.Unlock()
	for _, t := range taps {
		load := t.sample()
		lc.gone.recv += load.recv
		lc.gone.drop += load.drop
		lc.gone.cpu += load.cpu
	}
	lc.taps = slices.DeleteFunc(lc.taps, func(t *tap) bool { return slices.Contains(taps, t) })
}

// load is what the capture has taken so far on all its interfaces.
func (lc *LiveCapture) load() tapLoad {
	lc.tapsMu.Lock()
	defer lc.tapsMu.Unlock()
	sum := lc.gone
	sum.statsOK, sum.cpuOK = true, true
	for _, t := range lc.taps {
		l := t.sample()
		sum.recv += l.recv
		sum.drop += l.drop
		sum.cpu += l.cpu
		sum.statsOK = sum.statsOK && l.statsOK
		sum.cpuOK = sum.cpuOK && l.cpuOK
	}
	return sum
}

// StopLiveCapture drains pending packets, closes the capture handles and
// releases the output file. It is safe to call repeatedly. The kernel gets
// a read timeout to deliver buffered packets before the loops exit.
func (lc *LiveCapture) StopLiveCapture() error {
	lc.stopOnce.Do(func() {
		lc.lifecycle.Lock()
		defer lc.lifecycle.Unlock()
		close(lc.stopChan)

		lc.mutex.RLock()
		started := lc.started
		lc.mutex.RUnlock()
		if !started {
			return
		}
		if lc.watchDone != nil {
			<-lc.watchDone
		}

		taps := lc.openTaps()
		lc.awaitLast(taps)
		lc.pressure.stop()

		closeTaps(taps)
		awaitEnd(taps)
	})
	if lc.merge != nil {
		for _, t := range lc.openTaps() {
			lc.merge.leave(t.queue)
		}
	}

	return lc.Stop()
}

// Sync flushes packets through the call time and returns the capture files.
// Libpcap delivers blocks when full or after a read timeout. Sync waits for
// a packet stamped after the call, or a read timeout plus margin on quiet
// links, before flushing the ring. This includes pending data and control
// records in post-run analysis.
func (lc *LiveCapture) Sync() ([]string, error) {
	lc.mutex.RLock()
	started := lc.started
	lc.mutex.RUnlock()
	called := time.Now()
	if started {
		// One whose interface is down would take all of the time.
		reading := slices.DeleteFunc(lc.openTaps(), func(t *tap) bool { return t.failing.Load() })
		lc.awaitDelivery(reading, called, deliveryTimeout)
		if lc.merge != nil {
			lc.merge.flush(called)
		}
	}
	return lc.PacketCapture.Sync()
}

// awaitLast gives the kernel the time to hand over what taps have taken before they
// are closed. It can still do so where a read has failed, as when the interface is
// gone.
func (lc *LiveCapture) awaitLast(taps []*tap) {
	lc.awaitDelivery(taps, time.Now().Add(deliveryTimeout), deliveryTimeout)
}

// awaitDelivery returns once the loops of taps have handed on a packet stamped at
// or after since, or have exited, or limit has passed. A write can hold them up for
// longer, on a slow drive or a full volume, while packets wait in the kernel. So that
// time does not count until it is more than patience.
func (lc *LiveCapture) awaitDelivery(taps []*tap, since time.Time, limit time.Duration) {
	began := time.Now()
	var heldUp time.Duration
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for _, t := range taps {
		for t.lastPacketNs.Load() < since.UnixNano() && !t.ended() {
			asked := time.Now()
			active := lc.IsActive() // which waits for a write
			if heldUp < lc.patience {
				heldUp += time.Since(asked) // all of it: after a long one the loops need their time too
			}
			if !active || time.Since(began) > limit+heldUp {
				return
			}
			select {
			case <-t.done:
			case <-tick.C:
			}
		}
	}
}

// drainTimeout bounds the wait for the loops to finish writing after the
// handles have been closed.
const drainTimeout = 5 * time.Second

// captureLoop reads, observes and records each packet of an interface on one
// goroutine locked to its OS thread. The pressure monitor can then attribute
// the thread's CPU time to capture processing.
func (lc *LiveCapture) captureLoop(t *tap) {
	defer close(t.done)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.enter()
	defer t.leave()
	close(t.ready)
	for {
		data, info, err := t.handle.ReadPacketData()
		good := err == nil || captureReadRetry(err)
		t.failing.Store(!good)
		switch {
		case err == nil:
			lc.take(t, data, info)
		case captureReadDone(err):
			return
		case good:
			if lc.merge != nil {
				lc.merge.release(time.Now())
			}
		default:
			// An interface that is down can come back. watchInterfaces closes
			// the tap of one that is gone.
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// take records a packet. It closes the tap once the file is full, unless
// someone observes.
func (lc *LiveCapture) take(t *tap, data []byte, info gopacket.CaptureInfo) {
	if lc.merge != nil {
		lc.takeMerged(t, data, info)
		return
	}
	observed := lc.notifyObservers(data, info)
	if err := lc.capturePacketOwned(data, info.Timestamp, info.Length); err != nil {
		return
	}
	t.lastPacketNs.Store(info.Timestamp.UnixNano())
	if !observed && lc.FileFull() {
		t.close()
	}
}

// takeMerged is take for a capture of several interfaces.
func (lc *LiveCapture) takeMerged(t *tap, data []byte, info gopacket.CaptureInfo) {
	stamped, arrived := info.Timestamp, time.Now()
	frame, info, ok := ethernetFrame(t.linkType, t.spec.vlan, data, info, lc.config.snapLen())
	if ok && lc.host.Load().records(t, stamped, frame) {
		lc.merge.add(t.queue, capturedFrame{data: frame, info: info, arrived: arrived})
	}
	t.lastPacketNs.Store(stamped.UnixNano())
	if lc.FileFull() {
		t.close()
	}
}

// captureReadDone reports whether a ReadPacketData error ends the capture:
// the handle was closed or the source is exhausted.
func captureReadDone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.EBADF) ||
		errors.Is(err, pcap.NextErrorNoMorePackets) || strings.Contains(err.Error(), "use of closed file")
}

// captureReadRetry reports whether a ReadPacketData error is the read
// timeout or another one worth retrying at once.
func captureReadRetry(err error) bool {
	return errors.Is(err, pcap.NextErrorTimeoutExpired) || errors.Is(err, syscall.EAGAIN)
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

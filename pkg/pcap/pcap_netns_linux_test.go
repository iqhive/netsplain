//go:build linux && cgo

package pcap

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"golang.org/x/sys/unix"
)

// inOwnNetwork is inOwnNamespaces for a test that makes interfaces.
func inOwnNetwork(t *testing.T) bool {
	t.Helper()
	return inOwnNamespaces(t, syscall.CLONE_NEWNET)
}

func ip(t *testing.T, args string) {
	t.Helper()
	if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
		skipLiveCapture(t, "ip %s: %v: %s", args, err, out)
	}
	if strings.HasSuffix(args, " up") {
		awaitLinks(t)
	}
}

// awaitLinks returns once all links that are up and connected take packets. The kernel
// gets them ready a moment after that, also the far end of a cable, and drops what is
// sent by them until then.
func awaitLinks(t *testing.T) {
	t.Helper()
	notReady := regexp.MustCompile(`[<,]LOWER_UP\b.* state (DOWN|LOWERLAYERDOWN) `)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		out, err := exec.Command("ip", "-o", "link", "show").CombinedOutput()
		if err == nil && !notReady.Match(out) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a link is not ready yet: %v: %s", err, out)
		}
	}
}

// cable makes an interface and the other end of its cable, which has the
// same name with "-far" and stands for the network there.
func cable(t *testing.T, name string, addresses ...string) {
	t.Helper()
	ip(t, "link add "+name+" type veth peer name "+name+"-far")
	for _, a := range addresses {
		ip(t, "addr add "+a+" dev "+name)
	}
	ip(t, "link set "+name+"-far up")
	ip(t, "link set "+name+" up")
}

// addLink makes a link of a type that not every kernel has, and reports
// whether this one does.
func addLink(t *testing.T, name, address, args string) bool {
	t.Helper()
	if out, err := exec.Command("ip", strings.Fields("link add name "+name+" "+args)...).CombinedOutput(); err != nil {
		t.Logf("left out: no %s here: %v: %s", name, err, out)
		return false
	}
	if address != "" {
		ip(t, "addr add "+address+" dev "+name)
	}
	ip(t, "link set "+name+" up")
	return true
}

// awaitLocal returns once the kernel takes an IPv6 address for one of this host.
// On a busy machine that is some time after it was added, and until then packets to
// it would look for a neighbour.
func awaitLocal(t *testing.T, address string) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		out, err := exec.Command("ip", "-6", "route", "show", "table", "all", "type", "local").CombinedOutput()
		if strings.Contains(string(out), "local "+address+" ") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is not an address of this host yet: %v: %s", address, err, out)
		}
	}
}

// neighbour is the MAC address of all hosts beyond the cables.
const neighbour = "02:00:00:00:00:09"

// onOwnThread runs do on a thread that ends with it, and so can move to
// another network namespace.
func onOwnThread(do func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		do()
	}()
	<-done
}

// container makes a network namespace such as a container has. within runs a
// function there, and ip knows the namespace by its path.
func container(t *testing.T) (within func(do func()), path string) {
	t.Helper()
	var ns *os.File
	var err error
	onOwnThread(func() {
		if err = unix.Unshare(unix.CLONE_NEWNET); err == nil {
			ns, err = os.Open("/proc/thread-self/ns/net")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ns.Close() })
	within = func(do func()) {
		t.Helper()
		var err error
		onOwnThread(func() {
			if err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err == nil {
				do()
			}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return within, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), ns.Fd())
}

// wire is the way to an interface from the other end of a cable. tag is the
// VLAN tag that frames get on it.
type wire struct {
	from, to string
	tag      []byte
}

// datagrams returns a function that puts a datagram with an id on the wire,
// from a host there to an address of this one.
func (w wire) datagrams(t *testing.T) (send func(id uint32, to string), stop func()) {
	t.Helper()
	target, err := net.InterfaceByName(w.to)
	if err != nil {
		t.Fatal(err)
	}
	h, err := pcap.OpenLive(w.from, 128, false, pcapReadTimeout)
	if err != nil {
		t.Fatal(err)
	}
	source, err := net.ParseMAC(neighbour)
	if err != nil {
		t.Fatal(err)
	}
	return func(id uint32, to string) {
		t.Helper()
		frame := slices.Concat(target.HardwareAddr, source, w.tag, []byte{0x08, 0x00}, udpPacket(t, id, "10.77.0.9", to))
		if err := h.WritePacketData(frame); err != nil {
			t.Fatal(err)
		}
	}, h.Close
}

// sendIP puts an IPv4 packet on the wire.
func (w wire) sendIP(t *testing.T, packet []byte) {
	t.Helper()
	target, err := net.InterfaceByName(w.to)
	if err != nil {
		t.Fatal(err)
	}
	h, err := pcap.OpenLive(w.from, 256, false, pcapReadTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := h.WritePacketData(slices.Concat(target.HardwareAddr, []byte{2, 0, 0, 0, 0, 9, 0x08, 0x00}, packet)); err != nil {
		t.Fatal(err)
	}
}

// throughGRE wraps an IP packet as the far end of the tunnel in
// TestLiveCaptureVRFSmoke does.
func throughGRE(t *testing.T, packet []byte) []byte {
	t.Helper()
	protocol := layers.EthernetTypeIPv4
	if packet[0]>>4 == 6 {
		protocol = layers.EthernetTypeIPv6
	}
	outer := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolGRE, SrcIP: net.IPv4(10, 77, 0, 50), DstIP: net.IPv4(10, 77, 0, 1)}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, outer, &layers.GRE{Protocol: protocol}, gopacket.Payload(packet)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (w wire) send(t *testing.T, id uint32, to string) {
	t.Helper()
	send, stop := w.datagrams(t)
	defer stop()
	send(id, to)
}

// serverRun is the capture of a server that listens on every address, and
// what was sent meanwhile, by the number each datagram carries.
type serverRun struct {
	t    *testing.T
	lc   *LiveCapture
	out  string
	sent map[uint32]string
	// crossing says of which datagrams one can be recorded twice.
	crossing string
}

func startServerRun(t *testing.T, scanInterval time.Duration) *serverRun {
	t.Helper()
	out := filepath.Join(t.TempDir(), "server.pcap")
	lc, err := NewLiveCapture(CaptureConfig{OutputFile: out, Listen: "0.0.0.0", Filter: "udp port 5201", SnapLen: HeaderSnapLen})
	if err != nil {
		t.Fatal(err)
	}
	lc.scanInterval = scanInterval
	if err := lc.StartLiveCapture(); err != nil {
		skipLiveCapture(t, "live capture unavailable here: %v", err)
	}
	return &serverRun{t: t, lc: lc, out: out, sent: map[uint32]string{}}
}

// asked returns how many addresses the kernel was asked about since the last
// scan, and the ranges that it accepts packets for around them.
func (r *serverRun) asked() (addresses int, ranges []netip.Prefix) {
	host := r.lc.host.Load()
	host.mu.Lock()
	defer host.mu.Unlock()
	return len(host.asked), slices.Clone(host.ranges)
}

func (r *serverRun) next(what string) uint32 {
	id := uint32(len(r.sent) + 1)
	r.sent[id] = what
	return id
}

// request sends a datagram over a wire to an address of this host.
func (r *serverRun) request(w wire, to, what string) {
	r.t.Helper()
	w.send(r.t, r.next("a request to "+what), to)
}

// answer sends a datagram from an address of this host, by the way that its
// routes say.
func (r *serverRun) answer(from, to, what string) {
	r.t.Helper()
	r.write(&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(from), Port: 5201}}, net.JoinHostPort(to, "40000"), "an answer "+what)
}

// write sends a datagram from this process. Nobody listens, so a second one
// on the same connection would only be refused.
func (r *serverRun) write(d *net.Dialer, to, what string) {
	r.t.Helper()
	conn, err := d.Dial("udp", to)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(packet(r.next(what), 32)); err != nil {
		r.t.Fatal(err)
	}
}

// around sends requests over a wire while change runs and the capture takes
// note of it.
func (r *serverRun) around(w wire, to, what string, change func()) {
	r.t.Helper()
	send, hangUp := w.datagrams(r.t)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer hangUp()
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Microsecond):
				send(r.next("a request while "+what), to)
			}
		}
	}()
	defer func() {
		close(stop)
		<-stopped
	}()
	change()
	r.lc.updateTaps()
}

// waitFor returns once the capture reads the interface, or no longer does.
func (r *serverRun) waitFor(name string, reads bool, meanwhile ...func()) {
	r.t.Helper()
	// On a busy machine a look at the interfaces can take long, and the pause after
	// it is scanPause times as long.
	deadline := time.Now().Add(time.Minute)
	for slices.Contains(strings.Split(r.lc.DeviceName(), ", "), name) != reads {
		if time.Now().After(deadline) {
			r.t.Fatalf("capturing on %s: is %s in it? want %v", r.lc.DeviceName(), name, reads)
		}
		for _, do := range meanwhile {
			do()
		}
		time.Sleep(time.Millisecond)
	}
}

// check stops the capture. Its file must have every datagram once, in order.
func (r *serverRun) check() {
	t := r.t
	t.Helper()
	// Some datagrams leave only once their neighbour has been found. Then the
	// links are quiet, and nothing may be held up for want of another packet.
	recorded := 0
	for deadline := time.Now().Add(3 * time.Second); recorded < len(r.sent) && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		recorded, _ = r.lc.GetStats()
	}
	if recorded < len(r.sent) {
		t.Errorf("%d packets are recorded on quiet links, %d were sent", recorded, len(r.sent))
	}
	r.stop()
}

// stop stops the capture and does the rest of check.
func (r *serverRun) stop() {
	t := r.t
	t.Helper()
	if err := r.lc.StopLiveCapture(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(r.out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	file, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint32]int{}
	var last time.Time
	for {
		data, info, err := file.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		p := gopacket.NewPacket(data, file.LinkType(), gopacket.Default)
		udp, ok := p.TransportLayer().(*layers.UDP)
		if !ok {
			t.Fatalf("does not decode: %v", p)
		}
		got[binary.BigEndian.Uint32(udp.Payload)]++
		if info.Timestamp.Before(last) {
			t.Errorf("a packet stamped %v follows one stamped %v", info.Timestamp, last)
		}
		last = info.Timestamp
	}
	wrong, crossed := map[string]int{}, false
	for id, what := range r.sent {
		switch {
		case got[id] == 1:
		case got[id] == 2 && what == r.crossing && !crossed:
			crossed = true
		default:
			wrong[fmt.Sprintf("%s was recorded %d times, want once", what, got[id])]++
		}
	}
	for _, what := range slices.Sorted(maps.Keys(wrong)) {
		t.Errorf("%s (%d such packets)", what, wrong[what])
	}
}

// The kernel's interfaces are listed with their numbers, addresses and state,
// each once, also where an address has a label.
func TestListInterfaces(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24", "10.77.0.2/32 label near:vip", "2001:db8:77::1/64 nodad")
	cable(t, "other", "10.80.0.1/24 label vip")
	ip(t, "link add ptp type veth peer name ptp-far") // stays down
	ip(t, "addr add 10.81.0.1 peer 10.81.0.2 dev ptp")
	devices, links, err := listInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != len(ifaces) || len(links) != len(ifaces) {
		t.Errorf("%d devices and %d links, want %d", len(devices), len(links), len(ifaces))
	}
	for i, d := range devices {
		iface, err := net.InterfaceByName(d.Name)
		if err != nil {
			t.Fatal(err)
		}
		l := links[d.Name]
		if up := iface.Flags&net.FlagUp != 0; l.index != iface.Index || l.down == up || hasLoopbackFlag(d) != (d.Name == "lo") {
			t.Errorf("%s: %+v with flags %x, want %+v", d.Name, l, d.Flags, iface)
		}
		if i > 0 && links[devices[i-1].Name].down && !l.down {
			t.Errorf("%s comes after %s, which is down", d.Name, devices[i-1].Name)
		}
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for _, a := range d.Addresses {
			got = append(got, a.IP.String())
		}
		for _, a := range addrs {
			want = append(want, a.(*net.IPNet).IP.String())
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s has %v, want %v", d.Name, got, want)
		}
	}
}

// The interface that has the source address is not always the one that
// carries the traffic: hosts that announce their own address keep it on
// loopback, and links without a number of their own borrow one.
func TestDeviceForPeerAsksTheKernel(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	ip(t, "addr add 10.255.0.1/32 dev lo")
	cable(t, "first", "10.77.0.1/24", "2001:db8:77::1/64 nodad")
	cable(t, "borrows", "10.77.0.1/32")
	ip(t, "route add 10.88.0.0/24 dev first src 10.255.0.1")
	ip(t, "route add 10.99.0.0/24 dev borrows src 10.77.0.1")
	awaitLocal(t, "2001:db8:77::1")
	devices, _, err := listInterfaces()
	if err != nil {
		skipLiveCapture(t, "cannot list capture devices: %v", err)
	}
	for _, tt := range []struct{ what, peer, want string }{
		{"a neighbour", "10.77.0.9", "first"},
		{"a host reached from the address on loopback", "10.88.0.5", "first"},
		{"a host behind the link with a borrowed address", "10.99.0.5", "borrows"},
		{"this host's address on loopback", "10.255.0.1", "lo"},
		{"this host's address on a NIC", "10.77.0.1", "lo"},
		{"an IPv6 neighbour", "2001:db8:77::9", "first"},
		{"this host's IPv6 address on a NIC", "2001:db8:77::1", "lo"},
	} {
		if got := deviceForPeer(devices, tt.peer); got != tt.want {
			t.Errorf("%s (%s): %q, want %q", tt.what, tt.peer, got, tt.want)
		}
	}

	// A client under "ip vrf exec" has its own routes, and the VRF for a
	// loopback. Only its sockets know of it.
	if !addLink(t, "mgmt", "", "type vrf table 10") {
		return
	}
	cable(t, "inside", "10.90.0.1/24")
	ip(t, "link set inside master mgmt")
	ip(t, "route add default via 10.90.0.9 dev inside table 10")
	ip(t, "route add default via 10.77.0.9 dev first")
	vrf, err := net.InterfaceByName("mgmt")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		remote string
		via    int
		want   string
	}{
		{"203.0.113.5", vrf.Index, "inside"},
		{"10.90.0.1", vrf.Index, "mgmt"},
		{"203.0.113.5", 0, "first"},
	} {
		local := netip.Addr{}
		if tt.via != 0 {
			local = netip.MustParseAddr("10.90.0.1")
		}
		r, err := lookUpRoute(local, netip.MustParseAddr(tt.remote), tt.via, false)
		if err != nil || len(r.interfaces) != 1 {
			t.Errorf("route to %s by interface %d: %+v, %v", tt.remote, tt.via, r, err)
			continue
		}
		if i, err := net.InterfaceByIndex(r.interfaces[0]); err != nil || i.Name != tt.want {
			t.Errorf("route to %s by interface %d: %+v, %v; want %s", tt.remote, tt.via, i, err, tt.want)
		}
	}
}

// A server that listens on every address records each client once, whichever
// interface it comes in by, also one that comes up later or comes back. A
// test that only passes through the host is on two of them and is recorded
// once too.
func TestLiveCaptureEveryInterfaceSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	cable(t, "other", "10.80.0.1/24")
	ip(t, "route add default via 10.77.0.9 dev near")
	r := startServerRun(t, 50*time.Millisecond)
	began := time.Now()

	near := wire{from: "near-far", to: "near"}
	r.request(near, "10.77.0.1", "the NIC's address")
	r.write(&net.Dialer{}, "127.0.0.1:5201", "a request to loopback")
	r.write(&net.Dialer{}, "10.77.0.1:5201", "a request to the NIC's address from this host")
	// What a router does: the packet comes in here and goes out there.
	passedOn := r.next("a packet to a host behind this one")
	near.send(t, passedOn, "10.80.0.9")
	wire{from: "other", to: "other-far"}.send(t, passedOn, "10.80.0.9")

	late := wire{from: "late-far", to: "late"}
	cable(t, "late", "10.78.0.1/24")
	r.waitFor("late", true)
	r.request(late, "10.78.0.1", "an interface that came up later")
	ip(t, "link del late")
	r.waitFor("late", false)
	cable(t, "late", "10.78.0.1/24")
	r.waitFor("late", true)
	r.request(late, "10.78.0.1", "an interface that came back")

	// The NIC is read on while others come and go on it.
	sendNear, stopNear := near.datagrams(t)
	defer stopNear()
	steady := func() {
		sendNear(r.next("a request to the NIC's address, while others came and went on it"), "10.77.0.1")
	}
	if addLink(t, "guest", "10.77.0.3/24", "link near type macvlan mode bridge") {
		sendGuest, stopGuest := wire{from: "near-far", to: "guest"}.datagrams(t)
		for range 200 {
			steady()
			sendGuest(r.next("a request to the address of the one that came"), "10.77.0.3")
			time.Sleep(time.Millisecond)
		}
		stopGuest()
		ip(t, "link del guest")
	}
	if addLink(t, "guest", "10.77.30.1/24", "link near type vlan id 30") {
		r.waitFor("guest", true, steady)
		ip(t, "link del guest")
		r.waitFor("guest", false, steady)
	}

	// The default route decides what is recorded of traffic passed on, and
	// moving it leaves out nothing else.
	ip(t, "route replace default via 10.80.0.9 dev other")
	for range 200 {
		steady()
		time.Sleep(time.Millisecond)
	}
	load, ok := r.lc.CaptureLoad(began, time.Now())
	if n := uint64(len(r.sent)); !ok || !load.HaveStats || load.Dropped != 0 || load.Received > 2*n {
		t.Errorf("capture load %+v (ok %v) for %d packets, interfaces gone in between", load, ok, n)
	}
	r.check()
}

// The answers do not always leave by the interface that the requests came in
// by, and some interfaces show each other's packets. Each is recorded once,
// whichever way it takes.
func TestLiveCaptureEveryPathSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	ip(t, "addr add 10.77.0.77/24 dev near label near:vip")
	ip(t, "route add default via 10.77.0.9 dev near")
	ip(t, "neigh add 10.77.0.9 dev near nud permanent lladdr "+neighbour)
	cable(t, "other", "10.80.0.1/24")
	ip(t, "neigh add 10.80.0.9 dev other nud permanent lladdr "+neighbour)
	ip(t, "route add local 10.99.0.0/24 dev lo")
	inContainer, containerPath := container(t)

	vlan := addLink(t, "vlan", "10.77.10.1/24", "link near type vlan id 10")
	tagged := addLink(t, "vlan-tag", "10.77.11.1/24", "link near type vlan id 11 reorder_hdr off")
	inner := vlan && addLink(t, "vlan-in-vlan", "10.77.12.1/24", "link vlan type vlan id 10")
	macvlan := addLink(t, "mac", "10.77.0.2/24", "link near type macvlan mode bridge")
	ipvlan := addLink(t, "ipv", "10.80.0.2/24", "link other type ipvlan mode l2")
	cable(t, "third", "10.81.0.1/24")
	ip(t, "neigh add 10.81.0.9 dev third nud permanent lladdr "+neighbour)
	routed := addLink(t, "ipv-l3", "10.81.0.2/24", "link third type ipvlan mode l3")
	cable(t, "bare")
	bare := addLink(t, "mac-bare", "10.82.0.1/24", "link bare type macvlan mode bridge")
	bridge := addLink(t, "bridge0", "10.83.0.1/24", "type bridge")
	cable(t, "port", "10.83.0.5/24")
	tunnel := addLink(t, "tunnel", "10.9.0.1/24", "type ipip local 10.77.0.1 remote 10.77.0.50 dev near")
	cable(t, "labelled")
	ip(t, "addr add 10.84.0.1/24 dev labelled label vip")
	// The host's end of a container's cable, as Calico and the networks of
	// AWS and GKE for Kubernetes make it.
	cable(t, "pod")
	ip(t, "route add 10.1.1.2 dev pod scope link")
	ip(t, "neigh add 10.1.1.2 dev pod nud permanent lladdr "+neighbour)
	cable(t, "mirror")
	stacked := macvlan && addLink(t, "ipv-on-mac", "10.77.0.4/24", "link mac type ipvlan mode l2")

	// Containers on the same NICs, and the ways there.
	join := func(name, nic, address, kind string) {
		t.Helper()
		ip(t, "link add name "+name+" link "+nic+" type "+kind)
		ip(t, "link set "+name+" netns "+containerPath)
		inContainer(func() {
			ip(t, "addr add "+address+" dev "+name)
			ip(t, "link set "+name+" up")
		})
	}
	if macvlan {
		join("eth0", "near", "10.77.0.3/24", "macvlan mode bridge")
		ip(t, "route add 10.77.0.3/32 dev mac")
		ip(t, "route add 10.77.0.8/32 dev mac")
		ip(t, "neigh add 10.77.0.8 dev mac nud permanent lladdr "+neighbour)
	}
	if ipvlan {
		join("eth1", "other", "10.80.0.3/24", "ipvlan mode l2")
		ip(t, "route add 10.80.0.3/32 dev ipv")
		ip(t, "route add 10.80.0.8/32 dev ipv")
		ip(t, "neigh add 10.80.0.8 dev ipv nud permanent lladdr "+neighbour)
	}
	if routed {
		ip(t, "route add 10.81.0.8/32 dev ipv-l3")
		ip(t, "neigh add 10.81.0.8 dev third nud permanent lladdr "+neighbour)
	}
	if bridge {
		ip(t, "link set port master bridge0")
		ip(t, "route replace 10.83.0.0/24 dev bridge0 src 10.83.0.1 metric 0")
		ip(t, "neigh add 10.83.0.9 dev bridge0 nud permanent lladdr "+neighbour)
	}
	r := startServerRun(t, time.Hour)
	t.Logf("capturing on %s", r.lc.DeviceName())
	if strings.Contains(r.lc.DeviceName(), "mirror") {
		t.Errorf("capturing on %s; the interface without an address and a route only sees copies", r.lc.DeviceName())
	}

	near := wire{from: "near-far", to: "near"}
	other := wire{from: "other-far", to: "other"}
	r.request(wire{from: "labelled-far", to: "labelled"}, "10.84.0.1", "an address whose label has another name than its interface")
	r.request(wire{from: "pod-far", to: "pod"}, "10.77.0.1", "the NIC's address from a container behind an interface without one")
	r.answer("10.77.0.1", "10.1.1.2", "to a container behind an interface without an address")
	if stacked {
		r.request(wire{from: near.from, to: "ipv-on-mac"}, "10.77.0.4", "the address of an ipvlan on a macvlan")
	}
	r.request(near, "10.77.0.1", "the NIC's address")
	r.request(near, "10.77.0.77", "an address with a label")
	r.answer("10.77.0.1", "10.77.0.9", "from the NIC's address")
	r.request(wire{near.from, near.to, []byte{0x81, 0x00, 0xa0, 0x00}}, "10.77.0.1", "the NIC's address, with a priority tag")
	r.request(other, "10.80.0.1", "the address of another NIC")
	r.request(other, "10.77.0.1", "the first NIC's address by another one")
	r.request(other, "10.99.0.7", "an address that no interface has")
	r.answer("10.99.0.7", "10.80.0.9", "from an address that no interface has")
	if vlan {
		tagged := wire{near.from, "vlan", []byte{0x81, 0x00, 0x00, 0x0a}}
		r.request(tagged, "10.77.10.1", "a VLAN's address")
		r.request(tagged, "10.77.0.1", "the NIC's address through the VLAN")
		r.request(near, "10.77.10.1", "a VLAN's address outside the VLAN")
		r.answer("10.77.10.1", "203.0.113.5", "from a VLAN's address outside the VLAN")
		ip(t, "neigh add 10.77.10.9 dev vlan nud permanent lladdr "+neighbour)
		r.answer("10.77.10.1", "10.77.10.9", "in a VLAN")
	}
	if inner {
		r.request(wire{near.from, "vlan-in-vlan", []byte{0x81, 0x00, 0x00, 0x0a, 0x81, 0x00, 0x00, 0x0a}}, "10.77.12.1", "the address of a VLAN in another with the same number")
	}
	if tagged {
		r.request(wire{near.from, "vlan-tag", []byte{0x81, 0x00, 0x00, 0x0b}}, "10.77.11.1", "the address of a VLAN that keeps the tag on")
		ip(t, "neigh add 10.77.11.9 dev vlan-tag nud permanent lladdr "+neighbour)
		r.answer("10.77.11.1", "10.77.11.9", "in a VLAN that keeps the tag on")
	}
	if macvlan {
		r.request(wire{from: near.from, to: "mac"}, "10.77.0.2", "a macvlan's address")
		r.answer("10.77.0.2", "10.77.0.9", "from a macvlan's address by the NIC")
		r.answer("10.77.0.2", "10.77.0.8", "through a macvlan")
		inContainer(func() {
			r.write(&net.Dialer{}, "10.77.0.2:5201", "a request to a macvlan from a container on the same NIC")
		})
		r.answer("10.77.0.2", "10.77.0.3", "through a macvlan to a container on the same NIC")
	}
	if ipvlan {
		r.request(wire{from: other.from, to: "ipv"}, "10.80.0.2", "an ipvlan's address")
		r.answer("10.80.0.2", "10.80.0.9", "from an ipvlan's address by the NIC")
		r.answer("10.80.0.2", "10.80.0.8", "through an ipvlan")
		inContainer(func() {
			r.write(&net.Dialer{}, "10.80.0.2:5201", "a request to an ipvlan from a container on the same NIC")
		})
		r.answer("10.80.0.2", "10.80.0.3", "through an ipvlan to a container on the same NIC")
	}
	if routed {
		r.request(wire{from: "third-far", to: "ipv-l3"}, "10.81.0.2", "the address of an ipvlan in L3 mode")
		r.answer("10.81.0.2", "10.81.0.9", "from the address of an ipvlan in L3 mode by the NIC")
		r.answer("10.81.0.2", "10.81.0.8", "through an ipvlan in L3 mode")
	}
	if bare {
		r.request(wire{from: "bare-far", to: "mac-bare"}, "10.82.0.1", "a macvlan's address on a NIC without one")
	}
	if bridge {
		r.request(wire{from: "port-far", to: "bridge0"}, "10.83.0.1", "a bridge's address")
		r.answer("10.83.0.1", "10.83.0.9", "from a bridge's address")
	}
	if tunnel {
		r.request(near, "10.9.0.1", "a tunnel's address outside the tunnel")
		r.answer("10.9.0.1", "203.0.113.5", "from a tunnel's address outside the tunnel")
		r.answer("10.9.0.1", "10.9.0.9", "through a tunnel")
	}
	r.check()
}

// A VRF shows what passes through its interfaces a second time, and what a
// client on this host sends to the server in the same VRF first.
func TestLiveCaptureVRFSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	ip(t, "route add default via 10.77.0.9 dev near")
	if !addLink(t, "blue", "127.0.0.1/8", "type vrf table 10") {
		t.Skip("no VRF here")
	}
	cable(t, "inside")
	ip(t, "link set inside master blue")
	ip(t, "addr add 10.90.0.1/24 dev inside")
	ip(t, "neigh add 10.90.0.9 dev inside nud permanent lladdr "+neighbour)
	ip(t, "addr add 2001:db8:90::1/64 dev inside nodad")
	ip(t, "neigh add 10.77.0.50 dev near nud permanent lladdr "+neighbour)
	tunnel := addLink(t, "tunnel", "", "type gre local 10.77.0.1 remote 10.77.0.50 dev near")
	if tunnel {
		ip(t, "link set tunnel master blue")
		ip(t, "addr add 10.9.0.1/24 dev tunnel")
		ip(t, "addr add 2001:db8:9::1/64 dev tunnel nodad")
	}
	awaitLocal(t, "2001:db8:90::1")
	r := startServerRun(t, time.Hour)
	t.Logf("capturing on %s", r.lc.DeviceName())

	inVRF := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "blue") }); e != nil {
			return e
		}
		return err
	}}
	r.request(wire{from: "inside-far", to: "inside"}, "10.90.0.1", "an address in the VRF")
	r.write(inVRF, "10.90.0.9:5201", "a packet out of the VRF")
	r.write(inVRF, "10.90.0.1:5201", "a request to the VRF's address from this host")
	r.write(inVRF, "127.0.0.1:5201", "a request to the VRF's loopback address")
	r.write(inVRF, "[2001:db8:90::1]:5201", "a request to the VRF's IPv6 address from this host")
	if tunnel {
		near := wire{from: "near-far", to: "near"}
		id := r.next("a request through a tunnel in the VRF")
		near.sendIP(t, throughGRE(t, udpPacket(t, id, "10.9.0.9", "10.9.0.1")))
		id = r.next("an IPv6 request through a tunnel in the VRF")
		near.sendIP(t, throughGRE(t, udpPacket(t, id, "2001:db8:9::9", "2001:db8:9::1")))
		r.write(inVRF, "10.9.0.9:5201", "a packet out through a tunnel in the VRF")
	}
	r.request(wire{from: "near-far", to: "near"}, "10.77.0.1", "the NIC's address")
	r.write(&net.Dialer{}, "127.0.0.1:5201", "a request to loopback")
	r.check()
}

// The interfaces can change while clients send to them. Their packets are
// still recorded once each, whichever interface shows them at the time.
func TestLiveCaptureThroughChangesSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	ip(t, "route add default via 10.77.0.9 dev near")
	cable(t, "other", "10.80.0.1/24")
	cable(t, "nic", "10.81.0.1/24")
	ip(t, "link set nic address 02:00:00:00:00:81")
	cable(t, "later")
	bridge := addLink(t, "bridge0", "", "type bridge")
	r := startServerRun(t, time.Hour)

	near := wire{from: "near-far", to: "near"}
	r.around(near, "10.77.0.1", "nothing changes", func() {})
	r.around(wire{from: "other-far", to: "other"}, "10.80.0.1", "the interface gets another name", func() {
		ip(t, "link set other name wan")
	})
	if bridge {
		const joining = "the NIC joins a bridge, which takes its address"
		// The kernel stamps a packet on the NIC and then on the bridge. The capture can
		// change over in between.
		r.crossing = "a request while " + joining
		r.around(wire{from: "nic-far", to: "nic"}, "10.81.0.1", joining, func() {
			ip(t, "link set bridge0 address 02:00:00:00:00:81")
			ip(t, "link set nic master bridge0")
			ip(t, "addr del 10.81.0.1/24 dev nic")
			ip(t, "addr add 10.81.0.1/24 dev bridge0")
		})
	}
	wan := wire{from: "other-far", to: "wan"}
	r.around(wan, "10.80.0.1", "the address is away", func() { ip(t, "addr del 10.80.0.1/24 dev wan") })
	ip(t, "addr add 10.80.0.1/24 dev wan")
	r.request(wan, "10.80.0.1", "an address that was away for a moment")
	ip(t, "link set wan down")
	ip(t, "link set wan name lan")
	time.Sleep(2 * deliveryTimeout) // for libpcap to notice
	r.lc.updateTaps()
	time.Sleep(2 * deliveryTimeout)
	ip(t, "link set lan up")
	r.request(wire{from: "other-far", to: "lan"}, "10.80.0.1", "an interface that was down to get another name")

	// Older versions of libpcap do not say that an interface is gone.
	reading := r.lc.openTaps()
	reading[0].spec.index = 1 << 20
	r.lc.updateTaps()
	if now := r.lc.openTaps(); slices.Contains(now, reading[0]) || len(now) != len(reading) {
		t.Errorf("after an interface has been made again it captures on %s, want the new one", r.lc.DeviceName())
	}
	r.write(&net.Dialer{}, "127.0.0.1:5201", "a request to an interface that took the place of another")

	ip(t, "link set near down")
	r.lc.updateTaps()
	ip(t, "link set near up")
	r.request(near, "10.77.0.1", "a NIC that was down for a moment")

	r.around(near, "10.77.0.1", "another interface gets a route", func() { ip(t, "route add 10.1.1.2 dev later scope link") })
	r.request(wire{from: "later-far", to: "later"}, "10.77.0.1", "this host by an interface that got a route later")

	// An interface can be made again like the one before, number and all.
	late := func() {
		ip(t, "link add name late index 700 type veth peer name late-far")
		ip(t, "addr add 10.78.0.1/24 dev late")
		ip(t, "link set late-far up")
		ip(t, "link set late up")
	}
	late()
	r.lc.updateTaps()
	r.request(wire{from: "late-far", to: "late"}, "10.78.0.1", "an interface that came up later")
	time.Sleep(deliveryTimeout)
	ip(t, "link del late")
	i := slices.IndexFunc(r.lc.openTaps(), func(tp *tap) bool { return tp.spec.name == "late" })
	if i < 0 {
		t.Fatalf("capturing on %s, not on late", r.lc.DeviceName())
	}
	for old, deadline := r.lc.openTaps()[i], time.Now().Add(5*time.Second); !old.failing.Load() && !old.ended(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("reading an interface that is gone does not fail")
		}
	}
	late()
	r.lc.updateTaps()
	r.request(wire{from: "late-far", to: "late"}, "10.78.0.1", "an interface that was made again")
	r.check()
}

// A host can accept packets for addresses that no interface has, and for whole
// ranges. Its clients can come to more of them than the kernel is asked about,
// and others can use up the questions with packets that it only passes on.
func TestLiveCaptureAddressRangeSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	ip(t, "route add default via 10.77.0.9 dev near")
	cable(t, "other", "10.80.0.1/24")
	ip(t, "route add local 10.99.0.0/16 dev lo")
	ip(t, "route add local 192.0.2.5 dev lo")
	ip(t, "route add local 10.98.0.0/16 dev lo table 100")
	ip(t, "rule add to 10.98.0.0/16 lookup 100")
	// A route can be for more than the rules that lead to it.
	ip(t, "route add local default dev lo table 101")
	ip(t, "rule add to 10.97.48.0/20 lookup 101")
	ip(t, "rule add to 10.96.0.0/20 lookup 101")
	ip(t, "rule add to 192.0.2.7 lookup 101")
	r := startServerRun(t, time.Hour)
	send, stop := wire{from: "other-far", to: "other"}.datagrams(t)
	defer stop()
	taps := r.lc.openTaps()
	other := taps[slices.IndexFunc(taps, func(t *tap) bool { return t.spec.name == "other" })]
	// handled returns once the capture has come to the end of what was sent.
	handled := func() {
		t.Helper()
		sent := time.Now()
		send(r.next("a request to the interface's address"), "10.80.0.1")
		for other.lastPacketNs.Load() < sent.UnixNano() {
			if time.Since(sent) > time.Minute {
				t.Fatal("the capture does not come to the end of what was sent")
			}
			time.Sleep(time.Millisecond)
		}
	}
	for i := range maxAsked + 100 {
		send(r.next("a request to one of the range"), fmt.Sprintf("10.99.%d.%d", i>>8, i&0xff))
	}
	handled()
	if asked, _ := r.asked(); asked != 0 {
		t.Errorf("the kernel was asked about %d addresses of a range that the scan had found", asked)
	}
	for i := range maxAsked + 100 {
		send(r.next("a request to one of a range in another routing table"), fmt.Sprintf("10.98.%d.%d", i>>8, i&0xff))
	}
	send(r.next("a request to a range that a rule makes smaller"), "10.97.50.1")
	send(r.next("a request to another one"), "10.96.5.1")
	send(r.next("a request to the one address of a rule"), "192.0.2.7")
	handled()
	r.lc.updateTaps()
	want := []netip.Prefix{netip.MustParsePrefix("10.98.0.0/16"), netip.MustParsePrefix("10.97.48.0/20"), netip.MustParsePrefix("10.96.0.0/20")}
	if _, got := r.asked(); !slices.Equal(got, want) {
		t.Errorf("after a scan, the kernel says that this host accepts packets for %v, want %v", got, want)
	}

	for i := range maxAsked + 100 {
		send(0, fmt.Sprintf("203.0.%d.%d", i>>8, i&0xff)) // for others
	}
	handled()
	if asked, _ := r.asked(); asked != maxAsked {
		t.Errorf("the kernel was asked about %d addresses, want %d", asked, maxAsked)
	}
	send(r.next("a request to a range, with no questions left"), "10.99.200.1")
	send(r.next("a request to a routed address, with no questions left"), "192.0.2.5")
	send(r.next("a request to a range in another table, with no questions left"), "10.98.200.1")
	send(r.next("a request to a range that a rule makes smaller, with no questions left"), "10.97.63.255")
	send(r.next("a request to the one address of a rule, with no questions left"), "192.0.2.7")
	r.check()
}

// Hosts that share out their traffic among several uplinks can have no
// address on them, only the one on loopback that they announce.
func TestLiveCaptureSeveralUplinksSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	ip(t, "addr add 10.255.0.1/32 dev lo")
	// More of them than outside hosts to ask the kernel about: it names one
	// uplink for each.
	uplinks := make([]string, len(outsideHosts)+2)
	route := "route add default src 10.255.0.1"
	for i := range uplinks {
		uplinks[i] = fmt.Sprintf("up%d", i)
		cable(t, uplinks[i])
		route += fmt.Sprintf(" nexthop via inet6 fe80::%d dev %s", i+1, uplinks[i])
	}
	ip(t, route)
	r := startServerRun(t, time.Hour)
	// They come before the interfaces that there can be no room for.
	var first []string
	for _, t := range r.lc.openTaps()[:len(uplinks)] {
		first = append(first, t.spec.name)
	}
	if slices.Sort(first); !slices.Equal(first, uplinks) {
		t.Errorf("the first interfaces are %v, want %v", first, uplinks)
	}
	for _, up := range uplinks {
		r.request(wire{from: up + "-far", to: up}, "10.255.0.1", "this host by "+up)
	}
	r.check()
}

// In a container the NIC of a macvlan is out of reach, and its number can be
// that of another interface.
func TestLiveCaptureInContainerSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	inContainer, path := container(t)
	for i, kind := range []string{"macvlan mode bridge", "ipvlan mode l2", "ipvlan mode l3"} {
		nic, name := fmt.Sprintf("nic%d", i), fmt.Sprintf("eth%d", i)
		cable(t, nic)
		if out, err := exec.Command("ip", strings.Fields("link add name "+name+" link "+nic+" netns "+path+" type "+kind)...).CombinedOutput(); err != nil {
			t.Skipf("no %s here: %v: %s", kind, err, out)
		}
	}
	mac := map[string]net.HardwareAddr{}
	var r *serverRun
	inContainer(func() {
		ip(t, "link set lo up")
		for i := range 3 {
			name := fmt.Sprintf("eth%d", i)
			ip(t, fmt.Sprintf("addr add 10.8%d.0.1/24 dev %s", i, name))
			ip(t, "link set "+name+" up")
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Error(err)
				return
			}
			mac[name] = iface.HardwareAddr
		}
		r = startServerRun(t, time.Hour)
	})
	if r == nil {
		t.Fatal("the capture did not start in the container")
	}
	t.Logf("capturing on %s", r.lc.DeviceName())
	for i := range 3 {
		h, err := pcap.OpenLive(fmt.Sprintf("nic%d-far", i), 128, false, pcapReadTimeout)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		source, to := []byte{2, 0, 0, 0, 0, 9}, fmt.Sprintf("10.8%d.0.1", i)
		id := r.next("a request to the container's eth" + fmt.Sprint(i))
		if err := h.WritePacketData(slices.Concat(mac[fmt.Sprintf("eth%d", i)], source, []byte{0x08, 0x00}, udpPacket(t, id, "10.77.0.9", to))); err != nil {
			t.Fatal(err)
		}
	}
	r.check()
}

// A capture can be stopped at any time: while it starts, and while it opens
// and closes interfaces that come and go.
func TestLiveCaptureStopsAnyTimeSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	cable(t, "guest", "10.78.0.1/24")
	for round := range 12 {
		lc, err := NewLiveCapture(CaptureConfig{OutputFile: filepath.Join(t.TempDir(), "server.pcap"), Listen: "::", Filter: "udp port 5201"})
		if err != nil {
			t.Fatal(err)
		}
		lc.scanInterval = time.Millisecond
		started := make(chan error, 1)
		go func() { started <- lc.StartLiveCapture() }()
		time.Sleep(time.Duration(round*round) * time.Millisecond)
		ip(t, "link set guest "+[]string{"down", "up"}[round%2])
		if err := lc.StopLiveCapture(); err != nil {
			t.Error(err)
		}
		if err := <-started; err != nil && !strings.Contains(err.Error(), "stopped") {
			skipLiveCapture(t, "live capture unavailable here: %v", err)
		}
		for _, tp := range lc.openTaps() {
			if !tp.ended() {
				t.Errorf("round %d: %s is still read after the stop", round, tp.spec.name)
			}
		}
	}
}

// What came in just before the stop is recorded too. The kernel still holds
// some of it, and the rest waits for older packets.
func TestLiveCaptureStopKeepsTheLastPacketsSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	cable(t, "other", "10.80.0.1/24")
	r := startServerRun(t, time.Hour)
	near, hangUp := wire{from: "near-far", to: "near"}.datagrams(t)
	defer hangUp()
	other, hangUpOther := wire{from: "other-far", to: "other"}.datagrams(t)
	defer hangUpOther()
	for range 100 {
		near(r.next("a request to one NIC"), "10.77.0.1")
		other(r.next("a request to another NIC"), "10.80.0.1")
		time.Sleep(time.Millisecond)
	}
	r.stop()
}

// A slow drive holds up the capture for longer than the kernel takes to hand over
// packets, again and again. A stop still waits for all that have arrived.
func TestLiveCaptureStopOnASlowDriveSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	for name, config := range map[string]CaptureConfig{
		"one interface":  {Peer: "10.77.0.2"},
		"all interfaces": {Listen: "0.0.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			config.Filter, config.RingBufferSize = "udp port 5201", 100 // it writes when this is full
			config.Rotation = &RotationConfig{Dir: t.TempDir(), Prefix: "netsplain_test_", SegmentBytes: 4 << 10, BudgetBytes: 4 << 20}
			lc, err := NewLiveCapture(config)
			if err != nil {
				t.Fatal(err)
			}
			writing := make(chan struct{})
			began := sync.OnceFunc(func() { close(writing) })
			lc.remote = func(*os.File) bool { // it is asked for each segment
				began()
				time.Sleep(deliveryTimeout)
				return false
			}
			if err := lc.StartLiveCapture(); err != nil {
				skipLiveCapture(t, "live capture unavailable here: %v", err)
			}
			send, hangUp := wire{from: "near-far", to: "near"}.datagrams(t)
			defer hangUp()
			const first, more = 300, 100
			for id := range uint32(first) {
				send(id, "10.77.0.1")
			}
			<-writing
			for id := range uint32(more) {
				send(first+id, "10.77.0.1")
			}
			if err := lc.StopLiveCapture(); err != nil {
				t.Fatal(err)
			}
			if n, _ := lc.GetStats(); n != first+more {
				t.Errorf("%d packets are written, want all %d", n, first+more)
			}
		})
	}
}

// A stop waits for the scan that is going on. Otherwise that could open an
// interface which nobody closes.
func TestLiveCaptureStopWaitsForAScanSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	cable(t, "guest", "10.78.0.1/24")
	r := startServerRun(t, time.Millisecond)
	ip(t, "link del guest")
	// The scan that finds it gone goes on for a while after this.
	reads := func(view *hostView) bool {
		for tp := range view.scopes {
			if tp.spec.name == "guest" {
				return true
			}
		}
		return false
	}
	for deadline := time.Now().Add(5 * time.Second); reads(r.lc.host.Load().now); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the capture still reads an interface that is gone")
		}
	}
	if err := r.lc.StopLiveCapture(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.lc.watchDone:
	default:
		t.Error("the scan goes on after the stop")
	}
}

// Looking for interfaces takes long on a host with many of them, or with many
// routes. The capture then looks less often.
func TestLiveCaptureScansTakeAPauseSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	stop := func(r *serverRun) {
		t.Helper()
		if err := r.lc.StopLiveCapture(); err != nil {
			t.Fatal(err)
		}
	}
	least := time.Hour
	timeLooks := func() {
		r := startServerRun(t, time.Hour)
		for range 50 {
			least = min(least, r.lc.updateTaps())
		}
		stop(r)
	}

	timeLooks()
	r := startServerRun(t, time.Microsecond)
	scans := 0
	began := time.Now()
	enough := func() bool {
		took := time.Since(began)
		return took >= time.Second && (scans > 0 || took > time.Minute)
	}
	for last := r.lc.host.Load(); !enough(); time.Sleep(20 * time.Microsecond) {
		if now := r.lc.host.Load(); now != last {
			last = now
			scans++
		}
	}
	took := time.Since(began)
	stop(r)
	timeLooks() // again, because the machine can be less busy than before
	// The first scan comes without a pause.
	if most := 1 + int(3*took/(scanPause*least)); scans == 0 || scans > most {
		t.Errorf("%d scans in %v that take %v each, want %d at most", scans, took, least, most)
	}
}

// Some interfaces carry no IP that this package can find, whatever address
// they have. The capture goes on without them.
func TestLiveCaptureUnreadableInterfaceSmoke(t *testing.T) {
	if !inOwnNetwork(t) {
		return
	}
	ip(t, "link set lo up")
	cable(t, "near", "10.77.0.1/24")
	if !addLink(t, "monitor", "10.78.0.1/24", "type nlmon") {
		t.Skip("no interface of such a type here")
	}
	r := startServerRun(t, time.Hour)
	if got := r.lc.DeviceName(); got != "lo, near" {
		t.Errorf("capturing on %s, want lo, near", got)
	}
	r.request(wire{from: "near-far", to: "near"}, "10.77.0.1", "the NIC's address")
	r.check()
}

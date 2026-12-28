//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

// A server that listens on every address is captured on every interface its
// clients can come in by, and nothing is captured twice.
func TestServerTaps(t *testing.T) {
	devices := []pcap.Interface{
		fakeDevice("vrf", 0),
		fakeDevice("pod", 0, net.ParseIP("fe80::7")),
		fakeDevice("ipvlan-on-macvlan", 0, net.IPv4(198, 51, 100, 11)),
		fakeDevice("ipvlan-l2", 0, net.IPv4(198, 51, 100, 9)),
		fakeDevice("ipvlan-l3", 0, net.IPv4(198, 51, 100, 10)),
		fakeDevice("macvlan", 0, net.IPv4(198, 51, 100, 8)),
		fakeDevice("macvlan-of-bare-nic", 0, net.IPv4(198, 51, 100, 7)),
		fakeDevice("vpn", 0, net.IPv4(10, 8, 0, 1)),
		fakeDevice("mirror", 0, net.ParseIP("fe80::5")),
		fakeDevice("bridge-port", 0, net.IPv4(203, 0, 113, 77)),
		fakeDevice("vrf-port", 0, net.IPv4(203, 0, 113, 20)),
		fakeDevice("vlan", 0, net.IPv4(203, 0, 113, 10)),
		fakeDevice("down", 0, net.IPv4(203, 0, 113, 30)),
		fakeDevice("uplink", 0, net.IPv4(192, 0, 2, 1)),
		fakeDevice("uplink-2", 0, net.ParseIP("fe80::6")),
		fakeDevice("nic", 0, net.IPv4(203, 0, 113, 5)),
		fakeDevice("bare-nic", 0),
		fakeDevice("loop", pcapIfLoopback, net.IPv4(127, 0, 0, 1)),
		fakeDevice("itself", 0, net.IPv4(198, 51, 100, 12)),
	}
	links := map[string]link{
		"loop":                {index: 1},
		"uplink":              {index: 2},
		"uplink-2":            {index: 3},
		"nic":                 {index: 4},
		"bare-nic":            {index: 5},
		"bridge-port":         {index: 6, port: true},
		"mirror":              {index: 7},
		"vlan":                {index: 8},
		"macvlan":             {index: 9, nic: "uplink"},
		"macvlan-of-bare-nic": {index: 10, nic: "bare-nic"},
		"ipvlan-l2":           {index: 11, nic: "nic", direct: true},
		"ipvlan-l3":           {index: 12, nic: "nic"},
		"vpn":                 {index: 13},
		"vrf":                 {index: 14, vrf: 10},
		"vrf-port":            {index: 15},
		"down":                {index: 16, down: true},
		"pod":                 {index: 6, routed: true},
		"ipvlan-on-macvlan":   {index: 17, nic: "macvlan"},
		// An old kernel gives the number that the NIC has in another
		// network namespace. It can be the interface's own here.
		"itself": {index: 18, nic: "itself"},
	}
	for _, tt := range []struct {
		what     string
		defaults []string
		want     []tapSpec
	}{
		{"two uplinks", []string{"uplink", "", "uplink", "uplink-2"}, []tapSpec{
			{"uplink", 2, allPackets, 0, false}, {"uplink-2", 3, hostPackets, 0, false}, {"loop", 1, allPackets, 0, false}, {"nic", 4, hostPackets, 0, false}, {"vlan", 8, hostPackets, 0, false},
			{"bare-nic", 5, hostPackets, 0, false}, {"ipvlan-l2", 11, directPackets, 0, false}, {"vpn", 13, hostPackets, 0, false}, {"vrf", 14, selfPackets, 0, false}, {"vrf-port", 15, hostPackets, 0, false},
			{"itself", 18, hostPackets, 0, false}, {"pod", 6, hostPackets, 0, false},
		}},
		{"default route through a macvlan", []string{"macvlan-of-bare-nic"}, []tapSpec{
			{"bare-nic", 5, allPackets, 0, false}, {"loop", 1, allPackets, 0, false}, {"uplink", 2, hostPackets, 0, false}, {"nic", 4, hostPackets, 0, false}, {"vlan", 8, hostPackets, 0, false},
			{"ipvlan-l2", 11, directPackets, 0, false}, {"vpn", 13, hostPackets, 0, false}, {"vrf", 14, selfPackets, 0, false}, {"vrf-port", 15, hostPackets, 0, false},
			{"itself", 18, hostPackets, 0, false}, {"pod", 6, hostPackets, 0, false},
		}},
		{"default route through an ipvlan", []string{"ipvlan-l2"}, []tapSpec{
			{"nic", 4, allPackets, 0, false}, {"ipvlan-l2", 11, directPackets, 0, false}, {"loop", 1, allPackets, 0, false}, {"uplink", 2, hostPackets, 0, false}, {"vlan", 8, hostPackets, 0, false},
			{"bare-nic", 5, hostPackets, 0, false}, {"vpn", 13, hostPackets, 0, false}, {"vrf", 14, selfPackets, 0, false}, {"vrf-port", 15, hostPackets, 0, false},
			{"itself", 18, hostPackets, 0, false}, {"pod", 6, hostPackets, 0, false},
		}},
	} {
		if got, left := serverTaps(devices, links, tt.defaults, nil); !slices.Equal(got, tt.want) || len(left) != 0 {
			t.Errorf("%s:\n got %+v (%v left out)\nwant %+v", tt.what, got, left, tt.want)
		}
	}
}

// Networks of containers come after the interfaces that were there before
// them, wherever libpcap lists them, and the ones without room are named.
func TestServerTapsKeepTheOldestInterfaces(t *testing.T) {
	links := map[string]link{"loop": {index: 1}, "uplink": {index: 2}, "second-nic": {index: 3}}
	var devices []pcap.Interface
	for i := range maxTaps {
		name := fmt.Sprintf("br%d", i)
		links[name] = link{index: 10 + i}
		devices = append(devices, fakeDevice(name, 0, net.IPv4(172, 16, byte(i), 1)))
	}
	devices = append(devices, fakeDevice("second-nic", 0, net.IPv4(203, 0, 113, 5)), fakeDevice("uplink", 0, net.IPv4(192, 0, 2, 1)),
		fakeDevice("loop", pcapIfLoopback, net.IPv4(127, 0, 0, 1)), fakeDevice("lost its address", 0))
	links["lost its address"] = link{index: 4}
	specs, left := serverTaps(devices, links, []string{"uplink"}, []tapSpec{{name: "lost its address", index: 4}})
	var names []string
	for _, spec := range specs {
		names = append(names, spec.name)
	}
	if len(names) != maxTaps || !slices.Equal(names[:4], []string{"uplink", "loop", "second-nic", "br0"}) {
		t.Errorf("taps on %v", names)
	}
	if want := []string{"br13", "br14", "br15"}; !slices.Equal(left, want) {
		t.Errorf("left out %v, want %v", left, want)
	}
}

// An interface that is down or without its address for a moment is read on,
// also under a new name, unless something else shows its packets now.
func TestServerTapsKeepWhatIsRead(t *testing.T) {
	address := net.IPv4(203, 0, 113, 5)
	devices := []pcap.Interface{
		fakeDevice("loop", pcapIfLoopback, net.IPv4(127, 0, 0, 1)), fakeDevice("down", 0, address), fakeDevice("no address", 0),
		fakeDevice("made again", 0), fakeDevice("bridge port", 0), fakeDevice("macvlan", 0, address), fakeDevice("nic", 0), fakeDevice("vrf", 0),
		fakeDevice("new name", 0, address),
	}
	links := map[string]link{
		"loop": {index: 1}, "down": {index: 2, down: true}, "no address": {index: 3}, "made again": {index: 40},
		"bridge port": {index: 5, port: true}, "macvlan": {index: 6, nic: "nic"}, "nic": {index: 7}, "vrf": {index: 9, vrf: 10, down: true},
		"new name": {index: 10, down: true},
	}
	reading := []tapSpec{
		{"down", 2, allPackets, 0, false}, {"loop", 1, allPackets, 0, false}, {"no address", 3, hostPackets, 0, false}, {"made again", 4, hostPackets, 0, false},
		{"bridge port", 5, hostPackets, 0, false}, {"macvlan", 6, hostPackets, 0, false}, {"gone", 0, hostPackets, 0, false}, {"vrf", 9, selfPackets, 0, false},
		{"old name", 10, hostPackets, 0, false},
	}
	want := []tapSpec{{"loop", 1, allPackets, 0, false}, {"nic", 7, hostPackets, 0, false}, {"down", 2, hostPackets, 0, true}, {"no address", 3, hostPackets, 0, false}, {"new name", 10, hostPackets, 0, true}}
	if got, left := serverTaps(devices, links, nil, reading); !slices.Equal(got, want) || len(left) != 0 {
		t.Errorf("\n got %+v (%v left out)\nwant %+v", got, left, want)
	}
}

// needCaptureLibrary skips a test that uses libpcap itself. Windows has it
// only with Npcap.
func needCaptureLibrary(t *testing.T) {
	t.Helper()
	if _, err := pcap.FindAllDevs(); err != nil {
		t.Skipf("no packet capture library here: %v", err)
	}
}

// Taps are replaced when their interface is, and left alone otherwise.
func TestTapChanges(t *testing.T) {
	ended := make(chan struct{})
	close(ended)
	open := []*tap{
		{spec: tapSpec{name: "same", index: 1}},
		{spec: tapSpec{name: "renamed", index: 2}},
		{spec: tapSpec{name: "recreated", index: 3}},
		{spec: tapSpec{name: "removed", index: 5}},
		{spec: tapSpec{name: "ended", index: 6}, done: ended},
		{spec: tapSpec{name: "no index"}},
		{spec: tapSpec{name: "lost the default route", index: 8, scope: allPackets}},
		{spec: tapSpec{name: "fails", index: 9}},
		{spec: tapSpec{name: "fails while it is down", index: 10}},
		{spec: tapSpec{name: "keeps its tag now", index: 11}},
	}
	for _, t := range open[7:9] {
		t.failing.Store(true)
	}
	want := []tapSpec{
		{name: "same", index: 1},
		{name: "new name", index: 2},
		{name: "recreated", index: 30},
		{name: "ended", index: 6},
		{name: "no index"},
		{name: "other name"},
		{name: "added", index: 7},
		{name: "lost the default route", index: 8, scope: hostPackets},
		{name: "fails", index: 9},
		{name: "fails while it is down", index: 10, down: true},
		{name: "keeps its tag now", index: 11, vlan: 5},
	}
	keep, missing := tapChanges(open, want)
	if want := map[*tap]packetScope{open[0]: hostPackets, open[1]: hostPackets, open[5]: hostPackets, open[6]: hostPackets, open[8]: hostPackets}; !maps.Equal(keep, want) {
		t.Errorf("keeps %v, want %v", keep, want)
	}
	var names []string
	for _, spec := range missing {
		names = append(names, spec.name)
	}
	if want := []string{"recreated", "ended", "other name", "added", "fails", "keeps its tag now"}; !slices.Equal(names, want) {
		t.Errorf("missing %v, want %v", names, want)
	}
}

// An interface that is gone does not keep new ones from being found, also where
// libpcap does not say that it is.
func TestScanGoesOnWithoutAnInterfaceThatIsGone(t *testing.T) {
	needCaptureLibrary(t)
	gone := tapSpec{name: "gone0", index: 1 << 30}
	lc := &LiveCapture{taps: []*tap{{spec: gone}}}
	specs, _, _, err := lc.scanInterfaces()
	if err != nil || slices.ContainsFunc(specs, func(s tapSpec) bool { return s.index == gone.index }) {
		t.Errorf("the scan returns %+v (%v), want the interfaces that are there", specs, err)
	}
}

// A list that has no entry for an interface can be wrong, unless reading it
// fails too.
func TestListsThatLackAnInterface(t *testing.T) {
	devices, links := []pcap.Interface{fakeDevice("here", 0)}, map[string]link{"here": {index: 1}}
	ended := make(chan struct{})
	close(ended)
	failing := &tap{spec: tapSpec{name: "away", index: 2}}
	failing.failing.Store(true)
	for _, tt := range []struct {
		what string
		tap  *tap
		want bool
	}{
		{"listed", &tap{spec: tapSpec{name: "here", index: 1}}, false},
		{"not listed", &tap{spec: tapSpec{name: "away", index: 2}}, true},
		{"another one has its name", &tap{spec: tapSpec{name: "here", index: 2}}, true},
		{"reads fail", failing, false},
		{"no longer read", &tap{spec: tapSpec{name: "away", index: 2}, done: ended}, false},
		{"has no number", &tap{spec: tapSpec{name: "away"}}, false},
	} {
		if got := lacksOne([]*tap{{spec: tapSpec{name: "here", index: 1}}, tt.tap}, devices, links); got != tt.want {
			t.Errorf("%s: the list lacks one: %v, want %v", tt.what, got, tt.want)
		}
	}
}

// Interfaces that the capture does without are named once, and forgotten once
// they are gone: a host can make a new one for every container.
func TestLeftOutInterfacesAreNamedOnce(t *testing.T) {
	log := logged(t)
	lc := &LiveCapture{}
	odd := []failedTap{{tapSpec{name: "odd"}, errors.New("odd: cannot read link type 99")}}
	for range 3 {
		lc.warnLeftOut([]string{"br1", "br2"}, odd)
	}
	lc.warnLeftOut([]string{"br2", "br3"}, nil)
	lc.warnLeftOut([]string{"br1"}, nil)
	var got []string
	for line := range strings.Lines(log.String()) {
		_, names, _ := strings.Cut(line, "leaves out ")
		got = append(got, strings.TrimSpace(names))
	}
	if want := []string{"br1, br2", "odd: cannot read link type 99", "br3", "br1"}; !slices.Equal(got, want) {
		t.Errorf("named %q, want %q", got, want)
	}
}

// What an interface recorded last waits for older packets of the others, also
// when it is no longer read.
func TestLeavingInterfaceWaitsForTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lc := &LiveCapture{}
		lc.mergeInto()
		var got []byte
		lc.merge.record = func(f capturedFrame) { got = append(got, f.data...) }
		ended := make(chan struct{})
		close(ended)
		stale := &tap{closed: true, done: ended, queue: lc.merge.join(), load: tapLoad{recv: 700, drop: 20, cpu: time.Second, statsOK: true, cpuOK: true}}
		lc.taps = []*tap{stale}
		before := lc.load()
		other := lc.merge.join()
		add := func(q *frameQueue, name byte, stamped time.Time) {
			lc.merge.add(q, capturedFrame{data: []byte{name}, info: gopacket.CaptureInfo{Timestamp: stamped}, arrived: time.Now()})
		}
		began := time.Now()
		add(stale.queue, 'b', began)
		retired := make(chan struct{})
		go func() {
			defer close(retired)
			lc.retire([]*tap{stale})
		}()
		time.Sleep(pcapReadTimeout) // the longest that the kernel holds one back
		add(other, 'a', began.Add(-time.Millisecond))
		<-retired
		time.Sleep(mergeDelay)
		lc.merge.release(time.Now())
		if string(got) != "ab" {
			t.Errorf("recorded in the order %q, want ab", got)
		}
		// A total that went back would read as four billion packets received.
		if after := lc.load(); len(lc.taps) != 0 || after != before {
			t.Errorf("the load is %+v once the interface is gone, and was %+v", after, before)
		}
	})
}

// udpPacket is an IP packet with a UDP datagram that carries id.
func udpPacket(t *testing.T, id uint32, src, dst string) []byte {
	t.Helper()
	var ip gopacket.SerializableLayer
	udp := &layers.UDP{SrcPort: 40000, DstPort: 5201}
	from, to := net.ParseIP(src), net.ParseIP(dst)
	switch {
	case from.To4() != nil:
		ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: from, DstIP: to}
		_ = udp.SetNetworkLayerForChecksum(ip4)
		ip = ip4
	default:
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: from, DstIP: to}
		_ = udp.SetNetworkLayerForChecksum(ip6)
		ip = ip6
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(packet(id, 32))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// linkFrame puts an IP packet behind the header a device of link type lt
// delivers it with.
func linkFrame(lt layers.LinkType, ip []byte) []byte {
	etherType := []byte{0x08, 0x00}
	if ip[0]>>4 == 6 {
		etherType = []byte{0x86, 0xdd}
	}
	switch lt {
	case layers.LinkTypeEthernet:
		return slices.Concat(make([]byte, 12), etherType, ip)
	case layers.LinkTypeLinuxSLL:
		return slices.Concat(make([]byte, 14), etherType, ip)
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		return slices.Concat([]byte{2, 0, 0, 0}, ip)
	}
	return ip
}

func TestEthernetFrame(t *testing.T) {
	v4 := udpPacket(t, 7, "10.8.0.2", "10.8.0.1")
	v6 := udpPacket(t, 8, "2001:db8::2", "2001:db8::1")
	for _, lt := range []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL, layers.LinkTypeNull,
		layers.LinkTypeLoop, layers.LinkTypeRaw, 12, layers.LinkTypeIPv4} {
		for _, ip := range [][]byte{v4, v6} {
			data := linkFrame(lt, ip)
			// 50 bytes were cut off when it was captured.
			info := gopacket.CaptureInfo{Timestamp: testEpoch, CaptureLength: len(data), Length: len(data) + 50}
			frame, out, ok := ethernetFrame(lt, 0, data, info, HeaderSnapLen)
			if !ok {
				t.Errorf("link type %d, IPv%d: left out", lt, ip[0]>>4)
				continue
			}
			if out.CaptureLength != len(frame) || out.Length != ethernetHeaderLen+len(ip)+50 || !out.Timestamp.Equal(testEpoch) {
				t.Errorf("link type %d, IPv%d: %d bytes, info %+v", lt, ip[0]>>4, len(frame), out)
			}
			p := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
			if p.ErrorLayer() != nil || p.TransportLayer() == nil || !slices.Equal(frame[ethernetHeaderLen:], ip) {
				t.Errorf("link type %d, IPv%d: does not decode as Ethernet: %v", lt, ip[0]>>4, p)
			}
		}
	}

	full := linkFrame(layers.LinkTypeRaw, append(slices.Clone(v4), make([]byte, HeaderSnapLen-len(v4))...))
	frame, out, _ := ethernetFrame(layers.LinkTypeRaw, 0, full, gopacket.CaptureInfo{CaptureLength: len(full), Length: 1400}, HeaderSnapLen)
	if len(frame) != HeaderSnapLen || out.CaptureLength != HeaderSnapLen || out.Length != 1400+ethernetHeaderLen {
		t.Errorf("a packet as long as the snapshot: %d bytes, info %+v; readers refuse more than %d", len(frame), out, HeaderSnapLen)
	}
}

// A VLAN's own interface has its packets too, and can leave the tag on them.
// Those for VLAN 0 have none: that tag only carries a priority.
func TestEthernetFrameLeavesVLANsToTheirInterface(t *testing.T) {
	plain := linkFrame(layers.LinkTypeEthernet, udpPacket(t, 1, "10.0.0.2", "10.0.0.1"))
	tagged := func(tag ...byte) []byte { return slices.Concat(plain[:12], tag, plain[12:]) }
	info := gopacket.CaptureInfo{CaptureLength: len(plain) + vlanTagLen, Length: 1500}
	for what, data := range map[string][]byte{
		"its own tag":             tagged(0x81, 0x00, 0xa0, 0x0a),
		"its own provider tag":    tagged(0x88, 0xa8, 0x00, 0x0a),
		"no tag, as on a macvlan": plain,
	} {
		in := info
		if len(data) == len(plain) {
			in.CaptureLength, in.Length = len(plain), 1500-vlanTagLen
		}
		frame, out, ok := ethernetFrame(layers.LinkTypeEthernet, 10, data, in, HeaderSnapLen)
		if !ok || !slices.Equal(frame, plain) || out.CaptureLength != len(plain) || out.Length != 1500-vlanTagLen {
			t.Errorf("on VLAN 10's interface with %s: %d bytes, %+v (kept %v), want the frame without a tag", what, len(frame), out, ok)
		}
	}
	for what, data := range map[string][]byte{"another VLAN": tagged(0x81, 0x00, 0x00, 0x0b), "a VLAN in it": tagged(0x81, 0x00, 0x00, 0x0a, 0x81, 0x00, 0x00, 0x0b)} {
		if _, _, ok := ethernetFrame(layers.LinkTypeEthernet, 10, data, info, HeaderSnapLen); ok {
			t.Errorf("kept a frame of %s on VLAN 10's interface", what)
		}
	}
	for name, tt := range map[string]struct {
		data []byte
		keep bool
	}{
		"untagged":           {plain, true},
		"VLAN 10":            {tagged(0x81, 0x00, 0x00, 0x0a), false},
		"VLAN 10, priority":  {tagged(0x81, 0x00, 0xa0, 0x0a), false},
		"priority only":      {tagged(0x81, 0x00, 0xa0, 0x00), true},
		"provider VLAN 100":  {tagged(0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x0a), false},
		"cut inside the tag": {tagged(0x81, 0x00, 0x00, 0x0a)[:15], true},
	} {
		if _, _, ok := ethernetFrame(layers.LinkTypeEthernet, 0, tt.data, gopacket.CaptureInfo{}, HeaderSnapLen); ok != tt.keep {
			t.Errorf("%s: kept %v, want %v", name, ok, tt.keep)
		}
	}
	if _, _, ok := ethernetFrame(layers.LinkTypeRaw, 0, []byte{0xff, 0, 0, 0}, gopacket.CaptureInfo{}, HeaderSnapLen); ok {
		t.Error("kept a packet that is not IP")
	}
}

// offlineTap is a tap that reads prepared packets, one a millisecond from
// first on, with a loopback, tunnel or NIC link type.
func offlineTap(t *testing.T, lt layers.LinkType, first, count, step int) *tap {
	t.Helper()
	needCaptureLibrary(t)
	path := filepath.Join(t.TempDir(), "tap.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(FullSnapLen, lt); err != nil {
		t.Fatal(err)
	}
	for i := range count {
		id := first + i*step
		data := linkFrame(lt, udpPacket(t, uint32(id), "10.0.0.2", "10.0.0.1"))
		// Of a minute ago: Sync leaves packets waiting that seem to come later.
		stamped := testEpoch.Add(time.Duration(id)*time.Millisecond - time.Minute)
		info := gopacket.CaptureInfo{Timestamp: stamped, CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(info, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	handle, err := pcap.OpenOffline(path)
	if err != nil {
		t.Fatal(err)
	}
	return newTap(tapSpec{name: path}, handle)
}

// Three interfaces of different kinds are read at once into one Ethernet
// file that has every packet, oldest first.
func TestCaptureOfSeveralInterfacesIsOneOrderedFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "all.pcap")
	lc, err := NewLiveCapture(CaptureConfig{OutputFile: out, SnapLen: HeaderSnapLen})
	if err != nil {
		t.Fatal(err)
	}
	const each = 500
	taps := []*tap{
		offlineTap(t, layers.LinkTypeEthernet, 0, each, 3),
		offlineTap(t, layers.LinkTypeRaw, 1, each, 3),
		offlineTap(t, layers.LinkTypeNull, 2, each, 3),
	}
	view := &hostView{scopes: map[*tap]packetScope{}, addresses: map[netip.Addr]bool{netip.MustParseAddr("10.0.0.1"): true}}
	for _, tp := range taps {
		view.scopes[tp] = hostPackets
	}
	lc.host.Store(&hostViews{now: view, before: &hostView{}})
	lc.mergeInto()
	lc.SetLinkType(lc.linkType)
	if err := lc.Start(); err != nil {
		t.Fatal(err)
	}
	for _, tp := range taps {
		lc.read(tp)
	}
	for _, tp := range taps {
		<-tp.done
	}
	lc.started = true // these taps are not those of StartLiveCapture
	if _, err := lc.Sync(); err != nil {
		t.Fatal(err)
	}
	if n, _ := lc.GetStats(); n != len(taps)*each {
		t.Errorf("Sync writes %d packets, want all %d, those that wait for older ones included", n, len(taps)*each)
	}
	lc.started = false
	if err := lc.StopLiveCapture(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("link type %v, want Ethernet", r.LinkType())
	}
	next := 0
	for p := range gopacket.NewPacketSource(r, r.LinkType()).Packets() {
		udp, ok := p.TransportLayer().(*layers.UDP)
		if !ok {
			t.Fatalf("packet %d does not decode: %v", next, p)
		}
		if !slices.Equal(udp.Payload[:4], packet(uint32(next), 4)) {
			t.Fatalf("packet %x where %d was expected", udp.Payload[:4], next)
		}
		next++
	}
	if next != len(taps)*each {
		t.Errorf("%d packets in the file, want %d", next, len(taps)*each)
	}
}

// A host that passes a test on to another server has its packets on two
// interfaces. A VRF repeats those of its own, also in frames with equal MAC
// addresses, and so does the NIC of an ipvlan.
func TestPacketsToRecord(t *testing.T) {
	uplink, vpn, ipvlan, vrf, closed := &tap{}, &tap{}, &tap{}, &tap{}, &tap{}
	view := newHostView([]pcap.Interface{
		fakeDevice("uplink", 0, net.IPv4(192, 0, 2, 1), net.ParseIP("2001:db8::1")),
		fakeDevice("vpn", 0, net.IPv4(10, 8, 0, 1).To4()),
	}, []netip.Prefix{netip.MustParsePrefix("198.51.100.60/32"), netip.MustParsePrefix("198.51.101.0/24")})
	host := &hostViews{
		now: &hostView{
			scopes:    map[*tap]packetScope{uplink: allPackets, vpn: hostPackets, ipvlan: directPackets, vrf: selfPackets},
			addresses: view.addresses,
			ranges:    view.ranges,
		},
		before: &hostView{},
		// The kernel of the test host has no say: it was asked already.
		asked: map[netip.Addr]bool{
			netip.MustParseAddr("198.51.100.50"): true,
			netip.MustParseAddr("10.8.0.9"):      false,
			netip.MustParseAddr("198.51.100.9"):  false,
			netip.MustParseAddr("2001:db8::9"):   false,
			netip.MustParseAddr("2001:db8:1::9"): false,
			netip.MustParseAddr("203.0.113.200"): false,
		},
		ranges: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/25")},
	}
	here, there := []byte{2, 0, 0, 0, 0, 1}, []byte{2, 0, 0, 0, 0, 9}
	frame := func(to, from []byte, src, dst string) []byte {
		return slices.Concat(to, from, linkFrame(layers.LinkTypeEthernet, udpPacket(t, 1, src, dst))[12:])
	}
	in := func(src, dst string) []byte { return frame(here, there, src, dst) }
	priority := slices.Concat(here, there, []byte{0x81, 0x00, 0xa0, 0x00, 0x08, 0x00}, udpPacket(t, 1, "10.8.0.9", "198.51.100.9"))
	arp := slices.Concat(here, there, []byte{0x08, 0x06}, make([]byte, 28))
	for _, tt := range []struct {
		what              string
		frame             []byte
		vpn, direct, self bool
	}{
		{"to this host", in("10.8.0.9", "10.8.0.1"), true, false, false},
		{"to this host's address on another interface", in("10.8.0.9", "192.0.2.1"), true, false, false},
		{"from this host", frame(there, here, "192.0.2.1", "198.51.100.9"), true, false, false},
		{"to an address that no interface has", in("10.8.0.9", "198.51.100.50"), true, false, false},
		{"from an address that no interface has", frame(there, here, "198.51.100.50", "10.8.0.9"), true, false, false},
		{"to an address that only a route gives this host", in("10.8.0.9", "198.51.100.60"), true, false, false},
		{"to a range that a route gives this host", in("10.8.0.9", "198.51.101.77"), true, false, false},
		{"to a range that this host accepts", in("10.8.0.9", "203.0.113.77"), true, false, false},
		{"past the range", in("10.8.0.9", "203.0.113.200"), false, false, false},
		{"passed on", in("10.8.0.9", "198.51.100.9"), false, false, false},
		{"passed on, with a priority tag", priority, false, false, false},
		{"IPv6 to this host", in("2001:db8::9", "2001:db8::1"), true, false, false},
		{"IPv6 from this host", frame(there, here, "2001:db8::1", "2001:db8::9"), true, false, false},
		{"IPv6 passed on", in("2001:db8::9", "2001:db8:1::9"), false, false, false},
		{"to this host, with equal MAC addresses", frame(here, here, "10.8.0.9", "10.8.0.1"), true, true, false},
		{"from this host, with equal MAC addresses", frame(here, here, "10.8.0.1", "10.8.0.9"), true, true, false},
		{"IPv6 from this host to itself, with equal MAC addresses", frame(here, here, "2001:db8::1", "2001:db8::1"), true, true, true},
		{"from this host to itself through a router", frame(here, there, "10.8.0.1", "192.0.2.1"), true, false, false},
		{"passed on, with equal MAC addresses", frame(here, here, "10.8.0.9", "198.51.100.9"), false, false, false},
		{"not IP", arp, true, false, false},
		{"cut short", in("10.8.0.9", "198.51.100.9")[:ethernetHeaderLen+10], true, false, false},
		{"cut within the Ethernet header", in("10.8.0.9", "198.51.100.9")[:10], true, false, false},
	} {
		for _, on := range []struct {
			what string
			tap  *tap
			want bool
		}{
			{"the interface with the default route", uplink, true},
			{"another interface", vpn, tt.vpn},
			{"an ipvlan", ipvlan, tt.direct},
			{"a VRF", vrf, tt.self},
			{"an interface that is no longer read", closed, false},
		} {
			if got := host.records(on.tap, testEpoch, tt.frame); got != on.want {
				t.Errorf("%s: recorded on %s: %v, want %v", tt.what, on.what, got, on.want)
			}
		}
	}
}

// When an interface takes the place of another, both can show the same
// packets for a moment, and the kernel still holds some of before. Each
// counts on the interface that was read when it came in.
func TestPacketsAroundAChange(t *testing.T) {
	stale, fresh := &tap{}, &tap{}
	here := netip.MustParseAddr("10.8.0.1")
	host := &hostViews{
		before: &hostView{
			scopes:    map[*tap]packetScope{stale: hostPackets},
			addresses: map[netip.Addr]bool{here: true},
			ranges:    []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		},
		// The address and the route are missing for a moment.
		now:   &hostView{scopes: map[*tap]packetScope{fresh: hostPackets}},
		since: testEpoch,
	}
	for _, tt := range []struct {
		what         string
		after        time.Duration
		stale, fresh bool
	}{
		{"just before", -time.Microsecond, true, false},
		{"held up by the kernel", -deliveryTimeout, true, false},
		{"held up by a slow drive", -lateRoom, true, true}, // the new one was not open then
		{"at the change", 0, false, true},
		{"after it", time.Hour, false, true},
		{"after the clock was set back", -time.Hour, false, true},
	} {
		stamped := testEpoch.Add(tt.after)
		for _, to := range []string{here.String(), "10.99.0.7"} {
			frame := linkFrame(layers.LinkTypeEthernet, udpPacket(t, 1, "10.8.0.9", to))
			if got := host.records(stale, stamped, frame); got != tt.stale {
				t.Errorf("%s, to %s: recorded on the interface that is to be closed: %v, want %v", tt.what, to, got, tt.stale)
			}
			if got := host.records(fresh, stamped, frame); got != tt.fresh {
				t.Errorf("%s, to %s: recorded on the new one: %v, want %v", tt.what, to, got, tt.fresh)
			}
		}
	}
}

func TestLastAddressOfARange(t *testing.T) {
	for r, want := range map[string]string{
		"0.0.0.0/0":        "255.255.255.255",
		"10.98.0.0/16":     "10.98.255.255",
		"10.128.0.0/9":     "10.255.255.255",
		"192.0.2.40/29":    "192.0.2.47",
		"192.0.2.7/32":     "192.0.2.7",
		"2001:db8:40::/42": "2001:db8:7f:ffff:ffff:ffff:ffff:ffff",
		"::1/128":          "::1",
	} {
		if got := lastOf(netip.MustParsePrefix(r)); got.String() != want {
			t.Errorf("%s ends with %s, want %s", r, got, want)
		}
	}
}

// A host that passes on other hosts' traffic sees any number of addresses.
// The kernel is asked about each once, and about a limited number.
func TestKernelIsAskedAboutFewAddresses(t *testing.T) {
	host := newHostViews(&hostView{}, &hostView{})
	for i := range 2 * maxAsked {
		// These are for documentation, and no host is likely to have one.
		ip := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0xce, 0x7a, 0x93, 0xd1, 14: byte(i >> 8), 15: byte(i)})
		if host.kernelHas(ip) {
			t.Fatalf("%s is this host's", ip)
		}
	}
	if len(host.asked) != maxAsked {
		t.Errorf("%d addresses asked about, want %d", len(host.asked), maxAsked)
	}
	for ip := range host.asked {
		host.asked[ip] = true // as if this host had been given all of them
	}
	if next := host.followedBy(&hostView{}); len(next.asked) != maxAsked/2 {
		t.Errorf("%d addresses asked about again, want %d and room for others", len(next.asked), maxAsked/2)
	}
}

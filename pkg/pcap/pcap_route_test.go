//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/gopacket/pcap"
)

func fakeDevice(name string, flags uint32, ips ...net.IP) pcap.Interface {
	d := pcap.Interface{Name: name, Flags: flags}
	for _, ip := range ips {
		d.Addresses = append(d.Addresses, pcap.InterfaceAddress{IP: ip})
	}
	return d
}

// routedAddress is this host's address for traffic to the outside.
func routedAddress(t *testing.T) net.IP {
	t.Helper()
	conn, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		t.Skipf("no route to the outside here: %v", err)
	}
	defer conn.Close()
	ip := conn.LocalAddr().(*net.UDPAddr).IP
	if ip.IsLoopback() {
		t.Skip("no route to the outside here")
	}
	return ip
}

func hasIPv6Loopback() bool {
	conn, err := net.Dial("udp", "[::1]:9")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// A capture on an interface the traffic does not use records nothing, and
// its analysis reads as a clean network. The interface has to be the one
// the kernel sends the traffic through, not the first in the list.
func TestCaptureDevicesFollowTheTraffic(t *testing.T) {
	own := routedAddress(t)
	const loopback, listedFirst, carrier, vlan = "loop", "first", "carrier", "carrier.10"
	linkLocal := net.ParseIP("fe80::1234")
	devices := []pcap.Interface{
		fakeDevice(listedFirst, 0, net.IPv4(198, 51, 100, 7), linkLocal),
		fakeDevice(carrier, 0, linkLocal, own),
		fakeDevice(vlan, 0, linkLocal),
		fakeDevice("any", 0),
		fakeDevice(loopback, pcapIfLoopback, net.IPv4(127, 0, 0, 1), net.IPv6loopback),
	}
	const loopbackDNS = "((tcp port 5201) and (host 192.0.2.1)) or (port 53 and host 127.0.0.53)"
	for _, tt := range []struct {
		name   string
		config CaptureConfig
		want   []string
	}{
		{"peer behind another interface", CaptureConfig{Peer: "192.0.2.1"}, []string{carrier}},
		{"peer with a port", CaptureConfig{Peer: "192.0.2.1:5201"}, []string{carrier}},
		{"loopback DNS server beside a remote peer", CaptureConfig{Peer: "192.0.2.1", Filter: loopbackDNS}, []string{carrier}},
		{"peer is this host's own address", CaptureConfig{Peer: own.String()}, []string{loopback}},
		{"peer on loopback", CaptureConfig{Peer: "127.0.0.1"}, []string{loopback}},
		{"peer on IPv6 loopback", CaptureConfig{Peer: "[::1]:5201"}, []string{loopback}},
		{"peer named localhost", CaptureConfig{Peer: "localhost"}, []string{loopback}},

		{"server listening on localhost", CaptureConfig{Listen: "localhost"}, []string{loopback}},
		{"server listening on 127.0.0.1", CaptureConfig{Listen: "127.0.0.1"}, []string{loopback}},
		{"server listening on a VLAN's link-local address", CaptureConfig{Listen: "fe80::1234%" + vlan}, []string{vlan}},

		{"nothing known", CaptureConfig{}, []string{carrier, listedFirst, vlan}},
		{"peer that does not resolve", CaptureConfig{Peer: "no such host"}, []string{carrier, listedFirst, vlan}},
		{"filter for loopback traffic", CaptureConfig{Filter: "udp port 53 and host 127.0.0.53"}, []string{loopback, carrier, listedFirst, vlan}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if strings.Contains(tt.config.Peer, "::1") && !hasIPv6Loopback() {
				t.Skip("no IPv6 on loopback here")
			}
			if got := captureDevices(devices, tt.config); !slices.Equal(got, tt.want) {
				t.Errorf("captureDevices = %v, want %v", got, tt.want)
			}
		})
	}
}

// ip shows a link-local address with its interface's name, and other tools
// with its number.
func TestCaptureFollowsANumericZone(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("no list of interfaces here: %v", err)
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		linkLocal := net.ParseIP("fe80::1234")
		devices := []pcap.Interface{fakeDevice("first", 0, linkLocal), fakeDevice(i.Name, 0, linkLocal)}
		config := CaptureConfig{Listen: "fe80::1234%" + strconv.Itoa(i.Index)}
		if got := captureDevices(devices, config); !slices.Equal(got, []string{i.Name}) {
			t.Errorf("captureDevices for %s = %v, want %s", config.Listen, got, i.Name)
		}
		return
	}
	t.Skip("no interface but loopback here")
}

// On Windows a zone names an interface as no capture device is named, but one
// that has the address is there.
func TestCaptureFollowsAnUnknownZone(t *testing.T) {
	devices := []pcap.Interface{
		fakeDevice("first", 0, net.IPv4(198, 51, 100, 7)),
		fakeDevice("NPF_1", 0, net.ParseIP("fe80::1234")),
	}
	if got := captureDevices(devices, CaptureConfig{Listen: "fe80::1234%Ethernet 7"}); !slices.Equal(got, []string{"NPF_1"}) {
		t.Errorf("captureDevices = %v, want the device that has the address", got)
	}
}

// A VRF can have 127.0.0.1 as well, and is listed before lo when it is up
// before it.
func TestLoopbackDeviceIsTheFlaggedOne(t *testing.T) {
	loopback := net.IPv4(127, 0, 0, 1)
	vrf := fakeDevice("vrf", 0, loopback)
	if got := loopbackDevice([]pcap.Interface{vrf, fakeDevice("lo", pcapIfLoopback, loopback)}); got != "lo" {
		t.Errorf("loopbackDevice = %q, want lo", got)
	}
	if got := loopbackDevice([]pcap.Interface{fakeDevice("eth0", 0), vrf}); got != "vrf" {
		t.Errorf("with no device flagged, loopbackDevice = %q, want the one with 127.0.0.1", got)
	}
}

// On this host's own interfaces: traffic to each address stays on loopback,
// whichever of the others it comes from.
func TestCaptureDevicesOnThisHost(t *testing.T) {
	devices, _, err := listInterfaces()
	if err != nil {
		t.Skipf("cannot list capture devices here: %v", err)
	}
	lo := loopbackDevice(devices)
	if lo == "" {
		t.Skip("no loopback capture device here")
	}
	var own []netip.Addr
	for _, d := range devices {
		for _, a := range d.Addresses {
			if ip, ok := netip.AddrFromSlice(a.IP); ok && !a.IP.IsLinkLocalUnicast() && !a.IP.IsLoopback() {
				own = append(own, ip.Unmap())
			}
		}
	}
	if len(own) == 0 {
		t.Skip("no interface with an address but loopback here")
	}
	for _, ip := range own {
		if got := captureDevices(devices, CaptureConfig{Peer: ip.String()}); !slices.Equal(got, []string{lo}) {
			t.Errorf("peer %s: %v, want %s", ip, got, lo)
		}
		if ip.Is4() == own[0].Is4() {
			if got, err := DeviceForPath(own[0], ip); got != lo {
				t.Errorf("from %s to %s: %q (%v), want %s", own[0], ip, got, err, lo)
			}
		}
	}
}

// A router's link-local address can be the same as its neighbour's. The kernel
// is asked too, but no interface of the test host has a space in its name.
func TestDeviceForPathToALinkLocalNeighbour(t *testing.T) {
	devices := []pcap.Interface{
		fakeDevice("loop back", pcapIfLoopback, net.IPv4(127, 0, 0, 1)),
		fakeDevice("the LAN", 0, net.ParseIP("fe80::1")),
		fakeDevice("the uplink", 0, net.ParseIP("fe80::2")),
	}
	for _, tt := range []struct{ local, remote, want string }{
		{"fe80::2%the uplink", "fe80::1%the uplink", "the uplink"},
		{"fe80::1%the LAN", "fe80::1%the LAN", "loop back"},
		{"fe80::1%the LAN", "fe80::3%the LAN", "the LAN"},
	} {
		if got := deviceForPath(devices, netip.MustParseAddr(tt.local), netip.MustParseAddr(tt.remote)); got != tt.want {
			t.Errorf("from %s to %s: %q, want %q", tt.local, tt.remote, got, tt.want)
		}
	}
}

// Clients can come in by any interface unless the listen address says
// otherwise.
func TestListensEverywhere(t *testing.T) {
	for listen, want := range map[string]bool{
		"":                  false,
		"0.0.0.0":           true,
		"::":                true,
		"[::]":              true,
		"192.0.2.1":         true,
		"2001:db8::1":       true,
		"no such host":      true,
		"127.0.0.1":         false,
		"[::1]":             false,
		"localhost":         false,
		"fe80::1%some-link": false,
	} {
		if got := listensEverywhere(listen); got != want {
			t.Errorf("listensEverywhere(%q) = %v, want %v", listen, got, want)
		}
	}
}

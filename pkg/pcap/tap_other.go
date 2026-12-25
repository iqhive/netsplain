//go:build (cgo && darwin) || (windows && (386 || amd64))

package pcap

import (
	"errors"
	"net"
	"net/netip"

	"github.com/google/gopacket/pcap"
)

// listInterfaces does not know here which interfaces share packets. On
// Windows the system and libpcap have different names for them, and links
// says nothing.
func listInterfaces() (devices []pcap.Interface, links map[string]link, err error) {
	if devices, err = pcap.FindAllDevs(); err != nil {
		return nil, nil, err
	}
	links = map[string]link{}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		links[i.Name] = link{index: i.Index, down: i.Flags&net.FlagUp == 0}
	}
	return devices, links, nil
}

// hasRoute, routesToHost and lookUpRoute have no answer on this platform.
func hasRoute(int) bool { return false }

func routesToHost() []netip.Prefix { return nil }

func lookUpRoute(_, _ netip.Addr, _ int, _ bool) (route, error) {
	return route{}, errors.ErrUnsupported
}

func boundInterface() int { return 0 }

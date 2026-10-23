// Package hostif identifies local interfaces for capture analysis.
package hostif

import (
	"net"
	"net/netip"
)

// Addr is one address of this host and its interface's MTU.
type Addr struct {
	Addr netip.Addr
	MTU  int
}

// List returns this host's interface addresses. Tests replace it (never
// in parallel tests: it is one variable for the whole process).
var List = system

func system() ([]Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Addr
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, Addr{Addr: addr.Unmap(), MTU: ifc.MTU})
			}
		}
	}
	return out, nil
}

package analyze

import (
	"net/netip"
	"slices"
	"strings"

	"net"
)

// Locality is an address's position relative to the capture point.
type Locality uint8

const (
	LocalityUnknown Locality = iota
	LocalityLocal
	LocalityRemote
)

func (l Locality) String() string {
	switch l {
	case LocalityLocal:
		return "local"
	case LocalityRemote:
		return "remote"
	}
	return "unknown"
}

// Values of Env.LocalBy and PCAPAnalysis.LocalBy.
const (
	LocalByConfigured     = "configured"
	LocalByHostInterfaces = "host-interfaces"
	LocalByTTL            = "ttl"
	LocalByUnknown        = "unknown"
)

// hostAddr is one address of this host and its interface's MTU.
type hostAddr struct {
	Addr netip.Addr
	MTU  int
}

// hostInterfaces lists this host's interface addresses; tests replace it.
var hostInterfaces = func() ([]hostAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []hostAddr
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
				out = append(out, hostAddr{Addr: addr.Unmap(), MTU: ifc.MTU})
			}
		}
	}
	return out, nil
}

// initialTTL reports whether ttl is a common initial TTL: a packet seen
// with it has not crossed a router yet.
func initialTTL(ttl uint8) bool { return ttl == 64 || ttl == 128 || ttl == 255 }

// ttlStats counts each source address's TTLs during the pass.
type ttlStats struct {
	by map[netip.Addr]map[uint8]int64
}

func newTTLStats() *ttlStats { return &ttlStats{by: make(map[netip.Addr]map[uint8]int64)} }

func (s *ttlStats) observe(p *Packet) {
	m := s.by[p.Src]
	if m == nil {
		m = make(map[uint8]int64, 2)
		s.by[p.Src] = m
	}
	m[p.TTL]++
}

// modes returns each address's most frequent TTL (the higher one on a tie).
func (s *ttlStats) modes() map[netip.Addr]uint8 {
	out := make(map[netip.Addr]uint8, len(s.by))
	for a, m := range s.by {
		var best uint8
		var n int64 = -1
		for ttl, c := range m {
			if c > n || (c == n && ttl > best) {
				best, n = ttl, c
			}
		}
		out[a] = best
	}
	return out
}

// inferLocalByTTL returns the addresses whose modal TTL is an initial TTL
// while every peer with packets in the capture arrives lower, and not at
// an initial TTL itself (two hosts on one link both look unrouted, so
// either could have captured).
func inferLocalByTTL(modes map[netip.Addr]uint8, flows []*Flow) []netip.Addr {
	peers := make(map[netip.Addr]map[netip.Addr]struct{})
	link := func(a, b netip.Addr) {
		m := peers[a]
		if m == nil {
			m = make(map[netip.Addr]struct{})
			peers[a] = m
		}
		m[b] = struct{}{}
	}
	for _, f := range flows {
		a, b := f.Client.Addr(), f.Server.Addr()
		if a != b {
			link(a, b)
			link(b, a)
		}
	}
	var out []netip.Addr
	for a, mode := range modes {
		if !initialTTL(mode) {
			continue
		}
		judged, ok := 0, true
		for peer := range peers[a] {
			pm, seen := modes[peer]
			if !seen {
				continue
			}
			judged++
			if pm >= mode || initialTTL(pm) {
				ok = false
				break
			}
		}
		if ok && judged > 0 {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

// localityResult is the outcome of resolveLocality.
type localityResult struct {
	by    string
	local []netip.Addr
	mtu   map[netip.Addr]int
	note  string
}

// resolveLocality decides which addresses are the capturing host's (see
// the order above). seen are the capture's addresses.
func resolveLocality(opts *Options, seen map[netip.Addr]struct{}, modes map[netip.Addr]uint8, flows []*Flow) localityResult {
	if len(opts.LocalAddrs) > 0 {
		local := make([]netip.Addr, 0, len(opts.LocalAddrs))
		for _, a := range opts.LocalAddrs {
			local = append(local, a.Unmap())
		}
		slices.SortFunc(local, func(x, y netip.Addr) int { return x.Compare(y) })
		local = slices.Compact(local)
		return localityResult{by: LocalByConfigured, local: local,
			note: "The capturing host's addresses are as configured: " + joinAddrs(local) + "."}
	}
	byTTL := inferLocalByTTL(modes, flows)
	if opts.UseHostAddrs {
		host, _ := hostInterfaces()
		mtu := make(map[netip.Addr]int, len(host))
		var match []netip.Addr
		for _, h := range host {
			mtu[h.Addr] = h.MTU

			if _, ok := seen[h.Addr]; ok && !h.Addr.IsLoopback() {
				match = append(match, h.Addr)
			}
		}
		slices.SortFunc(match, func(x, y netip.Addr) int { return x.Compare(y) })
		match = slices.Compact(match)
		switch {
		case len(match) > 0 && len(byTTL) > 0 && disjoint(match, byTTL):

			return localityResult{by: LocalByTTL, local: byTTL,
				note: "This host's address " + joinAddrs(match) + " is in the capture, but the TTLs show it was captured at " + joinAddrs(byTTL) +
					" (packets leave there unrouted, its peers' arrive lower), so that is taken as the capturing host."}
		case len(match) > 0:
			return localityResult{by: LocalByHostInterfaces, local: match, mtu: mtu,
				note: "The capturing host is this host: " + joinAddrs(match) + " (its interface addresses)."}
		}
	}
	if len(byTTL) > 0 {
		return localityResult{by: LocalByTTL, local: byTTL,
			note: "The capturing host is " + joinAddrs(byTTL) + ", inferred from TTLs: its packets leave unrouted (initial TTL 64, 128 or 255) and its peers' arrive lower; --analyze-pcap-local overrides it."}
	}
	return localityResult{by: LocalByUnknown,
		note: "Which host captured could not be determined (no address configured, none of this host's addresses in the capture, TTLs inconclusive), so findings name endpoints instead of this host or the far end; --analyze-pcap-local sets it."}
}

func disjoint(a, b []netip.Addr) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func joinAddrs(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

package analyze

import (
	"net/netip"
	"time"
)

// Env is what an analyzer knows about the capture as a whole when it
// finishes: where it was taken, which addresses are local, and every flow.
// Locality is resolved after the pass over the packets, so analyzers judge
// direction (upstream, downstream, this host) in Finish, not in Observe.
type Env struct {
	Label, Source string
	// First and Last are the first and last packets inside the window.
	First, Last time.Time
	// SnapLen is the capture's snapshot length; HeadersOnly is set when it
	// cannot hold a full-size packet.
	SnapLen     int
	HeadersOnly bool
	Packets     int64
	// Incomplete is set when the analysis stopped before the end of the
	// capture.
	Incomplete bool
	// LocalBy says how the local addresses were found (LocalBy*).
	LocalBy string

	local map[netip.Addr]bool
	mtu   map[netip.Addr]int
	// synTTL is the modal SYN TTL of the local host's answered flows (0
	// when it has none).
	synTTL uint8
	flows  []*Flow
}

// Locality says whether a is the capturing host's address. Loopback is
// always local; without any locality information other addresses are
// unknown.
func (e *Env) Locality(a netip.Addr) Locality {
	a = a.Unmap()
	if a.IsLoopback() || e.local[a] {
		return LocalityLocal
	}
	if e.LocalBy == LocalByUnknown || e.LocalBy == "" {
		return LocalityUnknown
	}
	return LocalityRemote
}

// SenderLocality is the locality of the sender of f's packets in the given
// direction. When both endpoints are local (loopback, or two addresses of
// the same host) it is unknown, so findings stay neutral about direction.
func (e *Env) SenderLocality(f *Flow, fromClient bool) Locality {
	sender, receiver := f.Client.Addr(), f.Server.Addr()
	if !fromClient {
		sender, receiver = receiver, sender
	}
	ls := e.Locality(sender)
	if ls == LocalityLocal && e.Locality(receiver) == LocalityLocal {
		return LocalityUnknown
	}
	return ls
}

// LocalMTU is the MTU of the local interface holding a, when known from
// this host's interfaces; 0 otherwise.
func (e *Env) LocalMTU(a netip.Addr) int { return e.mtu[a.Unmap()] }

// Remote is f's endpoint that is not local, or its server when locality
// does not tell them apart.
func (e *Env) Remote(f *Flow) netip.AddrPort {
	cl, sl := e.Locality(f.Client.Addr()), e.Locality(f.Server.Addr())
	if sl == LocalityLocal && cl != LocalityLocal {
		return f.Client
	}
	return f.Server
}

// Endpoint names ap in a finding: "this host" when it is local, else
// ip:port.
func (e *Env) Endpoint(ap netip.AddrPort) string {
	if e.Locality(ap.Addr()) == LocalityLocal {
		return "this host"
	}
	return ap.String()
}

// FlowName names f in a finding: its label and endpoints, e.g. "tcp large
// (192.0.2.5:51234 > 203.0.113.50:5201)", or its ID when unlabelled.
func (e *Env) FlowName(f *Flow) string {
	if f.Label == "" {
		return f.ID
	}
	return f.Label + " (" + f.Client.String() + " > " + f.Server.String() + ")"
}

// Excluded says why f must not count towards loss and performance
// findings, "" when it counts: an investigation trial (deliberately reset),
// any other investigation flow, or a TTL-limited probe from netsplain's
// SYN TTL walk and MSS-clamp hop walk (its SYNs expire on the path on
// purpose).
func (e *Env) Excluded(f *Flow) string {
	switch {
	case f.Trial:
		return "investigation trial"
	case f.Investigation:
		return "investigation"
	case f.probe:
		return "TTL-limited probe"
	}
	return ""
}

// Flows returns every flow, ordered by first packet. The slice is shared:
// do not modify it.
func (e *Env) Flows() []*Flow { return e.flows }

// markProbes flags the TTL-limited probe flows (see Excluded). A local
// client's SYN leaves with the host's own TTL, so a SYN with another TTL
// was limited on purpose; when locality is unknown, an unanswered SYN at
// TTL 32 or less was too.
func (e *Env) markProbes() {
	counts := map[uint8]int{}
	for _, f := range e.flows {
		if f.Proto == 6 && f.SYNs > 0 && f.Answered && e.Locality(f.Client.Addr()) == LocalityLocal {
			counts[f.SYNTTL]++
		}
	}
	best := 0
	for ttl, n := range counts {
		if n > best || (n == best && ttl > e.synTTL) {
			e.synTTL, best = ttl, n
		}
	}
	for _, f := range e.flows {
		if f.Proto != 6 || f.SYNs == 0 {
			continue
		}
		switch e.Locality(f.Client.Addr()) {
		case LocalityLocal:
			switch {
			case e.synTTL != 0:
				f.probe = f.SYNTTL != e.synTTL

			default:
				f.probe = !initialTTL(f.SYNTTL)
			}
		case LocalityUnknown:
			f.probe = f.SYNTTL <= 32 && !f.Answered
		}
	}
}

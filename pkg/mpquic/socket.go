package mpquic

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// socket provides the UDP transport for both endpoints. Packet info selects
// each datagram's source address; connection IDs identify incoming paths.
// A client reports its concrete primary address, enables receive packet info,
// and supplies the primary source when a handshake packet has no source hint.
// Extra paths are opened explicitly. A listener replies from the address each
// packet reached, using the tuple's last local address for unlabelled writes.
// Both endpoints count datagrams per tuple, including non-ack-eliciting traffic.
type socket struct {
	*net.UDPConn

	// local is what LocalAddr reports: the primary address with the bound
	// port (a client with several addresses), or the bound address.
	local *net.UDPAddr
	// port is the bound port; bound the bound address (unmapped, possibly
	// unspecified), used for packets whose local address is unknown.
	port  uint16
	bound netip.Addr
	// primary is the source added to packets that carry none (invalid in
	// pass-through mode); locals the configured addresses, primary first.
	primary netip.Addr
	locals  []netip.Addr
	// pin makes a wildcard listener send unlabelled packets from the
	// address their tuple last reached (lastLocal).
	pin bool

	reader batchReader

	// flows maps a flowKey to its *flowCounters; nflows counts its entries,
	// which maxFlows bounds.
	flows  sync.Map
	nflows atomic.Int64
	// lastLocal maps a remote tuple to the local address its latest
	// datagram arrived on (pinning listener only). Each entry goes with the
	// counters of that pair of addresses.
	lastLocal sync.Map // netip.AddrPort -> netip.Addr

	// tagSink makes the socket take path tags (pathtag.go) out of the read
	// path and record them in tags (a listener); ntags counts its entries,
	// bounded by maxFlows like the counters.
	tagSink bool
	tags    sync.Map // tagKey -> *tagEntry
	ntags   atomic.Int64

	// clients lists the tuples of a listener's accepted connections, each
	// with the connection's tag token, which keep their entries in a full
	// table. room admits one makeRoom at a time.
	clients func() []tagKey
	room    sync.Mutex
}

// maxFlows bounds the tuples a socket keeps counters for, and the path tags
// a listener remembers. A listener forgets idle ones when a session ends
// (sweepIdle). Anyone can fill the tables with datagrams from made-up
// sources, so a full one makes room for the next entry (makeRoom).
const maxFlows = 4096

// flowIdleTimeout is how long a tuple's counters survive without a packet:
// twice the connections' idle timeout, so a live path is never swept.
const flowIdleTimeout = 60 * time.Second

// flowKey identifies one local/remote tuple seen on a socket. Both
// addresses are unmapped; the local port is always the socket's.
type flowKey struct {
	local  netip.Addr
	remote netip.AddrPort
}

// flowCounters are one tuple's live counters. Bytes are UDP payload (QUIC
// packet) bytes; the times are Unix nanoseconds of the first datagram in
// each direction and of the latest one.
type flowCounters struct {
	txPackets, txBytes atomic.Uint64
	rxPackets, rxBytes atomic.Uint64
	firstTx, firstRx   atomic.Int64
	last               atomic.Int64
}

// flowCount is a snapshot of flowCounters.
type flowCount struct {
	txPackets, txBytes uint64
	rxPackets, rxBytes uint64
	firstTx, firstRx   int64
}

// unmapAP normalises a tuple address for keys and matching: v4-mapped
// addresses (a dual-stack socket's view of IPv4) become IPv4, and zones are
// dropped (local addresses never carry one).
func unmapAP(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

// CheckLocalAddr reports whether a can be a client path's source on this
// host by binding a throwaway UDP socket to it: a *LocalAddrError when it
// is not one of the host's addresses. It cannot see routing (a policy route
// whose uplink is down); that shows up as a send *LocalAddrError instead.
func CheckLocalAddr(a netip.Addr) error {
	a = a.Unmap()
	network := "udp4"
	if a.Is6() {
		network = "udp6"
	}
	c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 0)))
	if err != nil {
		return &LocalAddrError{Addr: a, Op: "bind", Err: err}
	}
	_ = c.Close()
	return nil
}

// openClientSocket binds the client socket for locals (primary first), all
// in the family of remote. Exactly one family is used: the fork's own
// dual-stack socket fails once multipath is negotiated, sending IPV6_PKTINFO
// with an unspecified source towards a v4-mapped destination (Linux rejects
// it with EINVAL). One address binds it directly; several bind the
// family's wildcard and select the source per packet; none binds the
// wildcard and leaves the source to the routing table.
func openClientSocket(remote netip.Addr, locals []netip.Addr) (*socket, error) {
	norm, err := checkClientLocals(remote, locals)
	if err != nil {
		return nil, err
	}
	if len(norm) > 1 {
		// The wildcard bind below accepts any source, so an address that
		// is not the host's would only fail at its path's first send, after
		// the handshake, and take the whole connection down with an error
		// naming the wildcard socket.
		for _, a := range norm {
			if err := CheckLocalAddr(a); err != nil {
				return nil, err
			}
		}
	}
	return bindClientSocket(remote, norm)
}

// checkClientLocals normalises locals for openClientSocket: valid, unique,
// specified, in remote's family, and several only where the platform can
// choose the source per packet.
func checkClientLocals(remote netip.Addr, locals []netip.Addr) ([]netip.Addr, error) {
	remote = remote.Unmap()
	norm := make([]netip.Addr, 0, len(locals))
	seen := map[netip.Addr]bool{}
	for _, a := range locals {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || seen[a] {
			return nil, fmt.Errorf("invalid or repeated local address %s", a)
		}
		if a.Is4() != remote.Is4() {
			return nil, fmt.Errorf("local address %s is not in the server's address family", a)
		}
		seen[a] = true
		norm = append(norm, a)
	}
	if len(norm) > 1 {
		if err := common.MPQUICMultiAddrSupported(runtime.GOOS, remote.Is4()); err != nil {
			return nil, err
		}
		if !sourceSelection {
			return nil, fmt.Errorf("%w: %s cannot choose the source address per packet", common.ErrMPQUICMultiAddrUnsupported, runtime.GOOS)
		}
	}
	return norm, nil
}

// bindClientSocket opens the client socket for checked addresses (see
// openClientSocket).
func bindClientSocket(remote netip.Addr, norm []netip.Addr) (*socket, error) {
	remote = remote.Unmap()
	network, wildcard := "udp4", netip.IPv4Unspecified()
	if remote.Is6() {
		network, wildcard = "udp6", netip.IPv6Unspecified()
	}
	bind := wildcard
	if len(norm) == 1 {
		bind = norm[0]
	}
	udp, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(bind, 0)))
	if err != nil {
		if len(norm) == 1 {
			return nil, &LocalAddrError{Addr: bind, Op: "bind", Err: err}
		}
		return nil, err
	}
	s := newSocket(udp)
	s.locals = norm
	if len(norm) > 1 {
		if err := enablePacketInfo(udp, remote.Is4()); err != nil {
			_ = udp.Close()
			return nil, fmt.Errorf("enable receive packet info: %w", err)
		}
		s.primary = norm[0]
		s.local = net.UDPAddrFromAddrPort(netip.AddrPortFrom(norm[0], s.port))
	}
	return s, nil
}

// listenSocket binds a listener socket in pass-through mode. A wildcard
// address pins unlabelled replies (path probes) to the address their tuple
// last reached.
func listenSocket(network string, laddr *net.UDPAddr) (*socket, error) {
	udp, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	s := newSocket(udp)
	s.pin = s.bound.IsUnspecified()
	s.tagSink = true
	return s, nil
}

func newSocket(udp *net.UDPConn) *socket {
	// quic-go asks for 7 MB itself, which FreeBSD refuses.
	_ = common.SetUDPBuffers(udp)
	bound := udp.LocalAddr().(*net.UDPAddr)
	ap := bound.AddrPort()
	return &socket{
		UDPConn: udp,
		local:   bound,
		port:    ap.Port(),
		bound:   ap.Addr().Unmap(),
		reader:  newBatchReader(udp),
		clients: func() []tagKey { return nil },
	}
}

// LocalAddr reports the primary address (a client with several addresses)
// or the bound address.
func (s *socket) LocalAddr() net.Addr { return s.local }

// counters returns the tuple's counters, creating them for a new tuple.
func (s *socket) counters(local netip.Addr, remote netip.AddrPort, now int64) *flowCounters {
	k := flowKey{local: local.Unmap().WithZone(""), remote: unmapAP(remote)}
	if v, ok := s.flows.Load(k); ok {
		return v.(*flowCounters)
	}
	if s.nflows.Load() >= maxFlows {
		s.makeFlowRoom()
	}
	f := &flowCounters{}
	f.last.Store(now)
	v, loaded := s.flows.LoadOrStore(k, f)
	if !loaded {
		s.nflows.Add(1)
	}
	return v.(*flowCounters)
}

// makeFlowRoom makes room in a full table of counters.
func (s *socket) makeFlowRoom() {
	clients := map[netip.AddrPort]bool{}
	for _, c := range s.clients() {
		clients[c.remote] = true
	}
	s.makeRoom(&s.flows, &s.nflows,
		func(k any) bool { return clients[k.(flowKey).remote] },
		func(v any) int64 { return v.(*flowCounters).last.Load() })
	s.dropUnusedPins()
}

// makeRoom drops entries from a full table, n being its size: of those that
// belong to no accepted connection (client), the half that has been quiet
// for longest (last). A flood of made-up sources thus displaces itself, for
// one pass over the table per couple of thousand new entries. When accepted
// connections fill most of the table, theirs are dropped by age too, or
// every new entry would cost a pass.
func (s *socket) makeRoom(table *sync.Map, n *atomic.Int64, client func(k any) bool, last func(v any) int64) {
	s.room.Lock()
	defer s.room.Unlock()
	if n.Load() < maxFlows {
		return // another goroutine made room meanwhile
	}
	var all, others []int64
	table.Range(func(k, v any) bool {
		at := last(v)
		all = append(all, at)
		if !client(k) {
			others = append(others, at)
		}
		return true
	})
	if len(others) < maxFlows/4 {
		others, client = all, func(any) bool { return false }
	}
	if len(others) == 0 {
		return // swept meanwhile
	}
	slices.Sort(others)
	cutoff := others[len(others)/2]
	table.Range(func(k, v any) bool {
		if last(v) <= cutoff && !client(k) && table.CompareAndDelete(k, v) {
			n.Add(-1)
		}
		return true
	})
}

// dropUnusedPins forgets the pinned sources whose tuples are no longer
// counted.
func (s *socket) dropUnusedPins() {
	s.lastLocal.Range(func(r, local any) bool {
		if _, ok := s.flows.Load(flowKey{local: local.(netip.Addr), remote: r.(netip.AddrPort)}); !ok {
			s.lastLocal.CompareAndDelete(r, local)
		}
		return true
	})
}

func (s *socket) countTx(local netip.Addr, remote netip.AddrPort, packets, bytes int) *flowCounters {
	now := time.Now().UnixNano()
	f := s.counters(local, remote, now)
	f.txPackets.Add(uint64(packets))
	f.txBytes.Add(uint64(bytes))
	if f.firstTx.Load() == 0 {
		f.firstTx.CompareAndSwap(0, now)
	}
	f.last.Store(now)
	return f
}

// uncountTx takes back a countTx whose send failed.
func (f *flowCounters) uncountTx(packets, bytes int) {
	f.txPackets.Add(^uint64(packets - 1))
	f.txBytes.Add(^uint64(bytes - 1))
}

func (s *socket) countRx(local netip.Addr, remote netip.AddrPort, bytes int) {
	now := time.Now().UnixNano()
	f := s.counters(local, remote, now)
	f.rxPackets.Add(1)
	f.rxBytes.Add(uint64(bytes))
	if f.firstRx.Load() == 0 {
		f.firstRx.CompareAndSwap(0, now)
	}
	f.last.Store(now)
}

// WriteMsgUDP adds the primary source to packets that carry none (or, on a
// pinning listener, the address the tuple last reached), counts the packet
// against its tuple and sends it.
func (s *socket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	src, seg := oobSource(oob)
	remote := addr.AddrPort()
	if !src.IsValid() {
		var add netip.Addr
		switch {
		case s.primary.IsValid():
			add = s.primary
		case s.pin:
			// An unlabelled reply must use this tuple's local address so a firewall,
			// NAT or the peer's path validation does not reject an unexpected source.
			if v, ok := s.lastLocal.Load(unmapAP(remote)); ok {
				add = v.(netip.Addr)
			}
		}
		if add.IsValid() {
			// A fresh buffer: oob may alias the fork's per-connection
			// slice, whose spare capacity the fork itself appends into.
			out := make([]byte, len(oob), len(oob)+64)
			copy(out, oob)
			oob = appendSource(out, add)
			src = add
		}
	}
	if !src.IsValid() {
		src = s.bound
	}
	// Count before sending and roll back on failure so a fast peer's reply
	// cannot overtake local accounting. UDP writes are atomic; GSO writes
	// carry several seg-byte packets.
	packets := 1
	if seg > 0 && len(b) > seg {
		packets = (len(b) + seg - 1) / seg
	}
	counted := s.countTx(src, remote, packets, len(b))
	var n, oobn int
	var err error
	switch {
	case len(oob) == 0:
		n, err = s.UDPConn.WriteToUDP(b, addr)

	default:
		n, oobn, err = s.UDPConn.WriteMsgUDP(b, oob, addr)
	}
	if err != nil {
		counted.uncountTx(packets, len(b))
	}
	if err != nil && s.primary.IsValid() && !src.IsUnspecified() {
		// The fork closes the connection on any send error, and the error
		// names only the wildcard socket: say which source failed. The
		// system call error stays reachable (the fork's GSO and message
		// size checks use errors.As / errors.Is).
		err = &LocalAddrError{Addr: src, Op: "send", Err: err}
	}
	return n, oobn, err
}

// WriteTo routes plain writes (stateless resets, version negotiation, and
// every packet on platforms without out-of-band support) through
// WriteMsgUDP so they get the same source and are counted.
func (s *socket) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return s.UDPConn.WriteTo(b, addr)
	}
	n, _, err := s.WriteMsgUDP(b, nil, ua)
	return n, err
}

// ReadFrom is the path a platform without out-of-band support (Windows)
// reads through; it counts against the bound address and, on a listener,
// keeps path tags from the fork.
func (s *socket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := s.UDPConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		if ua, ok := addr.(*net.UDPAddr); ok {
			s.countRx(s.bound, ua.AddrPort(), n)
		}
		if !s.takeTag(b[:n], addr) {
			return n, addr, nil
		}
	}
}

// countRxOOB counts a datagram read with control messages against the
// local address the kernel reported for it (the bound address when it
// reported none), and remembers it for pinning.
func (s *socket) countRxOOB(oob []byte, addr net.Addr, n int) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return
	}
	remote := ua.AddrPort()
	dst := oobDest(oob)
	if !dst.IsValid() {
		s.countRx(s.bound, remote, n)
		return
	}
	// Counted first: a pin without counters is dropped (dropUnusedPins).
	s.countRx(dst, remote, n)
	if s.pin {
		r := unmapAP(remote)
		if v, ok := s.lastLocal.Load(r); !ok || v.(netip.Addr) != dst {
			s.lastLocal.Store(r, dst)
		}
	}
}

// snapshot returns the counters of every tuple whose remote satisfies keep
// (all tuples when keep is nil).
func (s *socket) snapshot(keep func(netip.AddrPort) bool) map[flowKey]flowCount {
	out := map[flowKey]flowCount{}
	s.flows.Range(func(k, v any) bool {
		key, f := k.(flowKey), v.(*flowCounters)
		if keep != nil && !keep(key.remote) {
			return true
		}
		out[key] = flowCount{
			txPackets: f.txPackets.Load(), txBytes: f.txBytes.Load(),
			rxPackets: f.rxPackets.Load(), rxBytes: f.rxBytes.Load(),
			firstTx: f.firstTx.Load(), firstRx: f.firstRx.Load(),
		}
		return true
	})
	return out
}

// sweepIdle drops the counters (and pinned sources) of tuples that have
// carried nothing for flowIdleTimeout, so a long-running listener does not
// accumulate one entry per past client tuple.
func (s *socket) sweepIdle(now time.Time) {
	s.sweepTags(now)
	cutoff := now.Add(-flowIdleTimeout).UnixNano()
	s.flows.Range(func(k, v any) bool {
		// Sessions ending together sweep concurrently and visit the
		// same keys: only the sweep that removes the entry may count it,
		// or nflows drifts below the real count and maxFlows stops
		// bounding the maps.
		if v.(*flowCounters).last.Load() < cutoff && s.flows.CompareAndDelete(k, v) {
			s.nflows.Add(-1)
		}
		return true
	})
	s.dropUnusedPins()
}

// localString formats a local address of this socket as ip:port.
func (s *socket) localString(a netip.Addr) string {
	return netip.AddrPortFrom(a, s.port).String()
}

package bpfmetrics

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/libp2p/go-netroute"
	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

const needsPrivileges = "it needs root, or CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN"

// tracingProbes are the collectors on kernel tracepoints and the programs
// each needs; one is attached only if all its programs are.
var tracingProbes = []struct {
	name     string
	programs []string
}{
	{common.BPFProbeRTT, []string{probesProgNetsplainRtt}},
	{common.BPFProbeRetransmits, []string{probesProgNetsplainRetransmit}},
	{common.BPFProbeQueueDelay, []string{probesProgNetsplainQueue, probesProgNetsplainDequeue, probesProgNetsplainXmit}},
	{common.BPFProbeDrops, []string{probesProgNetsplainDrop}},
}

type kernelState struct {
	maps     *ebpf.Collection
	attached map[string]*attachedProbe
	reasons  map[uint32]string // nil when the kernel gives no drop reasons
	xdp      common.BPFXDPIngress
}

// attachedProbe is a collector's loaded programs and their links. Nothing
// is pinned, so the kernel detaches them when the process ends, however it
// ends.
type attachedProbe struct {
	programs *ebpf.Collection
	links    []link.Link
}

func (p *attachedProbe) detach() {
	for _, l := range p.links {
		_ = l.Close()
	}
	p.links = nil
}

// attach returns why nothing can be collected at all, or "" once each
// collector was tried; c.report.Probes then holds each one's outcome.
func (c *Collector) attach(cfg Config) string {
	c.report.Kernel = kernelRelease()
	c.kernel.attached = map[string]*attachedProbe{}
	defer raiseMemlock()()

	spec, err := loadProbes()
	if err != nil {
		return "reading the embedded programs: " + shortError(err)
	}
	if err := setFlows(spec, cfg); err != nil {
		return shortError(err)
	}
	types, tracingErr := c.setKernelShape(spec)

	// The interface is settled before the maps are made: its link type is
	// one of the constants that go into them.
	var iface ingress
	var xdpErr error
	if cfg.XDP {
		iface, xdpErr = xdpInterface(cfg, spec)
	}

	mapSpec := spec.Copy()
	mapSpec.Programs = nil
	c.kernel.maps, err = ebpf.NewCollection(mapSpec)
	if errors.Is(err, unix.EPERM) {
		return needsPrivileges
	}
	if err != nil {
		return "creating the maps: " + shortError(err)
	}
	if err := putPorts(c.kernel.maps.Maps[probesMapTestPorts], cfg); err != nil {
		return "filling the port filter: " + shortError(err)
	}

	for _, p := range tracingProbes {
		c.try(p.name, tracingErr, func() (*attachedProbe, error) {
			return c.load(spec, types, p.programs, attachTracepoint)
		})
	}
	if !cfg.XDP {
		return ""
	}
	c.try(common.BPFProbeXDP, xdpErr, func() (*attachedProbe, error) {
		return c.load(spec, types, []string{probesProgNetsplainXdp}, func(_ string, prog *ebpf.Program) (link.Link, error) {
			l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: iface.index, Flags: link.XDPGenericMode})
			if errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EEXIST) {
				return nil, fmt.Errorf("%s already has an XDP program, which was left alone", iface.name)
			}
			return l, err
		})
	})
	if c.kernel.attached[common.BPFProbeXDP] != nil {
		c.kernel.xdp = common.BPFXDPIngress{Interface: iface.name, GROBypassed: iface.gro}
	}
	return ""
}

// try attaches one collector, unless blocked already says it cannot be,
// and records the outcome.
func (c *Collector) try(name string, blocked error, attach func() (*attachedProbe, error)) {
	probe := common.BPFProbe{Name: name}
	err := blocked
	if err == nil {
		var p *attachedProbe
		if p, err = attach(); err == nil {
			c.kernel.attached[name] = p
		}
	}
	switch {
	case err == nil:
		probe.Attached = true
	case refusedPermission(err):
		probe.Reason = needsPrivileges
	default:
		probe.Reason = shortError(err)
	}
	c.report.Probes = append(c.report.Probes, probe)
}

// load loads the named programs against the shared maps and attaches them,
// undoing everything when one fails.
func (c *Collector) load(spec *ebpf.CollectionSpec, types *btf.Spec, names []string, attach func(string, *ebpf.Program) (link.Link, error)) (*attachedProbe, error) {
	part := spec.Copy()
	maps.DeleteFunc(part.Programs, func(name string, _ *ebpf.ProgramSpec) bool {
		return !slices.Contains(names, name)
	})
	programs, err := ebpf.NewCollectionWithOptions(part, ebpf.CollectionOptions{
		MapReplacements: c.kernel.maps.Maps,
		Programs:        ebpf.ProgramOptions{KernelTypes: types},
	})
	if err != nil {
		return nil, fmt.Errorf("loading: %w", err)
	}
	p := &attachedProbe{programs: programs}
	for _, n := range names {
		l, err := attach(part.Programs[n].AttachTo, programs.Programs[n])
		if err != nil {
			p.detach()
			programs.Close()
			return nil, err
		}
		p.links = append(p.links, l)
	}
	return p, nil
}

func attachTracepoint(name string, prog *ebpf.Program) (link.Link, error) {
	l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: name, Program: prog})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("this kernel has no %s tracepoint", name)
	}
	if err != nil {
		return nil, fmt.Errorf("attaching to %s: %w", name, err)
	}
	return l, nil
}

// setFlows writes the server address into the programs' constants.
func setFlows(spec *ebpf.CollectionSpec, cfg Config) error {
	server := cfg.Server.Unmap()
	if !server.IsValid() || server.IsUnspecified() {
		return fmt.Errorf("the server address %q is not one host's", cfg.Server)
	}
	family := uint16(unix.AF_INET6)
	if server.Is4() {
		family = unix.AF_INET
	}
	if err := spec.Variables[probesVarServerAddr].Set(cfg.Server.As16()); err != nil {
		return err
	}
	return spec.Variables[probesVarServerFamily].Set(family)
}

// putPorts fills the programs' port filter. Ports are stored as they are on
// the wire.
func putPorts(m *ebpf.Map, cfg Config) error {
	put := func(proto uint16, ports []uint16) error {
		for _, port := range ports {
			if port == 0 {
				continue
			}
			key := probesPortKey{Port: networkOrder(port), Proto: proto}
			if err := m.Put(key, probesPortSeen{}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := put(unix.IPPROTO_TCP, cfg.TCPPorts); err != nil {
		return err
	}
	return put(unix.IPPROTO_UDP, cfg.UDPPorts)
}

func networkOrder(port uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], port)
	return binary.NativeEndian.Uint16(b[:])
}

// setKernelShape writes what differs between kernels into the programs'
// constants, read from the running kernel's own type information. An error
// is why no tracepoint collector can run here.
func (c *Collector) setKernelShape(spec *ebpf.CollectionSpec) (*btf.Spec, error) {
	types, err := btf.LoadKernelSpec()
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ebpf.ErrNotSupported) {
		return nil, errors.New("the kernel has no BTF type information (CONFIG_DEBUG_INFO_BTF)")
	}
	if err != nil {
		return nil, fmt.Errorf("reading the kernel's BTF: %w", err)
	}

	// The programs read kernel pointers as 64 bits.
	var long *btf.Int
	if err := types.TypeByName("long unsigned int", &long); err != nil || long.Size != 8 {
		return types, errors.New("32-bit kernels are not supported")
	}

	inum, err := ownNetns(types)
	if err != nil {
		return types, err
	}
	drop := tracepointParams(types, "kfree_skb")
	consumed := uint32(0)
	if len(drop) > 2 {
		c.kernel.reasons = dropReasons(types)
		for value, name := range c.kernel.reasons {
			if name == "SKB_CONSUMED" {
				consumed = value
			}
		}
	}
	for name, value := range map[string]any{
		probesVarNetnsInum:          inum,
		probesVarRetransmitHasErr:   len(tracepointParams(types, "tcp_retransmit_skb")) > 2,
		probesVarDropHasReason:      c.kernel.reasons != nil,
		probesVarDropHasRxSk:        len(drop) > 3,
		probesVarDropReasonConsumed: consumed,
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			return types, fmt.Errorf("setting %s: %w", name, err)
		}
	}
	return types, nil
}

// ownNetns is the inode of this process's network namespace, or 0 when the
// kernel was built without them.
func ownNetns(types *btf.Spec) (uint32, error) {
	var ref *btf.Typedef
	if err := types.TypeByName("possible_net_t", &ref); err != nil {
		return 0, fmt.Errorf("finding the kernel's network namespaces: %w", err)
	}
	if s, ok := ref.Type.(*btf.Struct); ok && len(s.Members) == 0 {
		return 0, nil
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &st); err != nil {
		return 0, fmt.Errorf("finding this process's network namespace: %w", err)
	}
	return uint32(st.Ino), nil
}

// tracepointParams are the arguments the kernel passes to a raw tracepoint.
func tracepointParams(types *btf.Spec, name string) []btf.FuncParam {
	var ref *btf.Typedef
	if err := types.TypeByName("btf_trace_"+name, &ref); err != nil {
		return nil
	}
	ptr, ok := ref.Type.(*btf.Pointer)
	if !ok {
		return nil
	}
	proto, ok := ptr.Target.(*btf.FuncProto)
	if !ok || len(proto.Params) == 0 {
		return nil
	}
	return proto.Params[1:] // the first is the tracepoint's private data
}

// dropReasons are the kernel's names for its packet drop reasons.
func dropReasons(types *btf.Spec) map[uint32]string {
	var enum *btf.Enum
	if err := types.TypeByName("skb_drop_reason", &enum); err != nil {
		return nil
	}
	names := make(map[uint32]string, len(enum.Values))
	for _, v := range enum.Values {
		names[uint32(v.Value)] = strings.TrimPrefix(v.Name, "SKB_DROP_REASON_")
	}
	return names
}

type ingress struct {
	name  string
	index int
	gro   bool
}

// serverInterface is the interface that leads to the server.
func serverInterface(server netip.Addr) (*net.Interface, error) {
	// Every link carries fe80::/64, so only the zone tells them apart. The
	// kernel ignores the zone of any other address.
	if server.Is6() && server.IsLinkLocalUnicast() {
		return zoneInterface(server.Zone())
	}
	router, err := netroute.New()
	if err != nil {
		return nil, fmt.Errorf("finding the route to the server: %w", err)
	}
	iface, _, _, err := router.Route(net.IP(server.AsSlice()))
	if err != nil {
		return nil, fmt.Errorf("finding the route to the server: %w", err)
	}
	if iface == nil {
		return nil, errors.New("no interface routes to the server")
	}
	return iface, nil
}

// zoneInterface reads a zone as the net package does when it connects: an
// interface's name first, then its number.
func zoneInterface(zone string) (*net.Interface, error) {
	if zone == "" {
		return nil, errors.New("the server's link-local address does not name its interface (as in fe80::1%eth0)")
	}
	iface, err := net.InterfaceByName(zone)
	if err == nil {
		return iface, nil
	}
	if index, convErr := strconv.Atoi(zone); convErr == nil {
		iface, err = net.InterfaceByIndex(index)
	}
	if err != nil {
		return nil, fmt.Errorf("finding the interface %s of the server's address: %w", zone, err)
	}
	return iface, nil
}

// xdpInterface is the interface that leads to the server, if an XDP
// program can be attached to it without changing the host.
func xdpInterface(cfg Config, spec *ebpf.CollectionSpec) (ingress, error) {
	iface, err := serverInterface(cfg.Server.Unmap())
	if err != nil {
		return ingress{}, err
	}
	linkType, err := interfaceLinkType(iface.Name)
	if err != nil {
		return ingress{}, fmt.Errorf("reading the link type of %s: %w", iface.Name, err)
	}
	switch linkType {
	case unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK:
	case unix.ARPHRD_NONE:
		if err := spec.Variables[probesVarXdpNoEth].Set(true); err != nil {
			return ingress{}, err
		}
	default:
		return ingress{}, fmt.Errorf("%s has an unsupported link type (%d)", iface.Name, linkType)
	}
	dev, err := readDevice(iface.Name)
	if err != nil {
		return ingress{}, fmt.Errorf("reading the offloads of %s: %w", iface.Name, err)
	}
	if lost := dev.lostOffloads(); len(lost) > 0 {
		return ingress{}, fmt.Errorf("attaching would turn off %s and leave it off", strings.Join(lost, " and "))
	}
	// Loopback has the GRO feature on, but nothing it carries goes through
	// GRO.
	gro := linkType != unix.ARPHRD_LOOPBACK && dev.mergesPackets()
	return ingress{name: iface.Name, index: iface.Index, gro: gro}, nil
}

// raiseMemlock lifts the locked-memory limit, which kernels before 5.11
// charge BPF objects to, and returns a function that puts it back. Newer
// kernels do not need it, so a refusal is not an error here.
func raiseMemlock() func() {
	var old unix.Rlimit
	unlimited := unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}
	if err := unix.Prlimit(0, unix.RLIMIT_MEMLOCK, &unlimited, &old); err != nil {
		return func() {}
	}
	return func() { _ = unix.Prlimit(0, unix.RLIMIT_MEMLOCK, &old, nil) }
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// refusedPermission reports whether the kernel refused the caller. A
// program the verifier rejects also comes back as EACCES.
func refusedPermission(err error) bool {
	if _, rejected := errors.AsType[*ebpf.VerifierError](err); rejected {
		return false
	}
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

// shortError keeps an error to one line: a verifier's carries its log.
func shortError(err error) string {
	s, _, _ := strings.Cut(err.Error(), "\n")
	if len(s) > 240 {
		s = s[:240] + "..."
	}
	return s
}

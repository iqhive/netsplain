package bpfmetrics

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestDistributionMergesCPUs(t *testing.T) {
	a := probesHist{Count: 2, SumNs: 3_500, MinNs: 500, MaxNs: 3_000}
	a.Slots[0], a.Slots[2] = 1, 1
	b := probesHist{Count: 1, SumNs: 8_500_000, MinNs: 8_500_000, MaxNs: 8_500_000}
	b.Slots[14] = 1
	d := distribution([]probesHist{a, {}, b})
	if d.Samples != 3 || *d.MinUs != 0.5 || *d.MaxUs != 8500 || *d.MeanUs != 8503.5/3 {
		t.Errorf("got %d samples, %v/%v/%v us", d.Samples, *d.MinUs, *d.MeanUs, *d.MaxUs)
	}
	to := func(n uint64) *uint64 { return &n }
	want := []common.BPFBucket{{FromUs: 0, ToUs: to(1), Count: 1}, {FromUs: 2, ToUs: to(4), Count: 1}, {FromUs: 8192, ToUs: to(16384), Count: 1}}
	if !reflect.DeepEqual(d.Histogram, want) {
		t.Errorf("histogram %+v, want %+v", d.Histogram, want)
	}
}

func TestDistributionWithoutSamplesHasNoValues(t *testing.T) {
	d := distribution([]probesHist{{}, {}})
	if d.Samples != 0 || d.MinUs != nil || d.MeanUs != nil || d.MaxUs != nil || d.Histogram != nil {
		t.Errorf("got %+v", d)
	}
}

func TestDistributionLastBucketIsOpen(t *testing.T) {
	h := probesHist{Count: 1, SumNs: 1 << 50, MinNs: 1 << 50, MaxNs: 1 << 50}
	h.Slots[len(h.Slots)-1] = 1
	d := distribution([]probesHist{h})
	if len(d.Histogram) != 1 || d.Histogram[0].FromUs != 1<<30 || d.Histogram[0].ToUs != nil {
		t.Errorf("got %+v", d.Histogram)
	}
}

func TestRetransmitsMergeCPUs(t *testing.T) {
	got := *retransmits([]probesRetransmits{{Syn: 1, FastRecovery: 2}, {FastRecovery: 3, LossRecovery: 4, Other: 5}})
	want := common.BPFRetransmits{Segments: 15, SYN: 1, FastRecovery: 5, LossRecovery: 4, Other: 5}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestDropReport(t *testing.T) {
	names := map[uint32]string{3: "NO_SOCKET", 6: "SOCKET_RCVBUFF"}
	counts := map[probesDropKey]uint64{
		{Reason: 3, Proto: unix.IPPROTO_TCP, ToServer: 1}: 2,
		{Reason: 6, Proto: unix.IPPROTO_UDP}:              7,
		{Reason: 0x20001, Proto: unix.IPPROTO_UDP}:        1,
	}
	got := *dropReport(counts, []probesDropMisses{{Unattributed: 4}, {Untracked: 5}}, names)
	want := common.BPFDrops{
		Packets: 15, ReasonsKnown: true, UnattributedPackets: 4, UntrackedPackets: 5,
		Reasons: []common.BPFDropReason{
			{Reason: "SOCKET_RCVBUFF", Protocol: "udp", Direction: "from_server", Packets: 7},
			{Reason: "NO_SOCKET", Protocol: "tcp", Direction: "to_server", Packets: 2},
			{Reason: "reason 0x20001", Protocol: "udp", Direction: "from_server", Packets: 1},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}

	// A kernel without reasons must not have 0 read as one.
	old := dropReport(map[probesDropKey]uint64{{Proto: unix.IPPROTO_TCP}: 1}, nil, nil)
	if old.ReasonsKnown || old.Packets != 1 || old.Reasons[0].Reason != "" {
		t.Errorf("got %+v", old)
	}
}

// A packet figure is kept only when the tests' packets passed where its
// collector looks.
func TestWithdrawUnseen(t *testing.T) {
	tcp := probesPortKey{Port: networkOrder(5201), Proto: unix.IPPROTO_TCP}
	tls := probesPortKey{Port: networkOrder(5202), Proto: unix.IPPROTO_TCP}
	udp := probesPortKey{Port: networkOrder(5201), Proto: unix.IPPROTO_UDP}
	all := probesPortSeen{Answered: 1, Queued: 1, Xdp: 1}
	tests := []struct {
		name                   string
		ports                  map[probesPortKey]probesPortSeen
		queued, drops, ingress uint64
		dropped                string
		queueReason, xdpReason string
	}{
		{"followed", map[probesPortKey]probesPortSeen{tcp: all, tls: {}, udp: {Queued: 1}}, 9, 0, 9, "", "", ""},
		{"server never answers", map[probesPortKey]probesPortSeen{tcp: {Queued: 1}}, 2, 0, 0, "", "", ""},
		{"all dropped before the interface", map[probesPortKey]probesPortSeen{udp: {}}, 0, 5, 0, "to_server", "", ""},
		{"replies on another interface", map[probesPortKey]probesPortSeen{tcp: {Answered: 1, Queued: 1}}, 9, 0, 0, "", "", "TCP port 5201 worked, but none of their packets reached eth0"},
		{"one port translated", map[probesPortKey]probesPortSeen{tcp: all, tls: {Answered: 1}}, 9, 1, 9, "to_server", "TCP port 5202 worked", "TCP port 5202 worked"},
		{"both ports translated", map[probesPortKey]probesPortSeen{tls: {Answered: 1}, tcp: {Answered: 1}}, 0, 0, 0, "", "TCP port 5201 and 5202 worked", "TCP port 5201 and 5202 worked"},
		{"nothing seen", map[probesPortKey]probesPortSeen{tcp: {}, udp: {}}, 0, 0, 0, "", "no test packet", "no test packet"},
		{"translated, replies dropped", map[probesPortKey]probesPortSeen{udp: {}}, 0, 3, 0, "from_server", "no test packet", "no test packet"},
	}
	for _, tt := range tests {
		r := common.BPFMetrics{
			Probes: []common.BPFProbe{
				{Name: common.BPFProbeRTT, Attached: true}, {Name: common.BPFProbeQueueDelay, Attached: true},
				{Name: common.BPFProbeDrops, Attached: true}, {Name: common.BPFProbeXDP, Attached: true},
			},
			QueueDelay: &common.BPFQueueDelay{}, Drops: &common.BPFDrops{Packets: tt.drops},
			XDPIngress: &common.BPFXDPIngress{Interface: "eth0", Packets: tt.ingress},
		}
		if tt.drops > 0 {
			r.Drops.Reasons = []common.BPFDropReason{{Direction: tt.dropped, Packets: tt.drops}}
		}
		if tt.queued > 0 {
			r.QueueDelay.Interfaces = []common.BPFInterfaceDelay{{Interface: "eth0", QueuedBuffers: tt.queued}}
		}
		withdrawUnseen(&r, tt.ports)
		kept := []bool{true, r.QueueDelay != nil, r.Drops != nil, r.XDPIngress != nil}
		for i, reason := range []string{"", tt.queueReason, tt.queueReason, tt.xdpReason} {
			p := r.Probes[i]
			if p.Attached != (reason == "") || kept[i] != p.Attached || !strings.Contains(p.Reason, reason) || p.Attached && p.Reason != "" {
				t.Errorf("%s: probe %+v, figure kept %v, want reason %q", tt.name, p, kept[i], reason)
			}
		}
	}

	// The queue delay collector needs three programs, so a kernel can refuse
	// it alone. What the others counted then stands; a zero does not, since
	// nothing shows that the packets could be followed.
	for _, tt := range []struct {
		name           string
		drops, ingress uint64
		xdp            bool
		dropsKept      bool
	}{
		{"replies dropped", 40, 0, false, true},
		{"replies dropped, none at XDP", 40, 0, true, true},
		{"none dropped, but seen at XDP", 0, 9, true, true},
		{"nothing counted", 0, 0, false, false},
		{"nothing counted, XDP included", 0, 0, true, false},
	} {
		const refused = "the verifier refused netsplain_dequeue"
		r := common.BPFMetrics{
			Probes: []common.BPFProbe{{Name: common.BPFProbeQueueDelay, Reason: refused}, {Name: common.BPFProbeDrops, Attached: true}},
			Drops:  &common.BPFDrops{Packets: tt.drops},
		}
		if tt.drops > 0 {
			r.Drops.Reasons = []common.BPFDropReason{{Reason: "SOCKET_RCVBUFF", Protocol: "udp", Direction: "from_server", Packets: tt.drops}}
		}
		if tt.xdp {
			r.Probes = append(r.Probes, common.BPFProbe{Name: common.BPFProbeXDP, Attached: true})
			r.XDPIngress = &common.BPFXDPIngress{Interface: "eth0", Packets: tt.ingress}
		}
		withdrawUnseen(&r, map[probesPortKey]probesPortSeen{udp: {}})
		if (r.Drops != nil) != tt.dropsKept || r.Probes[1].Attached != tt.dropsKept {
			t.Errorf("without queue_delay, %s: drops %+v, probe %+v; want them kept: %v", tt.name, r.Drops, r.Probes[1], tt.dropsKept)
		}
		if !tt.dropsKept && !strings.Contains(r.Probes[1].Reason, "without queue_delay") {
			t.Errorf("without queue_delay, %s: reason %q does not name the missing collector", tt.name, r.Probes[1].Reason)
		}
		if r.Probes[0].Reason != refused {
			t.Errorf("without queue_delay, %s: its own reason became %q", tt.name, r.Probes[0].Reason)
		}
	}

	// A collector that never attached keeps its own reason.
	r := common.BPFMetrics{Probes: []common.BPFProbe{{Name: common.BPFProbeXDP, Reason: "eth0 has LRO on"}}}
	withdrawUnseen(&r, nil)
	if r.Probes[0].Reason != "eth0 has LRO on" {
		t.Errorf("got %+v", r.Probes[0])
	}
}

func TestServerInterfaceLinkLocal(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("no loopback interface: %v", err)
	}
	for _, zone := range []string{"lo", strconv.Itoa(lo.Index)} {
		if got, err := serverInterface(netip.MustParseAddr("fe80::1%" + zone)); err != nil || got.Name != "lo" {
			t.Errorf("zone %s: %+v, %v", zone, got, err)
		}
	}
	for _, server := range []string{"fe80::1", "fe80::1%nsbpf-none", "fe80::1%2147483647"} {
		if got, err := serverInterface(netip.MustParseAddr(server)); err == nil {
			t.Errorf("%s gave %s", server, got.Name)
		}
	}
}

func TestNetworkOrder(t *testing.T) {
	var wire [2]byte
	binary.NativeEndian.PutUint16(wire[:], networkOrder(0x1451))
	if wire != [2]byte{0x14, 0x51} {
		t.Errorf("port bytes %x", wire)
	}
}

func TestEmbeddedPrograms(t *testing.T) {
	spec, err := loadProbes()
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[string]bool{probesProgNetsplainXdp: true}
	for _, p := range tracingProbes {
		for _, name := range p.programs {
			wanted[name] = true
		}
	}
	for name, p := range spec.Programs {
		if !wanted[name] {
			t.Errorf("%s belongs to no collector", name)
		}
		if p.License != "Dual MIT/GPL" {
			t.Errorf("%s: licence %q", name, p.License)
		}
	}
	if len(spec.Programs) != len(wanted) {
		t.Errorf("%d programs, want %d", len(spec.Programs), len(wanted))
	}
}

func TestSetFlows(t *testing.T) {
	tests := []struct {
		server string
		family uint16
		bytes  netip.Addr
	}{
		{"192.0.2.7", unix.AF_INET, netip.MustParseAddr("::ffff:192.0.2.7")},
		{"::ffff:192.0.2.7", unix.AF_INET, netip.MustParseAddr("::ffff:192.0.2.7")},
		{"2001:db8::7", unix.AF_INET6, netip.MustParseAddr("2001:db8::7")},
	}
	for _, tt := range tests {
		spec, err := loadProbes()
		if err != nil {
			t.Fatal(err)
		}
		if err := setFlows(spec, Config{Server: netip.MustParseAddr(tt.server)}); err != nil {
			t.Fatal(err)
		}
		var addr [16]byte
		var family uint16
		if err := errors.Join(spec.Variables[probesVarServerAddr].Get(&addr), spec.Variables[probesVarServerFamily].Get(&family)); err != nil {
			t.Fatal(err)
		}
		if addr != tt.bytes.As16() || family != tt.family {
			t.Errorf("%s: address %x, family %d", tt.server, addr, family)
		}
	}
	for _, server := range []netip.Addr{{}, netip.IPv4Unspecified()} {
		if err := setFlows(&ebpf.CollectionSpec{}, Config{Server: server}); err == nil {
			t.Errorf("%v was accepted: it would match every host", server)
		}
	}
}

func TestTryReportsEachOutcome(t *testing.T) {
	c := &Collector{kernel: kernelState{attached: map[string]*attachedProbe{}}}
	ok := func() (*attachedProbe, error) { return &attachedProbe{}, nil }
	fail := func(err error) func() (*attachedProbe, error) {
		return func() (*attachedProbe, error) { return nil, err }
	}
	c.try("works", nil, ok)
	c.try("blocked", errors.New("no BTF"), ok)
	c.try("refused", nil, fail(fmt.Errorf("attaching: %w", unix.EPERM)))
	c.try("rejected", nil, fail(fmt.Errorf("loading: %w", &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"R1 invalid"}})))
	want := []common.BPFProbe{
		{Name: "works", Attached: true},
		{Name: "blocked", Reason: "no BTF"},
		{Name: "refused", Reason: needsPrivileges},
	}
	if got := c.report.Probes[:3]; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if r := c.report.Probes[3].Reason; r == needsPrivileges || r == "" {
		t.Errorf("a rejected program is reported as %q", r)
	}
	if len(c.kernel.attached) != 1 || commonReason(c.report.Probes) != "" {
		t.Errorf("attached %v, common reason %q", c.kernel.attached, commonReason(c.report.Probes))
	}
}

// Attaching turns LRO off on every device below, but hardware GRO only on
// the interface itself.
func TestLostOffloads(t *testing.T) {
	nic := device{name: "eth0", features: map[string]bool{featureLRO: true, featureHardwareGRO: true, featureGRO: true}}
	groOnly := device{name: "eth1", features: map[string]bool{featureHardwareGRO: true, featureGRO: true}}
	over := func(lowers ...device) device {
		return device{name: "bond0", kind: "bond", features: map[string]bool{featureGRO: true}, lowers: lowers}
	}
	tests := []struct {
		name string
		dev  device
		want []string
	}{
		{"both on the interface", nic, []string{"rx-lro on eth0", "rx-gro-hw on eth0"}},
		{"hardware GRO below", over(groOnly), nil},
		{"LRO below", over(groOnly, nic), []string{"rx-lro on eth0"}},
		{"LRO two below", device{name: "vlan5", kind: "vlan", lowers: []device{over(nic)}}, []string{"rx-lro on eth0"}},
		{"nothing on", over(device{name: "eth2"}), nil},
	}
	for _, tt := range tests {
		if got := tt.dev.lostOffloads(); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestLinkKind(t *testing.T) {
	attr := func(typ uint16, value string) []byte {
		b := binary.NativeEndian.AppendUint16(nil, uint16(unix.SizeofRtAttr+len(value)))
		b = append(binary.NativeEndian.AppendUint16(b, typ), value...)
		return append(b, make([]byte, (4-len(b)%4)%4)...)
	}
	kind := attr(unix.IFLA_INFO_KIND, "vlan\x00")
	tests := []struct {
		name string
		info []byte
		want string
	}{
		{"first", kind, "vlan"},
		{"after another", append(attr(unix.IFLA_INFO_DATA, "12345"), kind...), "vlan"},
		{"none", attr(unix.IFLA_INFO_DATA, "12345"), ""},
		{"truncated", kind[:6], ""},
		{"zero length", make([]byte, 8), ""},
		{"unpadded end", attr(unix.IFLA_INFO_DATA, "12345")[:9], ""},
		{"empty", nil, ""},
	}
	for _, tt := range tests {
		if got := linkKind(tt.info); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestReadLoopback(t *testing.T) {
	d, err := readDevice("lo")
	if err != nil {
		t.Skipf("the loopback interface cannot be read here: %v", err)
	}
	if lost := d.lostOffloads(); len(lost) != 0 || d.kind != "" || len(d.lowers) != 0 {
		t.Errorf("loopback reads as %+v, losing %v", d, lost)
	}
	if typ, err := interfaceLinkType("lo"); err != nil || typ != unix.ARPHRD_LOOPBACK {
		t.Errorf("loopback link type %d, %v", typ, err)
	}
	if _, err := interfaceLinkType("a-name-too-long-for-it"); err == nil {
		t.Error("an overlong interface name was accepted")
	}
	if _, err := readDevice("nsbpf-none"); err == nil {
		t.Error("a missing interface was read")
	}
}

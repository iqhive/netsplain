package bpfmetrics

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

// The kernel tests run when NETSPLAIN_REQUIRE_BPF is set. They need root,
// iproute2, ethtool, nft and the veth, dummy, netem, bonding, macvlan,
// ipvlan, 8021q and nft_nat modules, and work in network namespaces of their own:
//
//	nsbpf-client  c0 10.99.0.1  ->  nsbpf-server  s0 10.99.0.2, 10.99.0.3
//	nsbpf-other   c0 10.99.0.1  ->  nsbpf-far     s0 10.99.0.2, 10.99.0.3
//
// The second pair has the first's addresses and ports, so only the
// namespace tells its traffic apart. The test runs itself again inside
// those namespaces; roleEnv says as what.
const (
	requireEnv = "NETSPLAIN_REQUIRE_BPF"
	roleEnv    = "NETSPLAIN_BPF_TEST_ROLE"

	testPort      = 5201
	unrelatedPort = 5999
	serverV4      = "10.99.0.2"
	serverOther   = "10.99.0.3"
	serverV6      = "fd99::2"

	floodDatagrams = 500
)

func TestKernelCollectors(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "server":
		serve(t)
		return
	case "collect":
		collectUntilKilled(t)
		return
	case "unprivileged":
		checkUnprivileged(t)
		return
	case "unrelated-client":
		upload(t, serverV4, testPort, 1<<20)
		sendUDP(t, serverV4, testPort)
		return
	case "client":
		clientTests(t)
		return
	}
	if os.Getenv(requireEnv) == "" {
		t.Skipf("set %s to run it as root", requireEnv)
	}
	for _, pair := range [][2]string{{"nsbpf-client", "nsbpf-server"}, {"nsbpf-other", "nsbpf-far"}} {
		client, server := pair[0], pair[1]
		for _, ns := range pair {
			run(t, "ip", "netns", "add", ns)
			t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
			run(t, "ip", "-n", ns, "link", "set", "lo", "up")
		}
		run(t, "ip", "-n", client, "link", "add", "c0", "type", "veth", "peer", "name", "s0", "netns", server)
		run(t, "ip", "-n", client, "addr", "add", "10.99.0.1/24", "dev", "c0")
		run(t, "ip", "-n", client, "addr", "add", "fd99::1/64", "dev", "c0", "nodad")
		run(t, "ip", "-n", server, "addr", "add", serverV4+"/24", "dev", "s0")
		run(t, "ip", "-n", server, "addr", "add", serverOther+"/24", "dev", "s0")
		run(t, "ip", "-n", server, "addr", "add", serverV6+"/64", "dev", "s0", "nodad")
		run(t, "ip", "-n", client, "link", "set", "c0", "up")
		run(t, "ip", "-n", server, "link", "set", "s0", "up")

		cmd := inNamespace(server, "server")
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		awaitLine(t, out, "ready")
	}
	cmd := inNamespace("nsbpf-client", "client")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the tests inside the client namespace failed: %v", err)
	}
}

func clientTests(t *testing.T) {
	t.Run("upload with loss and delay", testLossyUpload)
	t.Run("retransmissions after a stall, IPv6", testStalledUpload)
	t.Run("unanswered SYN", testUnansweredSYN)
	t.Run("download and receive buffer drops", testDownload)
	t.Run("buffers segmented in software", testSegmentedInSoftware)
	t.Run("unrelated traffic", testUnrelated)
	t.Run("loopback", testLoopback)
	t.Run("link-local server", testLinkLocal)
	t.Run("translated server address", testTranslated)
	t.Run("existing XDP program", testExistingXDP)
	t.Run("interface with LRO", testLROLeftOn)
	t.Run("LRO in another namespace", testLROInOtherNamespace)
	t.Run("/sys of another namespace", testOtherSysfs)
	t.Run("killed process", testKilled)
	t.Run("without privileges", testUnprivileged)
	t.Run("XDP and GRO", testXDPAndGRO)
}

// Every metric of one lossy, delayed upload against what TCP_INFO, the
// queue discipline and the interface counted.
func testLossyUpload(t *testing.T) {
	netem(t, "delay", "20ms", "loss", "2%", "limit", "10000")
	// One segment per buffer, so that the queue discipline's dropped
	// buffers are packets.
	run(t, "ip", "link", "set", "c0", "gso_max_segs", "1")
	defer run(t, "ip", "link", "set", "c0", "gso_max_segs", "65535")

	c := startAll(t, serverV4)
	before := qdiscDropped(t)
	tcp := upload(t, serverV4, testPort, 6<<20)
	awaitEmptyQueue(t)
	dropped := qdiscDropped(t) - before
	m := stop(t, c)

	checkRetransmits(t, m, tcp)
	if m.Retransmits.FastRecovery == 0 {
		t.Error("2% loss gave no fast recovery retransmissions")
	}
	checkRTT(t, m, tcp, 20*time.Millisecond)

	q := queueOn(t, m, "c0")
	if q.Delay.Samples == 0 || *q.Delay.MinUs < 19_900 || *q.Delay.MeanUs > 40_000 {
		t.Errorf("queueing delay %s, want about the queue's 20 ms", describe(q.Delay))
	}
	// The queue also carries, and may drop, an ARP or neighbour packet.
	got := packetsDropped(m, "tcp", "to_server")
	if got > dropped || got+2 < dropped || got == 0 {
		t.Errorf("%d packets dropped, want the queue's own count %d", got, dropped)
	}
	if untimed := q.QueuedBuffers - q.Delay.Samples; untimed != got {
		t.Errorf("%d buffers queued but not timed, want the %d dropped", untimed, got)
	}
	if m.Drops.ReasonsKnown && reasonCount(m, "QDISC_DROP") != got {
		t.Errorf("drop reasons %+v, want only QDISC_DROP", m.Drops.Reasons)
	}
	t.Logf("kernel %s: RTT %s, retransmits %+v (TCP_INFO %d), queue %s, dropped %d: %+v",
		m.Kernel, describe(*m.TCPSmoothedRTT), *m.Retransmits, tcp.retransmitted, describe(q.Delay), dropped, m.Drops.Reasons)
}

// A path that loses everything for a while makes the sender time out; this
// one also keeps TCP's multi-segment buffers.
func testStalledUpload(t *testing.T) {
	netem(t, "delay", "5ms", "limit", "10000")
	c := startAll(t, serverV6)
	stall := time.AfterFunc(300*time.Millisecond, func() {
		_ = exec.Command("tc", "qdisc", "change", "dev", "c0", "root", "netem", "delay", "5ms", "loss", "100%", "limit", "10000").Run()
		time.Sleep(time.Second)
		_ = exec.Command("tc", "qdisc", "change", "dev", "c0", "root", "netem", "delay", "5ms", "loss", "0%", "limit", "10000").Run()
	})
	defer stall.Stop()
	tcp := uploadFor(t, serverV6, testPort, 2500*time.Millisecond)
	m := stop(t, c)
	checkRetransmits(t, m, tcp)
	if m.Retransmits.LossRecovery == 0 {
		t.Errorf("a 1 s outage gave no loss recovery retransmissions: %+v", *m.Retransmits)
	}
	checkRTT(t, m, tcp, 5*time.Millisecond)
	t.Logf("RTT %s, retransmits %+v (TCP_INFO %d)", describe(*m.TCPSmoothedRTT), *m.Retransmits, tcp.retransmitted)
}

func testUnansweredSYN(t *testing.T) {
	netem(t, "loss", "100%")
	c := startAll(t, serverV4)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	to := &unix.SockaddrInet4{Port: testPort, Addr: netip.MustParseAddr(serverV4).As4()}
	if err := unix.Connect(fd, to); err != unix.EINPROGRESS {
		t.Fatalf("connect: %v", err)
	}
	var info *unix.TCPInfo
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if info, err = unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO); err != nil {
			t.Fatal(err)
		}
		if info.Total_retrans > 1 {
			break
		}
	}
	m := stop(t, c)
	if m.Retransmits.SYN < 2 || m.Retransmits.SYN != uint64(info.Total_retrans) || m.Retransmits.Segments != m.Retransmits.SYN {
		t.Errorf("retransmits %+v, want the socket's %d SYNs", *m.Retransmits, info.Total_retrans)
	}
	if m.TCPSmoothedRTT.Samples != 0 || m.TCPSmoothedRTT.MinUs != nil {
		t.Errorf("RTT %+v for a connection that never opened", *m.TCPSmoothedRTT)
	}
}

func testDownload(t *testing.T) {
	ping(t)
	c := startAll(t, serverV4)
	packets, size := counter(t, "rx_packets"), counter(t, "rx_bytes")
	download(t, serverV4, testPort, 16<<20)
	errorsBefore := udpReceiveErrors(t)
	floodSmallBuffer(t)
	errors := udpReceiveErrors(t) - errorsBefore
	packets, size = counter(t, "rx_packets")-packets, counter(t, "rx_bytes")-size
	// The datagrams that fit are freed with the socket after an RCU grace
	// period, which can come after a quick stop.
	awaitDropped(t, c, "udp", "from_server", floodDatagrams)
	m := stop(t, c)

	// The interface also counts the odd ARP or neighbour packet.
	x := m.XDPIngress
	if x.Interface != "c0" || x.Packets > packets || x.Packets+5 < packets || x.Bytes > size || x.Bytes+500 < size {
		t.Errorf("XDP counted %d packets, %d bytes; the interface %d packets, %d bytes", x.Packets, x.Bytes, packets, size)
	}
	if errors == 0 || m.Drops.ReasonsKnown && reasonCount(m, "SOCKET_RCVBUFF") != errors {
		t.Errorf("drop reasons %+v, want the %d receive buffer errors UDP counted", m.Drops.Reasons, errors)
	}
	// Closing the socket discarded the datagrams that did fit. TCP may
	// have dropped duplicates of the download, so only UDP is exact.
	if got := packetsDropped(m, "udp", "from_server"); got != floodDatagrams {
		t.Errorf("%d packets dropped, want all %d datagrams: %+v", got, floodDatagrams, *m.Drops)
	}
	t.Logf("XDP %+v (interface %d packets, %d bytes), drops %+v", *x, packets, size, m.Drops.Reasons)
}

// A buffer the kernel segments in software is freed unseen, and one of its
// segments, or of a later buffer's, can get its address. So can one after
// plain datagrams the queue dropped. None may be timed from the old entry.
func testSegmentedInSoftware(t *testing.T) {
	const buffers, datagrams = 60, 200
	ping(t)
	c := startAll(t, serverV4)
	sendSegmented(t, buffers)
	q := queueOn(t, stop(t, c), "c0")
	if q.QueuedBuffers != buffers || q.Delay.Samples != buffers {
		t.Errorf("segmented by the interface: %d queued, %s, want all %d timed", q.QueuedBuffers, describe(q.Delay), buffers)
	}

	run(t, "ethtool", "-K", "c0", "tx-udp-segmentation", "off")
	defer run(t, "ethtool", "-K", "c0", "tx-udp-segmentation", "on")
	run(t, "tc", "qdisc", "add", "dev", "c0", "root", "netem", "loss", "100%")
	c = startAll(t, serverV4)
	sendUDP(t, serverV4, testPort)
	run(t, "tc", "qdisc", "del", "dev", "c0", "root")
	sendSegmented(t, buffers)
	q = queueOn(t, stop(t, c), "c0")
	if q.QueuedBuffers != buffers+datagrams || q.Delay.Samples != 0 {
		t.Errorf("segmented in software: %d queued, %s, want %d and none timed", q.QueuedBuffers, describe(q.Delay), buffers+datagrams)
	}
}

// Traffic that shares all but one of port, address and namespace with the
// test's, on a path that drops and delays it, leaves every metric at zero,
// and the packet figures are then withdrawn for want of any test packet.
// Drops in the namespace with the same addresses may show as unattributed:
// that count is for packets that could be either's.
func testUnrelated(t *testing.T) {
	netem(t, "delay", "5ms", "loss", "5%")
	c := startAll(t, serverV4)
	upload(t, serverV4, unrelatedPort, 1<<20)
	upload(t, serverOther, testPort, 1<<20)
	upload(t, serverV6, testPort, 1<<20)
	sendUDP(t, serverV4, unrelatedPort)
	if out, err := inNamespace("nsbpf-other", "unrelated-client").CombinedOutput(); err != nil {
		t.Fatalf("the other namespace's client: %v\n%s", err, out)
	}
	m := c.Stop()
	requireDetached(t)
	requireWithdrawn(t, m, sawNothing, sawNothing)
	if m.TCPSmoothedRTT.Samples != 0 || m.Retransmits.Segments != 0 {
		out, _ := json.Marshal(m)
		t.Errorf("unrelated traffic was counted: %s", out)
	}
}

// Both links carry fe80::/64 and the route lookup picks c0, so only the
// zone says that the server is on z1.
func testLinkLocal(t *testing.T) {
	run(t, "ip", "link", "add", "z1", "type", "veth", "peer", "name", "z1p", "netns", "nsbpf-server")
	defer run(t, "ip", "link", "del", "z1")
	run(t, "ip", "addr", "add", "fe80::aa1/64", "dev", "z1", "nodad")
	run(t, "ip", "-n", "nsbpf-server", "addr", "add", "fe80::aa2/64", "dev", "z1p", "nodad")
	run(t, "ip", "link", "set", "z1", "up")
	run(t, "ip", "-n", "nsbpf-server", "link", "set", "z1p", "up")
	if out := run(t, "ip", "-6", "route", "get", "fe80::aa2"); !strings.Contains(out, "dev c0") {
		t.Fatalf("the route lookup does not pick the wrong link: %s", out)
	}
	z1, err := net.InterfaceByName("z1")
	if err != nil {
		t.Fatal(err)
	}
	for _, zone := range []string{"z1", strconv.Itoa(z1.Index)} {
		server := "fe80::aa2%" + zone
		c := startAll(t, server)
		download(t, server, testPort, 4<<20)
		m := stop(t, c)
		if x := m.XDPIngress; x.Interface != "z1" || x.Bytes < 4<<20 {
			t.Errorf("%s: XDP %+v, want the 4 MiB download on z1", server, *x)
		}
		queueOn(t, m, "z1")
	}
	requireNoXDP(t, "fe80::aa2", "does not name its interface")
	requireNoXDP(t, "fe80::aa2%none", "finding the interface none of the server's address")

	// The kernel sends packets for this host's own address over loopback,
	// whatever the zone says.
	own := "fe80::aa1%z1"
	l, err := net.Listen("tcp", net.JoinHostPort(own, strconv.Itoa(testPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go acceptTCP(l)
	c := startAll(t, own)
	upload(t, own, testPort, 1<<20)
	m := c.Stop()
	xdp := m.Probes[len(m.Probes)-1]
	if xdp.Attached || !strings.Contains(xdp.Reason, "none of their packets reached z1") || m.XDPIngress != nil {
		t.Errorf("probe %+v, XDP %+v, want no count on z1", xdp, m.XDPIngress)
	}
	if queueOn(t, m, "lo").QueuedBuffers == 0 || m.Drops == nil {
		t.Errorf("the packets over loopback were not followed: %+v", m)
	}
}

// When this host translates the server's address, as kube-proxy does for a
// service, the wire carries another one. The packet figures would be zero
// for a run that moved data, so they are withdrawn. The sockets keep the
// original address.
func testTranslated(t *testing.T) {
	const service = "10.200.0.1"
	run(t, "ip", "link", "add", "up0", "type", "dummy")
	defer run(t, "ip", "link", "del", "up0")
	run(t, "ip", "addr", "add", "10.94.0.1/24", "dev", "up0")
	run(t, "ip", "link", "set", "up0", "up")
	run(t, "ip", "route", "add", service+"/32", "dev", "up0")
	run(t, "nft", "add", "table", "ip", "nsbpf")
	defer run(t, "nft", "delete", "table", "ip", "nsbpf")
	run(t, "nft", "add chain ip nsbpf out { type nat hook output priority -100; }")
	run(t, "nft", "add chain ip nsbpf post { type nat hook postrouting priority 100; }")
	run(t, "nft", "add rule ip nsbpf post ip daddr "+serverV4+" masquerade")
	run(t, "nft", "add rule ip nsbpf out ip daddr "+service+" tcp dport 5201 dnat to "+serverV4)

	const unsent = "connections to TCP port 5201 worked, but none of their packets left"
	const unreceived = "connections to TCP port 5201 worked, but none of their packets reached up0"

	c := startAll(t, service)
	download(t, service, testPort, 4<<20)
	m := c.Stop()
	requireWithdrawn(t, m, unsent, unreceived)
	if m.TCPSmoothedRTT.Samples == 0 {
		t.Error("the socket's RTT was not collected")
	}

	// A service translates one port at a time, so the other protocol's
	// packets can still show.
	c = startAll(t, service)
	download(t, service, testPort, 4<<20)
	sendUDP(t, service, testPort)
	requireWithdrawn(t, c.Stop(), unsent, unreceived)

	// UDP has no socket collector to tell that packets went missing. The
	// server's answers are dropped here, under the original address again.
	run(t, "nft", "add rule ip nsbpf out ip daddr "+service+" udp dport 5201 dnat to "+serverV4)
	c = startAll(t, service)
	sendUDP(t, service, testPort)
	requireWithdrawn(t, c.Stop(), sawNothing, sawNothing)
}

const sawNothing = "no test packet to the server's address was seen"

// requireWithdrawn checks that the packet collectors give these reasons in
// place of figures, and that the socket ones still report.
func requireWithdrawn(t *testing.T, m common.BPFMetrics, unsent, unreceived string) {
	t.Helper()
	want := map[string]string{common.BPFProbeQueueDelay: unsent, common.BPFProbeDrops: unsent, common.BPFProbeXDP: unreceived}
	for _, p := range m.Probes {
		reason, withdrawn := want[p.Name]
		if p.Attached == withdrawn || !strings.Contains(p.Reason, reason) {
			t.Errorf("probe %+v, want reason %q", p, reason)
		}
	}
	if m.QueueDelay != nil || m.Drops != nil || m.XDPIngress != nil || m.TCPSmoothedRTT == nil || m.Retransmits == nil {
		out, _ := json.Marshal(m)
		t.Errorf("want the socket figures only: %s", out)
	}
}

// With the server on the same host, only the client's sockets count.
func testLoopback(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go acceptTCP(l)
	port := l.Addr().(*net.TCPAddr).Port
	c := Start(Config{XDP: true, Server: netip.MustParseAddr("127.0.0.1"), TCPPorts: []uint16{uint16(port)}})
	requireAttached(t, c)
	tcp := upload(t, "127.0.0.1", port, 32<<20)
	m := stop(t, c)
	checkRetransmits(t, m, tcp)
	if m.TCPSmoothedRTT.Samples == 0 || queueOn(t, m, "lo").Delay.Samples == 0 || m.XDPIngress.Packets == 0 || m.XDPIngress.Interface != "lo" {
		out, _ := json.Marshal(m)
		t.Errorf("a loopback run left metrics empty: %s", out)
	}
	if m.XDPIngress.GROBypassed {
		t.Error("the report says GRO was bypassed on loopback, which never uses it")
	}
}

func testExistingXDP(t *testing.T) {
	prog, err := ebpf.NewProgram(passAll("someone_elses"))
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	iface, err := net.InterfaceByName("c0")
	if err != nil {
		t.Fatal(err)
	}
	for mode, flags := range map[string]link.XDPAttachFlags{"generic": link.XDPGenericMode, "native": link.XDPDriverMode} {
		l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: iface.Index, Flags: flags})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		want := fmt.Sprintf("prog/xdp id %d ", id)
		if out := run(t, "ip", "-d", "link", "show", "dev", "c0"); !strings.Contains(out, want) {
			t.Fatalf("%s: the test's own XDP program is not listed: %s", mode, out)
		}
		c := Start(Config{XDP: true, Server: netip.MustParseAddr(serverV4), TCPPorts: []uint16{testPort}})
		upload(t, serverV4, testPort, 1<<20)
		m := c.Stop()
		for _, p := range m.Probes {
			wantReason := ""
			if p.Name == common.BPFProbeXDP {
				wantReason = "c0 already has an XDP program, which was left alone"
			}
			if p.Attached != (wantReason == "") || p.Reason != wantReason {
				t.Errorf("%s: probe %+v, want reason %q", mode, p, wantReason)
			}
		}
		if m.XDPIngress != nil || m.TCPSmoothedRTT == nil || m.TCPSmoothedRTT.Samples == 0 {
			t.Errorf("%s: want every metric but XDP, got %+v", mode, m)
		}
		if out := run(t, "ip", "-d", "link", "show", "dev", "c0"); !strings.Contains(out, want) {
			t.Errorf("%s: the existing XDP program is gone: %s", mode, out)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Attaching generic XDP turns LRO off for good, so an interface that has it
// on, itself or underneath, gets no XDP count and keeps its setting.
func testLROLeftOn(t *testing.T) {
	run(t, "ip", "link", "add", "bond0", "type", "bond")
	defer run(t, "ip", "link", "del", "bond0")
	run(t, "ip", "link", "add", "link", "bond0", "name", "upper0", "type", "macvlan")
	run(t, "ip", "addr", "add", "10.98.0.1/24", "dev", "bond0")
	run(t, "ip", "addr", "add", "10.97.0.1/24", "dev", "upper0")
	run(t, "ip", "link", "set", "bond0", "up")
	run(t, "ip", "link", "set", "upper0", "up")
	lroOn := func() bool {
		return strings.Contains(run(t, "ethtool", "-k", "bond0"), "large-receive-offload: on")
	}
	if !lroOn() {
		t.Skip("a new bond has no LRO on this kernel (Azure's has none), so there is nothing to leave alone")
	}
	for _, server := range []string{"10.98.0.2", "10.97.0.2"} {
		c := Start(Config{XDP: true, Server: netip.MustParseAddr(server), TCPPorts: []uint16{testPort}})
		m := c.Stop()
		xdp := m.Probes[len(m.Probes)-1]
		if want := "rx-lro on bond0 and leave it off"; xdp.Attached || !strings.HasSuffix(xdp.Reason, want) {
			t.Errorf("%s: probe %+v, want reason %q", server, xdp, want)
		}
		if !m.Available || m.XDPIngress != nil || !lroOn() {
			t.Errorf("%s: available %v, XDP %+v, LRO still on %v", server, m.Available, m.XDPIngress, lroOn())
		}
	}

	// The reason for it: the kernel does this to a plain attach.
	prog, err := ebpf.NewProgram(passAll("lro_check"))
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	iface, err := net.InterfaceByName("bond0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: iface.Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if lroOn() {
		t.Error("LRO survived a generic XDP program: this kernel no longer needs the check")
	}
}

// The kernel follows an ipvlan to its lower device in another namespace,
// which /sys does not list.
func testLROInOtherNamespace(t *testing.T) {
	const other = "nsbpf-server"
	run(t, "ip", "-n", other, "link", "add", "bond1", "type", "bond")
	defer run(t, "ip", "-n", other, "link", "del", "bond1")
	run(t, "ip", "-n", other, "link", "set", "bond1", "up")
	run(t, "ip", "-n", other, "link", "add", "link", "bond1", "name", "ipv0", "type", "ipvlan")
	run(t, "ip", "-n", other, "link", "set", "ipv0", "netns", "nsbpf-client")
	run(t, "ip", "addr", "add", "10.95.0.1/24", "dev", "ipv0")
	run(t, "ip", "link", "set", "ipv0", "up")
	lroOn := func() bool {
		return strings.Contains(run(t, "ip", "netns", "exec", other, "ethtool", "-k", "bond1"), "large-receive-offload: on")
	}
	if !lroOn() {
		t.Skip("a new bond has no LRO on this kernel (Azure's has none), so there is nothing to leave alone")
	}
	requireNoXDP(t, "10.95.0.2", "ipv0 is linked to another network namespace")
	if !lroOn() {
		t.Error("LRO is off in the other namespace")
	}
}

// After "nsenter --net" /sys still shows the namespace it was mounted in,
// so it cannot say what is under an interface.
func testOtherSysfs(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	server, err := os.Open("/run/netns/nsbpf-server")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := unix.Setns(int(server.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Setns(int(own.Fd()), unix.CLONE_NEWNET); err != nil {
			panic(err) // every later test would run in the wrong namespace
		}
	}()
	requireNoXDP(t, "10.99.0.1", "/sys does not show s0 of this network namespace")
}

// requireNoXDP checks that only the XDP count is refused, with reason.
func requireNoXDP(t *testing.T, server, reason string) {
	t.Helper()
	c := Start(Config{XDP: true, Server: netip.MustParseAddr(server), TCPPorts: []uint16{testPort}})
	for _, p := range c.report.Probes {
		isXDP := p.Name == common.BPFProbeXDP
		if p.Attached == isXDP || isXDP && !strings.Contains(p.Reason, reason) {
			t.Errorf("probe %+v, want only XDP refused, with %q", p, reason)
		}
	}
	if m := c.Stop(); m.XDPIngress != nil {
		t.Errorf("XDP count %+v without the program", *m.XDPIngress)
	}
}

func passAll(name string) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name: name, Type: ebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()}, // XDP_PASS
	}
}

// A process that dies without stopping the collector leaves nothing
// attached.
func testKilled(t *testing.T) {
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestKernelCollectors$")
	cmd.Env = append(os.Environ(), roleEnv+"=collect")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	awaitLine(t, out, "ready")
	if n := len(ownPrograms(t)); n != 7 {
		t.Errorf("%d programs loaded while collecting, want 7", n)
	}
	if !strings.Contains(run(t, "ip", "link", "show", "dev", "c0"), "xdp") {
		t.Error("no XDP program on c0 while collecting")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	requireDetached(t)
}

func collectUntilKilled(t *testing.T) {
	c := Start(Config{XDP: true, Server: netip.MustParseAddr(serverV4), TCPPorts: []uint16{testPort}})
	requireAttached(t, c)
	fmt.Println("ready")
	time.Sleep(5 * time.Minute)
	runtime.KeepAlive(c) // a collected Collector closes its links
}

func testUnprivileged(t *testing.T) {
	// The test binary may be where only root can read it.
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "nsbpf")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bpfmetrics.test")
	if err := os.WriteFile(bin, self, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run=^TestKernelCollectors$", "-test.v")
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), roleEnv+"=unprivileged")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func checkUnprivileged(t *testing.T) {
	c := Start(Config{XDP: true, Server: netip.MustParseAddr(serverV4), TCPPorts: []uint16{testPort}})
	if c.Unavailable() != needsPrivileges {
		t.Errorf("unavailable reason %q, want %q", c.Unavailable(), needsPrivileges)
	}
	m := c.Stop()
	if m.Available || m.TCPSmoothedRTT != nil || m.Retransmits != nil || m.QueueDelay != nil || m.Drops != nil || m.XDPIngress != nil {
		t.Errorf("metrics without privileges: %+v", m)
	}
}

// GRO merges a download's packets before they reach IP, but not on an
// interface with a generic XDP program. The report has to say so where that
// happens, and only there: a VLAN's packets are merged on the interface
// under it. The merged buffers must not count as drops when they are freed.
func testXDPAndGRO(t *testing.T) {
	// A veth pair merges nothing until its receiver has GRO on and its
	// sender splits segments itself, as a wire would carry them.
	run(t, "ethtool", "-K", "c0", "gro", "on")
	run(t, "ip", "netns", "exec", "nsbpf-server", "ethtool", "-K", "s0", "tso", "off")
	const vlanServer = "10.96.0.2"
	run(t, "ip", "link", "add", "link", "c0", "name", "v10", "type", "vlan", "id", "10")
	defer run(t, "ip", "link", "del", "v10")
	run(t, "ip", "addr", "add", "10.96.0.1/24", "dev", "v10")
	run(t, "ip", "link", "set", "v10", "up")
	run(t, "ip", "-n", "nsbpf-server", "link", "add", "link", "s0", "name", "v10", "type", "vlan", "id", "10")
	defer run(t, "ip", "-n", "nsbpf-server", "link", "del", "v10")
	run(t, "ip", "-n", "nsbpf-server", "addr", "add", vlanServer+"/24", "dev", "v10")
	run(t, "ip", "-n", "nsbpf-server", "link", "set", "v10", "up")
	if !strings.Contains(run(t, "ethtool", "-k", "v10"), "generic-receive-offload: on") {
		t.Fatal("the VLAN has GRO off, so the report's claim about it is not tested")
	}
	ping(t)

	for _, tt := range []struct {
		iface, server string
		bypassed      bool
	}{{"c0", serverV4, true}, {"v10", vlanServer, false}} {
		received := func() uint64 {
			before := ipReceived(t)
			download(t, tt.server, testPort, 16<<20)
			return ipReceived(t) - before
		}
		plain := received()
		// Without XDP in the Config the XDP program is never loaded.
		c := Start(Config{Label: "test", Server: netip.MustParseAddr(tt.server), TCPPorts: []uint16{testPort}, UDPPorts: []uint16{testPort}})
		requireAttached(t, c)
		tracing := received()
		without := c.Stop()
		drops := without.Drops
		if without.XDPIngress != nil || slices.ContainsFunc(without.Probes, func(p common.BPFProbe) bool { return p.Name == common.BPFProbeXDP }) {
			t.Errorf("%s: an XDP count or probe without XDP asked for: %+v", tt.iface, without.Probes)
		}
		c = startAll(t, tt.server)
		xdp := received()
		m := c.Stop()
		t.Logf("%s: packets that reached IP: %d without collectors, %d with the tracepoint collectors, %d with XDP too; drops without XDP %+v",
			tt.iface, plain, tracing, xdp, *drops)
		if m.XDPIngress.Interface != tt.iface || m.XDPIngress.GROBypassed != tt.bypassed {
			t.Errorf("%s: XDP report %+v, want GRO bypassed %v", tt.iface, *m.XDPIngress, tt.bypassed)
		}
		if tt.bypassed != (xdp >= 2*tracing) {
			t.Errorf("%s: %d packets with XDP, %d without, want GRO bypassed %v", tt.iface, xdp, tracing, tt.bypassed)
		}
		// TCP may throw away the odd duplicate, with a reason of its own.
		got := drops.Packets
		if drops.ReasonsKnown {
			got = reasonCount(common.BPFMetrics{Drops: drops}, "NOT_SPECIFIED")
		}
		if got != 0 {
			t.Errorf("%s: a complete download shows %d packets dropped: %+v", tt.iface, got, drops.Reasons)
		}
	}
}

// Helpers.

func startAll(t *testing.T, server string) *Collector {
	t.Helper()
	c := Start(Config{XDP: true, Label: "test", Server: netip.MustParseAddr(server), TCPPorts: []uint16{testPort}, UDPPorts: []uint16{testPort}})
	requireAttached(t, c)
	return c
}

func requireAttached(t *testing.T, c *Collector) {
	t.Helper()
	if reason := c.Unavailable(); reason != "" {
		t.Fatalf("unavailable: %s", reason)
	}
	for _, p := range c.report.Probes {
		if !p.Attached {
			t.Fatalf("%s did not attach: %s", p.Name, p.Reason)
		}
	}
	want := len(tracingProbes)
	if c.kernel.attached[common.BPFProbeXDP] != nil {
		want++
	}
	if len(c.report.Probes) != want {
		t.Fatalf("%d probes, want %d", len(c.report.Probes), want)
	}
}

// stop ends the collection and checks that nothing of it stays behind.
func stop(t *testing.T, c *Collector) common.BPFMetrics {
	t.Helper()
	m := c.Stop()
	requireDetached(t)
	if m.TCPSmoothedRTT == nil || m.Retransmits == nil || m.QueueDelay == nil || m.Drops == nil || m.XDPIngress == nil {
		t.Fatalf("an attached collector reported nothing: %+v", m)
	}
	for _, p := range m.Probes {
		if p.SkippedEvents > 0 {
			t.Logf("%s: kernel skipped %d events", p.Name, p.SkippedEvents)
		}
	}
	return m
}

func requireDetached(t *testing.T) {
	t.Helper()
	// The kernel frees a program a little after its last reference goes.
	deadline := time.Now().Add(10 * time.Second)
	for {
		left := ownPrograms(t)
		if len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still loaded: %v", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out := run(t, "ip", "link", "show"); strings.Contains(out, "xdp") {
		t.Fatalf("an XDP program is still attached: %s", out)
	}
}

// ownPrograms names the collector's programs loaded anywhere on the host.
// An attached program is always loaded.
func ownPrograms(t *testing.T) []string {
	t.Helper()
	var names []string
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			return names
		}
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		info, err := p.Info()
		p.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(info.Name, "netsplain_") {
			names = append(names, info.Name)
		}
	}
}

func checkRetransmits(t *testing.T, m common.BPFMetrics, tcp tcpReading) {
	t.Helper()
	if m.Retransmits.Segments != tcp.retransmitted {
		t.Errorf("%+v retransmitted, TCP_INFO says %d segments", *m.Retransmits, tcp.retransmitted)
	}
}

// checkRTT compares the distribution with the estimates read from the
// socket during the transfer.
func checkRTT(t *testing.T, m common.BPFMetrics, tcp tcpReading, floor time.Duration) {
	t.Helper()
	d := m.TCPSmoothedRTT
	if d.Samples == 0 || len(tcp.rtts) == 0 {
		t.Fatalf("%d samples, %d TCP_INFO readings", d.Samples, len(tcp.rtts))
	}
	for _, rtt := range tcp.rtts {
		if us := float64(rtt.Microseconds()); us < *d.MinUs-1 || us > *d.MaxUs+1 {
			t.Errorf("TCP_INFO read an RTT of %v, outside %s", rtt, describe(*d))
		}
	}
	if *d.MinUs < float64(floor.Microseconds()) {
		t.Errorf("RTT %s is below the path's %v", describe(*d), floor)
	}
	var n uint64
	for _, b := range d.Histogram {
		n += b.Count
	}
	if n != d.Samples {
		t.Errorf("the histogram holds %d of %d samples", n, d.Samples)
	}
}

func queueOn(t *testing.T, m common.BPFMetrics, name string) common.BPFInterfaceDelay {
	t.Helper()
	if len(m.QueueDelay.Interfaces) != 1 || m.QueueDelay.Interfaces[0].Interface != name {
		t.Fatalf("queueing delay on %+v, want %s only", m.QueueDelay.Interfaces, name)
	}
	return m.QueueDelay.Interfaces[0]
}

// awaitDropped waits up to 5 seconds for the collector to count want drops
// of protocol in direction, reading its maps while it runs.
func awaitDropped(t *testing.T, c *Collector, protocol, direction string, want uint64) {
	t.Helper()
	maps := c.kernel.maps.Maps
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		d, err := c.drops(maps[probesMapDrops], maps[probesMapDropMiss])
		if err != nil {
			t.Fatal(err)
		}
		if packetsDropped(common.BPFMetrics{Drops: d}, protocol, direction) >= want {
			return
		}
	}
}

func packetsDropped(m common.BPFMetrics, protocol, direction string) uint64 {
	var n uint64
	for _, r := range m.Drops.Reasons {
		if r.Protocol == protocol && r.Direction == direction {
			n += r.Packets
		}
	}
	return n
}

func reasonCount(m common.BPFMetrics, reason string) uint64 {
	var n uint64
	for _, r := range m.Drops.Reasons {
		if r.Reason == reason {
			n += r.Packets
		}
	}
	return n
}

func describe(d common.BPFDistribution) string {
	if d.Samples == 0 {
		return "no samples"
	}
	return fmt.Sprintf("%.0f/%.0f/%.0f us over %d samples", *d.MinUs, *d.MeanUs, *d.MaxUs, d.Samples)
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func inNamespace(ns, role string) *exec.Cmd {
	self, err := os.Executable()
	if err != nil {
		self = "/proc/self/exe"
	}
	cmd := exec.Command("ip", "netns", "exec", ns, self, "-test.run=^TestKernelCollectors$", "-test.v", "-test.timeout=10m")
	cmd.Env = append(os.Environ(), roleEnv+"="+role)
	return cmd
}

func awaitLine(t *testing.T, r io.Reader, want string) {
	t.Helper()
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		if lines.Text() == want {
			go func() { _, _ = io.Copy(io.Discard, r) }()
			return
		}
		t.Log(lines.Text())
	}
	t.Fatalf("the helper process ended without printing %q", want)
}

// netem sets the client's egress queue for one test. The neighbour
// entries are made first, so no test packet waits for one.
func netem(t *testing.T, args ...string) {
	t.Helper()
	ping(t)
	run(t, "tc", append([]string{"qdisc", "add", "dev", "c0", "root", "netem"}, args...)...)
	t.Cleanup(func() { run(t, "tc", "qdisc", "del", "dev", "c0", "root") })
}

func ping(t *testing.T) {
	t.Helper()
	for _, server := range []string{serverV4, serverOther, serverV6} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(server, strconv.Itoa(unrelatedPort)), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}

func awaitEmptyQueue(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if strings.Contains(run(t, "tc", "-s", "qdisc", "show", "dev", "c0", "root"), "backlog 0b 0p") {
			return
		}
	}
	t.Fatal("the queue did not empty")
}

func qdiscDropped(t *testing.T) uint64 {
	t.Helper()
	fields := strings.Fields(run(t, "tc", "-s", "qdisc", "show", "dev", "c0", "root"))
	for i, f := range fields {
		if f == "(dropped" {
			n, err := strconv.ParseUint(strings.TrimSuffix(fields[i+1], ","), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("no drop count in %v", fields)
	return 0
}

func counter(t *testing.T, name string) uint64 {
	t.Helper()
	// /sys is the host's mount outside "ip netns exec", so use netlink.
	var links []struct {
		Stats map[string]map[string]uint64 `json:"stats64"`
	}
	if err := json.Unmarshal([]byte(run(t, "ip", "-s", "-j", "link", "show", "dev", "c0")), &links); err != nil {
		t.Fatal(err)
	}
	return links[0].Stats["rx"][strings.TrimPrefix(name, "rx_")]
}

// snmp reads one counter of this network namespace from /proc/net/snmp.
func snmp(t *testing.T, proto, name string) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/net/snmp")
	if err != nil {
		t.Fatal(err)
	}
	var header []string
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if f[0] != proto+":" {
			continue
		}
		if header == nil {
			header = f
			continue
		}
		for i, h := range header {
			if h == name {
				n, err := strconv.ParseUint(f[i], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
		}
	}
	t.Fatalf("no %s %s in /proc/net/snmp", proto, name)
	return 0
}

func udpReceiveErrors(t *testing.T) uint64 { return snmp(t, "Udp", "RcvbufErrors") }
func ipReceived(t *testing.T) uint64       { return snmp(t, "Ip", "InReceives") }

// tcpReading is what TCP_INFO said about a connection: its estimates
// during the transfer and its retransmissions at the end.
type tcpReading struct {
	rtts          []time.Duration
	retransmitted uint64
}

func upload(t *testing.T, server string, port, size int) tcpReading {
	t.Helper()
	return uploadWhile(t, server, port, func(sent int) bool { return sent < size })
}

func uploadFor(t *testing.T, server string, port int, d time.Duration) tcpReading {
	t.Helper()
	end := time.Now().Add(d)
	return uploadWhile(t, server, port, func(int) bool { return time.Now().Before(end) })
}

func uploadWhile(t *testing.T, server string, port int, more func(sent int) bool) tcpReading {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, strconv.Itoa(port)), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	tcp := conn.(*net.TCPConn)
	info := func() *unix.TCPInfo {
		raw, err := tcp.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var ti *unix.TCPInfo
		if cerr := raw.Control(func(fd uintptr) { ti, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); cerr != nil || err != nil {
			t.Fatal(cerr, err)
		}
		return ti
	}
	var r tcpReading
	chunk := bytes.Repeat([]byte{'u'}, 64<<10)
	last := time.Now()
	for sent := 0; more(sent); sent += len(chunk) {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatal(err)
		}
		if time.Since(last) > 20*time.Millisecond {
			last = time.Now()
			// The first estimate comes from the handshake, before the
			// kernel reports any.
			if ti := info(); ti.Bytes_acked > 1<<17 {
				r.rtts = append(r.rtts, time.Duration(ti.Rtt)*time.Microsecond)
			}
		}
	}
	if err := tcp.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// The server answers once it has everything, so nothing is sent again
	// after this.
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
	r.retransmitted = uint64(info().Total_retrans)
	return r
}

func download(t *testing.T, server string, port, size int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, strconv.Itoa(port)), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	fmt.Fprintf(conn, "D%d\n", size)
	if n, err := io.Copy(io.Discard, conn); err != nil || n != int64(size) {
		t.Fatalf("received %d of %d bytes: %v", n, size, err)
	}
}

func sendUDP(t *testing.T, server string, port int) {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(server, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range 200 {
		if _, err := conn.Write([]byte("1")); err != nil {
			t.Fatal(err)
		}
	}
}

// sendSegmented hands the kernel buffers of ten datagrams each to split.
func sendSegmented(t *testing.T, buffers int) {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(serverV4, strconv.Itoa(testPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if cerr := raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT, 1000) }); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
	for range buffers {
		if _, err := conn.Write(make([]byte, 10_000)); err != nil {
			t.Fatal(err)
		}
		// Apart, so the earlier buffers are freed and their addresses
		// used again.
		time.Sleep(10 * time.Millisecond)
	}
}

// floodSmallBuffer asks the server for more datagrams than the socket's
// receive buffer holds, without reading any.
func floodSmallBuffer(t *testing.T) {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(serverV4, strconv.Itoa(testPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(*net.UDPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	before := snmp(t, "Udp", "InErrors")
	if _, err := conn.Write([]byte(strconv.Itoa(floodDatagrams))); err != nil {
		t.Fatal(err)
	}
	// Wait until the server has sent them all: the count stops rising.
	last := before
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		now := snmp(t, "Udp", "InErrors")
		if now > before && now == last {
			return
		}
		last = now
	}
	t.Fatal("the receive buffer never overflowed")
}

func serve(t *testing.T) {
	for _, port := range []int{testPort, unrelatedPort} {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			t.Fatal(err)
		}
		go acceptTCP(l)
		for _, addr := range []string{serverV4, serverOther} {
			u, err := net.ListenPacket("udp", fmt.Sprintf("%s:%d", addr, port))
			if err != nil {
				t.Fatal(err)
			}
			go answerUDP(u)
		}
	}
	fmt.Println("ready")
	select {}
}

// acceptTCP sends "D<size>\n" connections that many bytes, and reads any
// other to its end before closing it.
func acceptTCP(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			r := bufio.NewReader(conn)
			if first, err := r.Peek(1); err != nil || first[0] != 'D' {
				_, _ = io.Copy(io.Discard, r)
				return
			}
			line, _ := r.ReadString('\n')
			size, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
			_, _ = io.CopyN(conn, zeros{}, int64(size))
		}()
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// answerUDP answers "<n>" with n datagrams.
func answerUDP(c net.PacketConn) {
	buf := make([]byte, 64)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		count, _ := strconv.Atoi(string(buf[:n]))
		for range count {
			_, _ = c.WriteTo(make([]byte, 1000), from)
		}
	}
}

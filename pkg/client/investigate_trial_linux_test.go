//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

// TestTFOTrialArmsLoopback runs every trial arm against a local server:
// without a middlebox each upload completes, the TFO arms carry their
// request in the SYN once the cookie is cached, and the split arm carries
// no more than its first bytes.
func TestTFOTrialArmsLoopback(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	port := s.GetTCPPort()

	for i := 0; i < 2; i++ {
		runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: port, TFO: true})
	}

	cases := []struct {
		spec    trialSpec
		synData bool
	}{
		{trialSpec{Arm: common.TFOArmEarly, TFO: true}, true},
		{trialSpec{Arm: common.TFOArmPlain}, false},
		{trialSpec{Arm: common.TFOArmSplit, TFO: true, SplitBytes: trialSplitBytes}, true},
		{trialSpec{Arm: common.TFOArmDelayedAck, TFO: true, DelayedAck: true}, true},
		{trialSpec{Arm: common.TFOArmCookieOnly, CookieOnly: true}, false},
		{trialSpec{Arm: common.TFOArmTLS, TLS: true, TFO: true}, false},
		{trialSpec{Arm: common.TFOArmTLSPlain, TLS: true}, false},
	}
	for i, tc := range cases {
		sp := tc.spec
		sp.Seq, sp.Addr = i+1, "127.0.0.1"
		sp.Port = port
		if sp.TLS {
			sp.Port = s.GetTLSPort()
		}
		tr := runTFOTrial(ctx, sp)
		t.Logf("%-16s outcome=%s syn=%v fail=%s synBytes=%d ready=%.2fms dur=%.1fms acked=%d mbps=%.0f server=%v err=%q",
			sp.Arm, tr.Outcome, deref(tr.SYNData), tr.FastOpenClientFail, tr.SYNBytes, tr.ReadyMs, tr.DurationMs, tr.BytesAcked, tr.Mbps, tr.Server != nil, tr.Error)
		if tr.Outcome != common.TrialHealthy {
			t.Errorf("%s: outcome %q (%s), want healthy", sp.Arm, tr.Outcome, tr.Error)
			continue
		}
		if tr.LocalPort == 0 || tr.ReadyMs <= 0 || tr.BytesAcked < uint64(tfoTrialUploadBytes) {
			t.Errorf("%s: incomplete record %+v", sp.Arm, tr.InvestigationTrial)
		}
		if tc.synData && (tr.SYNData == nil || !*tr.SYNData) {
			t.Errorf("%s: SYN data not used with a cached cookie (fail %s)", sp.Arm, tr.FastOpenClientFail)
		}
		if sp.Arm == common.TFOArmPlain && tr.SYNData != nil && *tr.SYNData {
			t.Errorf("plain trial reports SYN data")
		}
		if sp.Arm == common.TFOArmSplit && (tr.SYNBytes == 0 || tr.SYNBytes > trialSplitBytes) {
			t.Errorf("split trial carried %d bytes in the SYN, want 1..%d", tr.SYNBytes, trialSplitBytes)
		}
		if sp.Arm == common.TFOArmEarly && tr.SYNBytes != len(trialRequest(true)) {
			t.Errorf("early trial carried %d bytes in the SYN, want the whole request (%d)", tr.SYNBytes, len(trialRequest(true)))
		}
		if tr.Traffic <= 0 {
			t.Errorf("%s: no traffic recorded", sp.Arm)
		}
	}
}

// TestTFOTrialPinnedPortReuse re-uses one source port for consecutive
// trials, as the flow-stickiness technique does: every trial must get the
// port (the earlier trials' TIME_WAITs allow it) and complete.
func TestTFOTrialPinnedPortReuse(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx := context.Background()
	first := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true})
	if first.LocalPort == 0 {
		t.Fatalf("first trial: %+v", first.InvestigationTrial)
	}
	for i := 0; i < 3; i++ {
		tr := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true, LocalPort: first.LocalPort})
		if tr.Outcome != common.TrialHealthy || tr.LocalPort != first.LocalPort || !tr.Pinned {
			t.Fatalf("pinned trial %d: outcome %s port %d pinned %v err %q; sockets on the port:%s",
				i, tr.Outcome, tr.LocalPort, tr.Pinned, tr.Error, describeSockets(tcpSocketsOnPort(first.LocalPort)))
		}
	}
}

// TestTFOTrialPortKeptFromConnect: connect() shares an ephemeral port
// between connections to different destinations, and a socket that got a
// trial's port that way (another program's connection or its TIME_WAIT,
// neither with SO_REUSEADDR) blocks the bind of a pinned trial on it for
// as long as it lives. A plain connect() held to the trial's port with
// IP_LOCAL_PORT_RANGE stands in for that program: it must not get the
// port, and the pinned trial must.
func TestTFOTrialPortKeptFromConnect(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx := context.Background()
	first := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true})
	p := first.LocalPort
	if first.Outcome != common.TrialHealthy || p == 0 {
		t.Fatalf("first trial: %+v", first.InvestigationTrial)
	}
	timeWait := false
	for _, sk := range tcpSocketsOnPort(p) {
		timeWait = timeWait || (sk.State == "TIME_WAIT" && sk.RemotePort == s.GetTCPPort())
	}
	if !timeWait {
		t.Skipf("the first trial left no TIME_WAIT on port %d", p)
	}

	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_LOCAL_PORT_RANGE, p|p<<16); err != nil {
		t.Skipf("IP_LOCAL_PORT_RANGE (Linux 6.3+): %v", err)
	}
	err = unix.Connect(fd, &unix.SockaddrInet4{Port: other.Addr().(*net.TCPAddr).Port, Addr: [4]byte{127, 0, 0, 1}})
	switch {
	case err == nil:
		t.Errorf("a plain connect() was given port %d, which a trial's TIME_WAIT still holds", p)

	case !errors.Is(err, unix.EADDRNOTAVAIL):
		t.Fatalf("connect from port %d: %v", p, err)
	}

	tr := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true, LocalPort: p})
	if tr.Outcome != common.TrialHealthy || tr.LocalPort != p {
		t.Fatalf("pinned trial: outcome %s port %d err %q; sockets on the port:%s", tr.Outcome, tr.LocalPort, tr.Error, describeSockets(tcpSocketsOnPort(p)))
	}
}

// procTCPSocket is one /proc/net/tcp{,6} row.
type procTCPSocket struct {
	Table, Local, Remote, State string
	RemotePort                  int
	UID, Inode                  string
}

var procTCPStates = map[string]string{"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}

// tcpSocketsOnPort lists this network namespace's TCP sockets (TIME_WAITs
// included) whose local port is port.
func tcpSocketsOnPort(port int) []procTCPSocket {
	var out []procTCPSocket
	suffix := fmt.Sprintf(":%04X", port)
	for _, table := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile("/proc/net/" + table)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || !strings.HasSuffix(f[1], suffix) {
				continue
			}
			rp, _ := strconv.ParseInt(f[2][strings.LastIndexByte(f[2], ':')+1:], 16, 32)
			out = append(out, procTCPSocket{Table: table, Local: f[1], Remote: f[2], State: procTCPStates[f[3]], RemotePort: int(rp), UID: f[7], Inode: f[9]})
		}
	}
	return out
}

// describeSockets formats sockets for a failure message, with the process
// holding each (when this user may look).
func describeSockets(sks []procTCPSocket) string {
	if len(sks) == 0 {
		return " none"
	}
	var b strings.Builder
	for _, sk := range sks {
		fmt.Fprintf(&b, "\n\t%s %s -> %s %s uid %s owner %s", sk.Table, sk.Local, sk.Remote, sk.State, sk.UID, socketOwner(sk.Inode))
	}
	return b.String()
}

func socketOwner(inode string) string {
	if inode == "0" {
		return "-"
	}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if l, err := os.Readlink(fd); err == nil && l == "socket:["+inode+"]" {
			pid := strings.Split(fd, "/")[2]
			comm, _ := os.ReadFile("/proc/" + pid + "/comm")
			return pid + " " + strings.TrimSpace(string(comm))
		}
	}
	return "?"
}

// TestTFOTrialAckTTLTooLate: when the SYN-ACK is processed before the TTL
// could be lowered (here loopback answers in microseconds while the trial
// waits a quarter of the 1 ms min RTT it was given), the handshake ACK left
// at full TTL. The trial must be left out of the TTL test, not counted as
// "ACK TTL 1" - that would show the base rate at K=1 and place the box at
// hop 1 with high confidence on any path with a min RTT near 1 ms.
func TestTFOTrialAckTTLTooLate(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	port := s.GetTCPPort()
	for i := 0; i < 2; i++ {
		runTFOTrial(ctx, trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: port, TFO: true})
	}
	tr := runTFOTrial(ctx, trialSpec{Arm: common.TFOArmAckTTL, Addr: "127.0.0.1", Port: port, TFO: true, AckTTL: 1, MinRTT: time.Millisecond})
	if tr.Outcome != common.TrialError || !strings.Contains(tr.Error, "before the TTL could be lowered") {
		t.Fatalf("late TTL change: outcome %q error %q, want an excluded trial", tr.Outcome, tr.Error)
	}
	if _, counted := trialFailed(tr.InvestigationTrial, failStall); counted {
		t.Fatal("a trial whose ACK left at full TTL must not count in the TTL test")
	}
}

// TestWaitPrecise: the ACK-TTL delay is a fraction of a millisecond, which
// time.Sleep overshoots by about a millisecond on Linux.
func TestWaitPrecise(t *testing.T) {
	const d = 200 * time.Microsecond
	best := time.Hour
	for i := 0; i < 5; i++ {
		start := time.Now()
		waitPrecise(d)
		el := time.Since(start)
		if el < d {
			t.Fatalf("waitPrecise(%v) returned after %v", d, el)
		}
		best = min(best, el)
	}
	if best > 700*time.Microsecond {
		t.Fatalf("waitPrecise(%v) took at least %v", d, best)
	}
}

// TestTFOTrialConnectFailure classifies a refused connection.
func TestTFOTrialConnectFailure(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	port := s.GetTCPPort()
	_ = s.Stop()
	tr := runTFOTrial(context.Background(), trialSpec{Arm: common.TFOArmPlain, Addr: "127.0.0.1", Port: port})
	if tr.Outcome != common.TrialConnectFailed || tr.Phase != common.PhaseHandshake || tr.Error == "" {
		t.Fatalf("refused trial: %+v", tr.InvestigationTrial)
	}
	if f, counted := trialFailed(tr.InvestigationTrial, failStall); !f || !counted {
		t.Fatalf("a connect failure must count as a failure")
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

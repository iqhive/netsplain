//go:build linux && cgo

package client

import (
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The client's own captures have to open the interface its connection uses.
// The first one that opens, or the one that has the local address, sees
// nothing of a connection to this host's own address. The test makes such an
// interface in a network namespace of its own, so it needs no root where
// hosts allow that.
func TestPacketCaptureFollowsTheConnection(t *testing.T) {
	skip := t.Skipf
	if os.Getenv("NETSPLAIN_REQUIRE_LIVE_CAPTURE") != "" {
		skip = t.Fatalf
	}
	const marker = "NETSPLAIN_TEST_OWN_NETWORK"
	if os.Getenv(marker) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), marker+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWNET | syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		t.Logf("in its own network:\n%s", out)
		if cmd.ProcessState == nil || strings.Contains(string(out), "--- SKIP") {
			skip("no network namespace here: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		return
	}

	for _, args := range []string{"link set lo up", "link add nic type veth peer name far", "addr add 10.77.0.1/24 dev nic", "link set far up", "link set nic up"} {
		if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			skip("ip %s: %v: %s", args, err, out)
		}
	}
	own := net.IPv4(10, 77, 0, 1)
	for _, tt := range []struct {
		remote net.IP
		want   string
	}{{own, "lo"}, {net.IPv4(10, 77, 0, 9), "nic"}} {
		if got, err := pcapDeviceForPath(own, tt.remote); got != tt.want {
			t.Errorf("from %s to %s: %q (%v), want %q", own, tt.remote, got, err, tt.want)
		}
	}

	l, err := net.Listen("tcp", "10.77.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		peer, err := l.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		_, _ = io.Copy(io.Discard, peer)
	}()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				_, _ = conn.Write([]byte("data"))
			}
		}
	}()
	defer func() {
		close(stop)
		<-stopped
		conn.Close()
	}()
	if stats := new(Client).tryPacketCapture(conn); stats == nil {
		t.Error("the capture saw no data of a connection that was sending")
	}
}

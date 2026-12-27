//go:build darwin || freebsd

package client

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// The host's limit has to be read on every platform that has one: without it
// MTU discovery blames the path for a datagram this host would not send.
func TestHostMaxUDPDatagramIsRead(t *testing.T) {
	out, err := exec.Command("sysctl", "-n", "net.inet.udp.maxdgram").Output()
	if err != nil {
		t.Skipf("no sysctl command to compare with: %v", err)
	}
	want, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("sysctl printed %q", out)
	}
	if got := hostMaxUDPDatagram(); got != want {
		t.Errorf("hostMaxUDPDatagram = %d, want %d", got, want)
	}
}

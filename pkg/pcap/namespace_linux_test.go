package pcap

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// inOwnNamespaces reruns the calling test in new namespaces of these kinds and
// reports false, or true when this is that run. As root it needs no more
// than that; other users get a user namespace too, where hosts allow it.
func inOwnNamespaces(t *testing.T, kinds uintptr) bool {
	t.Helper()
	const marker = "NETSPLAIN_TEST_OWN_NAMESPACES"
	if os.Getenv(marker) != "" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), marker+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: kinds}
	if os.Geteuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}}
	}
	out, err := cmd.CombinedOutput()
	t.Logf("in its own namespaces:\n%s", out)
	switch {
	case cmd.ProcessState == nil:
		skipLiveCapture(t, "no namespaces here: %v", err)
	case err != nil:
		t.Fatal(err)
	case strings.Contains(string(out), "--- SKIP"):
		t.Skip("skipped there")
	}
	return false
}

// skipLiveCapture skips the test, or fails it where live capture is required.
func skipLiveCapture(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("NETSPLAIN_REQUIRE_LIVE_CAPTURE") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

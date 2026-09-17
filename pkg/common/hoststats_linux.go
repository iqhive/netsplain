//go:build linux

package common

import (
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ReadHostCounters snapshots /proc/net/snmp and /proc/net/netstat. Both
// are world-readable, so no privilege is needed.
func ReadHostCounters() HostCounters {
	now := time.Now()
	snmp, err1 := os.ReadFile("/proc/net/snmp")
	netstat, err2 := os.ReadFile("/proc/net/netstat")
	if err1 != nil && err2 != nil {
		return HostCounters{Time: now}
	}
	return hostCountersFromProc(string(snmp), string(netstat), now)
}

// ReadFastOpenHostInfo reads this host's TCP Fast Open sysctls.
func ReadFastOpenHostInfo() FastOpenHostInfo {
	kernel := ""
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		kernel = unix.ByteSliceToString(uts.Release[:])
	}
	return fastOpenHostInfoFromSysctl("linux", kernel,
		readSysctlInt("/proc/sys/net/ipv4/tcp_fastopen"),
		readSysctlInt("/proc/sys/net/ipv4/tcp_fastopen_blackhole_timeout_sec"))
}

// readSysctlInt returns the integer in a /proc/sys file, or -1.
func readSysctlInt(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return v
}

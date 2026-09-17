//go:build !linux

package common

import (
	"runtime"
	"time"
)

// ReadHostCounters is unavailable on this platform (no /proc/net); the
// snapshot reports OK=false and every delta built from it is nil.
func ReadHostCounters() HostCounters {
	return HostCounters{Time: time.Now()}
}

// ReadFastOpenHostInfo reports the platform with every TFO setting unknown.
// darwin (net.inet.tcp.fastopen) and FreeBSD (net.inet.tcp.fastopen.*)
// expose their switches through sysctl(3); reading them is left for when a
// client on those platforms can use TFO at all.
func ReadFastOpenHostInfo() FastOpenHostInfo {
	return FastOpenHostInfo{Platform: runtime.GOOS, Sysctl: -1, BlackholeTimeoutSec: -1}
}

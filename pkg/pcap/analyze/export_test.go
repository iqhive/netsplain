package analyze

import (
	"net/netip"
	"testing"
)

// SetHostInterfaces makes this host's interface addresses addr -> MTU for
// one test.
func SetHostInterfaces(t testing.TB, addrs map[string]int) {
	saved := hostInterfaces
	hostInterfaces = func() ([]hostAddr, error) {
		var out []hostAddr
		for a, mtu := range addrs {
			out = append(out, hostAddr{Addr: netip.MustParseAddr(a), MTU: mtu})
		}
		return out, nil
	}
	t.Cleanup(func() { hostInterfaces = saved })
}

// MaxFlows is the flow table's bound.
const MaxFlows = maxFlows

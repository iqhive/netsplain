package analyzers_test

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzers"
)

// Every analyzer has a name of its own, and the name its factory is
// registered under is the one its instances report: the core keys each
// report by name, so a duplicate would merge two analyzers' findings and
// details.
func TestRegistryNames(t *testing.T) {
	seen := map[string]bool{}
	check := func(factory, instance string) {
		t.Helper()
		if factory == "" {
			t.Errorf("a factory has no name")
		}
		if seen[factory] {
			t.Errorf("analyzer name %q is registered twice", factory)
		}
		seen[factory] = true
		if instance != factory {
			t.Errorf("factory %q makes an analyzer named %q", factory, instance)
		}
	}
	for _, f := range analyzers.Single() {
		check(f.Name, f.New().Name())
	}
	for _, f := range analyzers.Pair() {
		check(f.Name, f.New().Name())
	}
	if len(analyzers.Single()) == 0 || len(analyzers.Pair()) == 0 {
		t.Fatalf("registry is empty: %d single, %d pair analyzers", len(analyzers.Single()), len(analyzers.Pair()))
	}
}

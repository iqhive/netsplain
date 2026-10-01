//go:build freebsd

package common

import (
	"slices"
	"testing"
)

// net.inet.tcp.cc.available is a table since FreeBSD 13 and a
// comma-separated list before; both must give the module names.
func TestParseFreeBSDAvailable(t *testing.T) {
	table := "\nCCmod           D PCB count\nnewreno           0\ncubic           * 12\n"
	if got := parseFreeBSDAvailable(table); !slices.Equal(got, []string{"newreno", "cubic"}) {
		t.Errorf("table: %v", got)
	}
	if got := parseFreeBSDAvailable("newreno, cubic, htcp"); !slices.Equal(got, []string{"newreno", "cubic", "htcp"}) {
		t.Errorf("list: %v", got)
	}
}

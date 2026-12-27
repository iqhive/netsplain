package client

import (
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// setDSCP has to say when the system refuses a mark, on every platform: the
// caller then knows the path is not what changed it. Windows used to report
// success. An IPv4 socket has no traffic class to set.
func TestSetDSCPReportsRefusal(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := (&Client{}).setDSCP(conn, 46, "udp6"); err == nil {
		t.Fatal("the system cannot have set an IPv6 traffic class on an IPv4 socket, but setDSCP says it did")
	}
	if err := (&Client{}).setDSCP(conn, 46, "udp4"); err != nil {
		t.Fatalf("setting DSCP 46 on an IPv4 socket: %v", err)
	}
}

// dscpStats is a report of eight packets per DSCP value: matched values
// arrived as sent, the others as something else.
func dscpStats(values []int, matched ...int) []common.DSCPMatchStat {
	var stats []common.DSCPMatchStat
	for _, v := range values {
		s := common.DSCPMatchStat{DSCP: v, Sent: 8, Received: 8}
		if slices.Contains(matched, v) {
			s.Matched = 8
		} else {
			s.Remarked = 8
		}
		stats = append(stats, s)
	}
	return stats
}

func TestAttributeUnmarked(t *testing.T) {
	values := []int{0, 8, 46}
	for _, tt := range []struct {
		name         string
		matched      []int
		refused      map[int]bool
		mayBeIgnored bool
		wantRemarked []int
		wantUnmarked []int
		wantIgnored  bool
	}{
		{name: "the path clears every mark", matched: []int{0}, wantRemarked: []int{8, 46}},
		{name: "the system may ignore marks and none arrived", matched: []int{0}, mayBeIgnored: true, wantUnmarked: []int{8, 46}, wantIgnored: true},
		{name: "the system may ignore marks but one arrived", matched: []int{0, 46}, mayBeIgnored: true, wantRemarked: []int{8}},
		{name: "the path marks unmarked packets", mayBeIgnored: true, wantRemarked: []int{0}, wantUnmarked: []int{8, 46}, wantIgnored: true},
		{name: "the system refused one value", matched: []int{0}, refused: map[int]bool{46: true}, wantRemarked: []int{8}, wantUnmarked: []int{46}},
		{name: "the system refused every value", matched: []int{0}, refused: map[int]bool{8: true, 46: true}, mayBeIgnored: true, wantUnmarked: []int{8, 46}},
		{name: "everything arrived as sent", matched: values, mayBeIgnored: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stats := dscpStats(values, tt.matched...)
			if got := attributeUnmarked(stats, tt.refused, tt.mayBeIgnored); got != tt.wantIgnored {
				t.Errorf("ignored = %v, want %v", got, tt.wantIgnored)
			}
			var remarked, unmarked []int
			for _, s := range stats {
				if s.Remarked > 0 {
					remarked = append(remarked, s.DSCP)
				}
				if s.NotMarked > 0 {
					unmarked = append(unmarked, s.DSCP)
				}
				if s.Matched+s.Remarked+s.NotMarked != s.Received {
					t.Errorf("DSCP %d: %+v does not add up", s.DSCP, s)
				}
			}
			if !slices.Equal(remarked, tt.wantRemarked) || !slices.Equal(unmarked, tt.wantUnmarked) {
				t.Errorf("remarked %v, not marked %v; want %v and %v", remarked, unmarked, tt.wantRemarked, tt.wantUnmarked)
			}
			if tt.wantUnmarked != nil && computeAllMatched(values, map[int]int{0: 8, 8: 8, 46: 8}, stats) {
				t.Error("values that were never marked count as matched")
			}
		})
	}
}

func TestDSCPOutcome(t *testing.T) {
	for _, tt := range []struct {
		name                    string
		sent, received          int
		marked                  bool
		wantRemarked, wantUnset bool
	}{
		{"arrived as sent", 46, 46, true, false, false},
		{"changed on the path", 46, 0, true, true, false},
		{"never marked", 46, 0, false, false, true},
		{"arrived as asked although the system may ignore it", 46, 46, false, false, false},
		{"server could not read it", 46, -1, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			remarked, unset := dscpOutcome(tt.sent, tt.received, tt.marked)
			if remarked != tt.wantRemarked || unset != tt.wantUnset {
				t.Errorf("remarked %v, not marked %v; want %v, %v", remarked, unset, tt.wantRemarked, tt.wantUnset)
			}
		})
	}
}

// The DSCP map said "63 remarked" for a Windows host whose packets left
// without any marks.
func TestDSCPMapVerdictDoesNotBlameThePathForUnmarkedPackets(t *testing.T) {
	verdict := func(refused map[int]bool, mayBeIgnored bool, matched ...int) string {
		stats := dscpStats(common.AllDSCPValues, matched...)
		attributeUnmarked(stats, refused, mayBeIgnored)
		return dscpMapVerdict(&common.TestResult{QoSResults: map[string]interface{}{"burst": map[string]interface{}{"dscp_match": stats}}})
	}

	if got, want := verdict(nil, true, 0), "64 DSCP values: 1 delivered unchanged, 63 not marked by this host. Values it did not mark say nothing about the path."; got != want {
		t.Errorf("host that ignores marks:\n got %q\nwant %q", got, want)
	}
	allButTwo := slices.DeleteFunc(slices.Clone(common.AllDSCPValues), func(v int) bool { return v == 46 || v == 48 })
	if got, want := verdict(map[int]bool{48: true}, false, allButTwo...), "64 DSCP values: 62 delivered unchanged, 1 remarked (46), 1 not marked by this host. Values it did not mark say nothing about the path."; got != want {
		t.Errorf("one refused, one remarked:\n got %q\nwant %q", got, want)
	}
	if got := verdict(nil, false, 0); !strings.Contains(got, "63 remarked") || strings.Contains(got, "this host") {
		t.Errorf("host that marks: %q, want the path's 63 remarked values", got)
	}
}

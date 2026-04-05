package common

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func TestAnalyzeOrderingPriorityScheduled(t *testing.T) {
	packets := []PacketInfo{
		{ID: 1, DSCP: 0, BurstIndex: 0, SendSeq: 0, RecvSeq: 1},
		{ID: 2, DSCP: 46, BurstIndex: 0, SendSeq: 1, RecvSeq: 0},
	}
	s := AnalyzeOrdering(packets)
	if s.OutOfOrder == 0 {
		t.Fatalf("expected out of order > 0")
	}
	if s.PriorityScheduled == 0 {
		t.Fatalf("expected priority scheduled > 0")
	}
}

func TestAnalyzeOrderingMisordered(t *testing.T) {
	packets := []PacketInfo{
		{ID: 1, DSCP: 46, BurstIndex: 0, SendSeq: 0, RecvSeq: 1},
		{ID: 2, DSCP: 0, BurstIndex: 0, SendSeq: 1, RecvSeq: 0},
	}
	s := AnalyzeOrdering(packets)
	if s.Misordered == 0 {
		t.Fatalf("expected misordered > 0")
	}
}
func TestAnalyzeOrderingInOrder(t *testing.T) {
	packets := []PacketInfo{
		{ID: 1, DSCP: 0, BurstIndex: 0, SendSeq: 0, RecvSeq: 0},
		{ID: 2, DSCP: 46, BurstIndex: 0, SendSeq: 1, RecvSeq: 1},
	}
	s := AnalyzeOrdering(packets)
	if s.OutOfOrder != 0 || s.Misordered != 0 || s.PriorityScheduled != 0 {
		t.Fatalf("expected all in-order, got: %+v", s)
	}
}

func TestStandardPHBDSCPValues(t *testing.T) {
	phb := map[string]int{
		"CS0": 0, "CS1": 8, "CS2": 16, "CS3": 24,
		"CS4": 32, "CS5": 40, "CS6": 48, "CS7": 56,
		"AF11": 10, "AF12": 12, "AF13": 14,
		"AF21": 18, "AF22": 20, "AF23": 22,
		"AF31": 26, "AF32": 28, "AF33": 30,
		"AF41": 34, "AF42": 36, "AF43": 38,
		"EF": 46,
	}
	if len(phb) != 21 {
		t.Fatalf("spec table must have exactly 21 PHB classes, got %d", len(phb))
	}

	got := StandardPHBDSCPValues
	if len(got) != 21 {
		t.Fatalf("StandardPHBDSCPValues must contain exactly 21 values, got %d: %v", len(got), got)
	}

	seen := make(map[int]bool, len(got))
	for _, v := range got {
		if v < 0 || v > 63 {
			t.Errorf("value %d out of range 0..63", v)
		}
		if seen[v] {
			t.Errorf("duplicate value %d", v)
		}
		seen[v] = true
	}

	for name, wantVal := range phb {
		if !seen[wantVal] {
			t.Errorf("missing PHB class %s (DSCP %d)", name, wantVal)
		}
	}

	for _, bad := range []int{1, 2, 63} {
		if seen[bad] {
			t.Errorf("non-PHB value %d must not be in StandardPHBDSCPValues", bad)
		}
	}

	if !sort.IntsAreSorted(got) {
		t.Errorf("StandardPHBDSCPValues must be ascending, got %v", got)
	}
}

func TestAllDSCPValues(t *testing.T) {
	got := AllDSCPValues
	if len(got) != 64 {
		t.Fatalf("AllDSCPValues must contain 64 values, got %d", len(got))
	}
	for i, v := range got {
		if v != i {
			t.Fatalf("AllDSCPValues[%d] = %d, want %d", i, v, i)
		}
	}
}

func TestDSCPPriorityRankStable(t *testing.T) {
	majors := []int{46, 48, 40, 32, 24, 16, 8, 0}
	for i := 0; i < len(majors)-1; i++ {
		ra, rb := DSCPPriorityRank(majors[i]), DSCPPriorityRank(majors[i+1])
		if ra >= rb {
			t.Errorf("rank(%d)=%d must be less than rank(%d)=%d (existing major order)",
				majors[i], ra, majors[i+1], rb)
		}
	}

	seen := make(map[int]int, 64)
	for v := 0; v <= 63; v++ {
		r := DSCPPriorityRank(v)
		if prev, ok := seen[r]; ok {
			t.Errorf("rank collision: values %d and %d both have rank %d", prev, v, r)
		}
		seen[r] = v
	}
	if len(seen) != 64 {
		t.Fatalf("expected 64 distinct ranks, got %d", len(seen))
	}

	for _, m := range majors {
		rm := DSCPPriorityRank(m)
		for v := 0; v <= 63; v++ {
			if isMajor(majors, v) {
				continue
			}
			if DSCPPriorityRank(v) <= rm {
				t.Errorf("non-major %d (rank %d) must rank below major %d (rank %d)",
					v, DSCPPriorityRank(v), m, rm)
			}
		}
	}

	nonMajors := make([]int, 0, 56)
	for v := 0; v <= 63; v++ {
		if !isMajor(majors, v) {
			nonMajors = append(nonMajors, v)
		}
	}
	sort.Slice(nonMajors, func(i, j int) bool {
		return DSCPPriorityRank(nonMajors[i]) < DSCPPriorityRank(nonMajors[j])
	})
	for i := 0; i < len(nonMajors)-1; i++ {
		if nonMajors[i] <= nonMajors[i+1] {
			t.Errorf("non-majors must be descending by value: %d (rank %d) before %d (rank %d)",
				nonMajors[i], DSCPPriorityRank(nonMajors[i]),
				nonMajors[i+1], DSCPPriorityRank(nonMajors[i+1]))
		}
	}

	rankSet := make(map[int]bool, 64)
	for v := 0; v <= 63; v++ {
		rankSet[DSCPPriorityRank(v)] = true
	}
	for r := 0; r <= 63; r++ {
		if !rankSet[r] {
			t.Errorf("rank %d missing: ranks must be exactly {0..63}", r)
		}
	}

	order := func() []int {
		vals := make([]int, 64)
		for v := range vals {
			vals[v] = v
		}
		sort.Slice(vals, func(i, j int) bool {
			return DSCPPriorityRank(vals[i]) < DSCPPriorityRank(vals[j])
		})
		return vals
	}
	first, second := order(), order()
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("order not deterministic: position %d = %d then %d", i, first[i], second[i])
		}
	}

	majorRanks := []struct {
		dscp int
		rank int
	}{
		{46, 0}, {48, 1}, {40, 2}, {32, 3}, {24, 4}, {16, 5}, {8, 6}, {0, 7},
	}
	for i, want := range majorRanks {
		if got := DSCPPriorityRank(want.dscp); got != want.rank {
			t.Errorf("rank(%d) = %d, want %d (major %d of %v)",
				want.dscp, got, want.rank, i, majorRanks)
		}
	}
}

func isMajor(majors []int, v int) bool {
	for _, m := range majors {
		if m == v {
			return true
		}
	}
	return false
}

func TestUpdateDSCPMatch(t *testing.T) {
	cases := []struct {
		name        string
		headerDSCP  int
		wireDSCP    int
		wireKnown   bool
		wantMatched int
		wantRemark  int
		wantUnknown int
	}{
		{name: "match when wire equals header and known", headerDSCP: 46, wireDSCP: 46, wireKnown: true, wantMatched: 1},
		{name: "remarked when wire differs and known", headerDSCP: 46, wireDSCP: 0, wireKnown: true, wantRemark: 1},
		{name: "unknown when wire not known", headerDSCP: 46, wireDSCP: 46, wireKnown: false, wantUnknown: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := map[int]*DSCPMatchStat{}
			UpdateDSCPMatch(m, tc.headerDSCP, tc.wireDSCP, tc.wireKnown)
			st, ok := m[tc.headerDSCP]
			if !ok {
				t.Fatalf("stat for DSCP %d not lazily created", tc.headerDSCP)
			}
			if st.DSCP != tc.headerDSCP {
				t.Errorf("st.DSCP = %d, want %d", st.DSCP, tc.headerDSCP)
			}
			if st.Sent != 1 {
				t.Errorf("st.Sent = %d, want 1 (always increments)", st.Sent)
			}
			if st.Received != 1 && tc.wireKnown {
				t.Errorf("st.Received = %d, want 1 when wire known", st.Received)
			}
			if tc.wireKnown && st.Received != 1 {
				t.Errorf("st.Received = %d, want 1 when wire known", st.Received)
			}
			if !tc.wireKnown && st.Received != 0 {
				t.Errorf("st.Received = %d, want 0 when wire unknown", st.Received)
			}
			if st.Matched != tc.wantMatched {
				t.Errorf("st.Matched = %d, want %d", st.Matched, tc.wantMatched)
			}
			if st.Remarked != tc.wantRemark {
				t.Errorf("st.Remarked = %d, want %d", st.Remarked, tc.wantRemark)
			}
			if st.Unknown != tc.wantUnknown {
				t.Errorf("st.Unknown = %d, want %d", st.Unknown, tc.wantUnknown)
			}
		})
	}

	t.Run("sent increments regardless of wire outcome", func(t *testing.T) {
		m := map[int]*DSCPMatchStat{}
		UpdateDSCPMatch(m, 10, 10, true)
		UpdateDSCPMatch(m, 10, 0, true)
		UpdateDSCPMatch(m, 10, 0, false)
		st := m[10]
		if st.Sent != 3 {
			t.Errorf("st.Sent = %d, want 3", st.Sent)
		}
		if st.Received != 2 || st.Matched != 1 || st.Remarked != 1 || st.Unknown != 1 {
			t.Errorf("unexpected tally: %+v", st)
		}
	})

	t.Run("independence between dscp keys", func(t *testing.T) {
		m := map[int]*DSCPMatchStat{}
		UpdateDSCPMatch(m, 10, 10, true)
		UpdateDSCPMatch(m, 20, 20, true)
		UpdateDSCPMatch(m, 20, 20, true)
		if m[10].Sent != 1 || m[10].Matched != 1 {
			t.Errorf("DSCP 10 tally disturbed: %+v", m[10])
		}
		if m[20].Sent != 2 || m[20].Matched != 2 {
			t.Errorf("DSCP 20 tally disturbed: %+v", m[20])
		}
	})

	t.Run("reuses existing stat entry", func(t *testing.T) {
		m := map[int]*DSCPMatchStat{}
		UpdateDSCPMatch(m, 46, 46, true)
		UpdateDSCPMatch(m, 46, 46, true)
		if len(m) != 1 {
			t.Fatalf("expected 1 entry, got %d", len(m))
		}
		if m[46].Matched != 2 {
			t.Errorf("Matched = %d, want 2", m[46].Matched)
		}
	})

	t.Run("nil map is a no-op", func(t *testing.T) {
		var m map[int]*DSCPMatchStat
		UpdateDSCPMatch(m, 46, 46, true)
		if m != nil {
			t.Errorf("nil map must not be initialized by UpdateDSCPMatch")
		}
	})
}

func TestTestRequestAllDSCPJSONTag(t *testing.T) {
	tr := TestRequest{AllDSCP: true}
	data, err := json.Marshal(tr)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(data), `"all_dscp":true`) {
		t.Errorf("expected all_dscp tag in JSON: %s", data)
	}
}

package common

import "encoding/json"

type QoSPriority struct{}

var MajorDSCPValues = []int{0, 8, 16, 24, 32, 40, 46, 48}

const FlagQoSBurst uint32 = 4

// MaxQoSBurstPackets is the most burst packets one QoS session may carry:
// the server keeps at most this many per-session burst records, so a run
// beyond it would come back with a truncated match report.
const MaxQoSBurstPackets = 1 << 16

var dscpPriorityOrder = []int{46, 48, 40, 32, 24, 16, 8, 0}

// StandardPHBDSCPValues lists the 21 standard PHB DSCP values (CS0-CS7, AF11-AF43, EF) in ascending order.
var StandardPHBDSCPValues = []int{
	0, 8, 10, 12, 14, 16, 18, 20, 22, 24,
	26, 28, 30, 32, 34, 36, 38, 40, 46, 48, 56,
}

// AllDSCPValues lists all 64 DSCP values (0-63) in ascending order.
var AllDSCPValues = func() []int {
	vs := make([]int, 64)
	for i := range vs {
		vs[i] = i
	}
	return vs
}()

// DSCPMatchStat accumulates per-DSCP burst match statistics.
type DSCPMatchStat struct {
	DSCP     int `json:"dscp"`
	Sent     int `json:"sent"`
	Received int `json:"received"`
	Matched  int `json:"matched"`
	Remarked int `json:"remarked"`
	Unknown  int `json:"unknown"`
	// NotMarked counts packets that arrived with another DSCP because the
	// sending host never gave them this one, so they say nothing about the
	// path. The client moves them here from Remarked; the server cannot
	// tell, and does not send the count.
	NotMarked int `json:"not_marked,omitempty"`
}

// QoS burst reports use a compact wire row to fit the UDP payload budget:
//
//	[dscp, matched, remarked, unknown]
//
// The client supplies its actual sent count. Received is derived as
// matched+remarked, so neither counter needs to travel in each row.
const (
	// dscpMatchRowLen is the number of integers in one compact wire row.
	dscpMatchRowLen = 4
	// maxCompactDSCPMatchBudget is the byte budget for the marshaled compact
	// report. It stays below the IPv6 minimum MTU (1280) once the IP and UDP
	// headers are accounted for, so the control reply never fragments.
	maxCompactDSCPMatchBudget = 1200
)

// DSCPMatchCompactRow is one per-DSCP entry in the compact wire form, ordered
// [dscp, matched, remarked, unknown]. It is a named type rather than a bare
// [4]int so the wire contract is expressed once and both ends refer to it.
type DSCPMatchCompactRow [dscpMatchRowLen]int

// EncodeDSCPMatch converts per-DSCP match statistics into the compact wire
// form, one [dscp, matched, remarked, unknown] row per value. Negative counts
// are clamped to zero so a corrupt input cannot produce a nonsensical report.
// A nil or empty input yields a non-nil empty slice, which marshals as [] so a
// decoder can tell an empty report from an absent one.
//
// Size envelope: for the supported burst counts the compact reply fits one
// unfragmented datagram — each DSCP's matched+remarked+unknown is bounded by
// the burst packet count, keeping counters within three digits and the
// compact report within maxCompactDSCPMatchBudget. Larger counters can exceed
// the budget because num-dscp-packets is unbounded;
// TestCompactDSCPMatchBudgetBoundary pins that boundary.
func EncodeDSCPMatch(stats []DSCPMatchStat) []DSCPMatchCompactRow {
	rows := make([]DSCPMatchCompactRow, 0, len(stats))
	for _, st := range stats {
		rows = append(rows, DSCPMatchCompactRow{
			st.DSCP,
			nonNegative(st.Matched),
			nonNegative(st.Remarked),
			nonNegative(st.Unknown),
		})
	}
	return rows
}

// DecodeDSCPMatch rebuilds full DSCPMatchStat values from the compact wire
// form. Received is derived as matched+remarked. Sent is left at zero because
// only the client knows the true send counts; it fills them in after decoding.
// Rows that are short or carry a DSCP outside 0..63 are skipped rather than
// trusted, so a malformed payload degrades to a smaller report instead of a
// panic or an inflated session record.
func DecodeDSCPMatch(rows []DSCPMatchCompactRow) []DSCPMatchStat {
	stats := make([]DSCPMatchStat, 0, len(rows))
	for _, row := range rows {
		dscp := row[0]
		if dscp < 0 || dscp > 63 {
			continue
		}
		matched := nonNegative(row[1])
		remarked := nonNegative(row[2])
		unknown := nonNegative(row[3])
		stats = append(stats, DSCPMatchStat{
			DSCP:     dscp,
			Received: matched + remarked,
			Matched:  matched,
			Remarked: remarked,
			Unknown:  unknown,
		})
	}
	return stats
}

// maxSupportedDSCPCounter is the counter magnitude CompactDSCPMatchSize
// models: the largest three-digit value, the widest per-counter rendering for
// which the compact report alone stays inside the unfragmented-datagram
// budget. Per-DSCP counters within the supported burst envelope carry at most
// three digits (each DSCP's matched+remarked+unknown is bounded by the burst
// packet count), but num-dscp-packets is unbounded, so wider magnitudes are
// possible; TestCompactDSCPMatchBudgetBoundary pins the full-reply boundary.
const maxSupportedDSCPCounter = 999

// CompactDSCPMatchSizeForCounters reports the marshaled JSON size of a
// compact report holding n rows in which all three wire-carried counters
// (matched, remarked, unknown) equal maxCounter, so the size reflects that
// magnitude's digit width; DSCP values cycle 1..63,0 as in an all-64 run. It
// exists so the MTU budget can be asserted at a chosen counter magnitude
// without duplicating the encoding in the test.
func CompactDSCPMatchSizeForCounters(n, maxCounter int) int {
	stats := make([]DSCPMatchStat, 0, n)
	for i := 0; i < n; i++ {
		stats = append(stats, DSCPMatchStat{
			DSCP:     (i + 1) % 64,
			Matched:  maxCounter,
			Remarked: maxCounter,
			Unknown:  maxCounter,
		})
	}
	encoded, err := json.Marshal(EncodeDSCPMatch(stats))
	if err != nil {
		return 0
	}
	return len(encoded)
}

// CompactDSCPMatchSize reports the marshaled JSON size of a compact report
// holding n rows whose counters all render at the supported three-digit
// envelope (maxSupportedDSCPCounter). The compact report alone stays inside
// the unfragmented-datagram budget at this width, but the full control reply
// does not; TestCompactDSCPMatchBudgetBoundary pins the counter magnitude at
// which the full reply still fits.
func CompactDSCPMatchSize(n int) int {
	return CompactDSCPMatchSizeForCounters(n, maxSupportedDSCPCounter)
}

// nonNegative clamps a wire-supplied counter to zero.
func nonNegative(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

// UpdateDSCPMatch records one packet observation for headerDSCP: Sent always
// increments; if the wire DSCP is unknown, Unknown increments, otherwise
// Received increments and Matched or Remarked records the wire outcome.
// A nil map is a no-op.
func UpdateDSCPMatch(m map[int]*DSCPMatchStat, headerDSCP, wireDSCP int, wireKnown bool) {
	if m == nil {
		return
	}
	st := m[headerDSCP]
	if st == nil {
		st = &DSCPMatchStat{DSCP: headerDSCP}
		m[headerDSCP] = st
	}
	st.Sent++
	if !wireKnown {
		st.Unknown++
		return
	}
	st.Received++
	switch {
	case wireDSCP == headerDSCP:
		st.Matched++

	default:
		st.Remarked++
	}
}

var dscpPriorityRank = func() map[int]int {
	m := make(map[int]int, 64)
	for i, v := range dscpPriorityOrder {
		m[v] = i
	}

	rank := len(dscpPriorityOrder)
	for v := 63; v >= 0; v-- {
		if _, isMajor := m[v]; isMajor {
			continue
		}
		m[v] = rank
		rank++
	}
	return m
}()

// DSCPPriorityRank returns the total-order rank of a DSCP value (0-63):
// majors 46,48,40,32,24,16,8,0 hold ranks 0-7 in their existing relative order;
// all other values rank below the majors, ordered by descending numeric value.
func DSCPPriorityRank(dscp int) int {
	if r, ok := dscpPriorityRank[dscp]; ok {
		return r
	}
	return len(dscpPriorityRank)
}

type PacketInfo struct {
	ID         uint64
	DSCP       int
	BurstIndex int
	SendSeq    int
	RecvSeq    int
}

type OrderingSummary struct {
	Total             int
	OutOfOrder        int
	PriorityScheduled int
	Misordered        int
}

// AnalyzeOrdering classifies reordering within each burst. A packet is out
// of order when a packet sent after it arrived before it (it was
// "displaced"). A displaced packet is "priority scheduled" when every packet
// that displaced it carries a strictly higher DSCP priority (the network
// legitimately let them overtake); it is "misordered" when a packet of equal
// or lower priority overtook it.
//
// Comparing send and arrival positions pairwise (rather than the arrival
// counter against the send position) keeps the metric robust to loss.
// Work is bounded by observed packets, not by untrusted sequence values.
func AnalyzeOrdering(packets []PacketInfo) OrderingSummary {
	s := OrderingSummary{}

	byBurst := make(map[int][]PacketInfo)
	for _, p := range packets {
		byBurst[p.BurstIndex] = append(byBurst[p.BurstIndex], p)
		s.Total++
	}

	for _, burst := range byBurst {
		for _, p := range burst {
			rankP := DSCPPriorityRank(p.DSCP)
			displaced := false
			byHigherPriorityOnly := true
			for _, q := range burst {
				if q.SendSeq > p.SendSeq && q.RecvSeq < p.RecvSeq {
					displaced = true
					if DSCPPriorityRank(q.DSCP) >= rankP {
						byHigherPriorityOnly = false
					}
				}
			}
			if !displaced {
				continue
			}
			s.OutOfOrder++
			switch {
			case byHigherPriorityOnly:
				s.PriorityScheduled++

			default:
				s.Misordered++
			}
		}
	}

	return s
}

package common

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

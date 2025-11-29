package common

type QoSPriority struct{}

var MajorDSCPValues = []int{0, 8, 16, 24, 32, 40, 46, 48}

const FlagQoSBurst uint32 = 4

var dscpPriorityOrder = []int{46, 48, 40, 32, 24, 16, 8, 0}

var dscpPriorityRank = func() map[int]int {
	m := make(map[int]int, len(dscpPriorityOrder))
	for i, v := range dscpPriorityOrder {
		m[v] = i
	}
	return m
}()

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

func AnalyzeOrdering(packets []PacketInfo) OrderingSummary {
	s := OrderingSummary{}

	byBurst := make(map[int][]PacketInfo)
	for _, p := range packets {
		byBurst[p.BurstIndex] = append(byBurst[p.BurstIndex], p)
		s.Total++
	}

	for _, burst := range byBurst {
		priorBySend := make(map[int][]PacketInfo)
		for _, p := range burst {
			for i := 0; i < p.SendSeq; i++ {
				priorBySend[p.SendSeq] = append(priorBySend[p.SendSeq], findBySendSeq(burst, i))
			}
		}
		for _, p := range burst {
			if p.RecvSeq == p.SendSeq {
				continue
			}
			s.OutOfOrder++
			priorityScheduled := false
			if p.RecvSeq < p.SendSeq {
				overtook := priorBySend[p.SendSeq]
				for _, q := range overtook {
					if rankP, ok := dscpPriorityRank[p.DSCP]; ok {
						if rankQ, ok2 := dscpPriorityRank[q.DSCP]; ok2 && rankP < rankQ {
							priorityScheduled = true
							break
						}
					}
				}
			}
			switch {
			case priorityScheduled:
				s.PriorityScheduled++

			default:
				s.Misordered++
			}
		}
	}

	return s
}

func findBySendSeq(burst []PacketInfo, seq int) PacketInfo {
	for _, p := range burst {
		if p.SendSeq == seq {
			return p
		}
	}
	return PacketInfo{}
}

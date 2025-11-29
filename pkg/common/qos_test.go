package common

import "testing"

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

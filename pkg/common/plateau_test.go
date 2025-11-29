package common

import "testing"

func TestWithinPercent(t *testing.T) {
	if !WithinPercent(100, 105, 5) {
		t.Fatal("expected within 5%")
	}
	if WithinPercent(100, 111, 10) {
		t.Fatal("111 not within 10% of 100")
	}
	if !WithinPercent(0, 0, 10) {
		t.Fatal("zero vs zero should be within")
	}
	if WithinPercent(0, 10, 10) {
		t.Fatal("zero vs non-zero should not be within")
	}
}

func TestPlateau3(t *testing.T) {
	if !Plateau3([]float64{100, 105, 95}, 10) {
		t.Fatal("expected plateau")
	}
	if Plateau3([]float64{100, 120, 100}, 10) {
		t.Fatal("unexpected plateau")
	}
	if Plateau3([]float64{0, 0, 0}, 10) {
		t.Fatal("zeros should not plateau")
	}
	if Plateau3([]float64{100, 100}, 10) {
		t.Fatal("needs 3 samples")
	}
}

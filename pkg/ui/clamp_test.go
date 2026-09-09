package ui

import "testing"

func TestClampProgressWidth(t *testing.T) {
	cases := []struct {
		name   string
		filled float64
		width  int
		want   int
	}{
		{"zero", 0, 40, 0},
		{"half", 20, 40, 20},
		{"full", 40, 40, 40},
		{"over100", 55, 40, 40},
		{"way over", 400, 40, 40},
		{"negative", -5, 40, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clampProgressWidth(tc.filled, tc.width); got != tc.want {
				t.Errorf("clampProgressWidth(%v, %d) = %d, want %d", tc.filled, tc.width, got, tc.want)
			}
		})
	}
}

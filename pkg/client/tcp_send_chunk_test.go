package client

import "testing"

func TestAlignBytesToMSS(t *testing.T) {
	tests := []struct {
		in   int
		mss  int
		want int
	}{
		{1024, 1460, 1460},
		{2048, 1460, 1460},
		{4096, 1460, 2920},
		{1500, 1460, 1460},
		{64 * 1024, 1460, (64 * 1024 / 1460) * 1460},
		{64 * 1024, 1448, (64 * 1024 / 1448) * 1448},
		{0, 1460, 0},
		{1024, 0, 1024},
	}
	for _, tt := range tests {
		got := alignBytesToMSS(tt.in, tt.mss)
		if got != tt.want {
			t.Fatalf("alignBytesToMSS(%d,%d)=%d want %d", tt.in, tt.mss, got, tt.want)
		}
	}
}

package packedwidth

import "testing"

func TestExactForMax(t *testing.T) {
	cases := []struct {
		max  uint64
		want int
	}{
		{0, 1},
		{1, 1},
		{3, 2},
		{(1 << 14) - 1, 14},
		{(1 << 15) - 1, 15},
		{(1 << 16) - 1, 16},
		{(1 << 18) - 1, 18},
		{(1 << 19) - 1, 19},
		{(1 << 20) - 1, 20},
	}
	for _, tc := range cases {
		if got := ExactForMax(tc.max); got != tc.want {
			t.Fatalf("ExactForMax(%d)=%d want=%d", tc.max, got, tc.want)
		}
	}
}

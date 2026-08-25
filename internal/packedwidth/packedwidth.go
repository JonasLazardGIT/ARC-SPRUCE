package packedwidth

import "math/bits"

// ExactForMax returns the minimum non-zero bit width required to encode max.
func ExactForMax(max uint64) int {
	if max == 0 {
		return 1
	}
	return bits.Len64(max)
}

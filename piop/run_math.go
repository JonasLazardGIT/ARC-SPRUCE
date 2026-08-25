package piop

import (
	"bytes"
	"math"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func elemEqual(f *kf.Field, a, b kf.Elem) bool {
	if len(a.Limb) != len(b.Limb) {
		return false
	}
	for i := range a.Limb {
		if a.Limb[i]%f.Q != b.Limb[i]%f.Q {
			return false
		}
	}
	return true
}

func logComb2Stable(n float64, k int) float64 {
	if k < 0 || float64(k) > n {
		return -1e18
	}
	if k == 0 || float64(k) == n {
		return 0
	}
	if k <= 64 {
		sum := 0.0
		for i := 0; i < k; i++ {
			sum += math.Log2(n-float64(i)) - math.Log2(float64(i+1))
		}
		return sum
	}
	return logComb2(n, k)
}

func equalByteSlices(a, b []byte) bool {
	return bytes.Equal(a, b)
}

package lvcs

import (
	"testing"

	"arc-spruce.invalid/artifact/internal/boundedcache"
)

func TestInterpolationPlanCacheEvictsAtCapacity(t *testing.T) {
	const modulus = uint64(101)
	interpolationPlanCache = boundedcache.New[string, *interpolationPlan](interpolationPlanCacheCapacity)
	originalPoints := []uint64{1, 2}
	original, err := getInterpolationPlan(originalPoints, 1, 1, modulus)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < interpolationPlanCacheCapacity; i++ {
		points := []uint64{1, uint64(i + 3)}
		if _, err := getInterpolationPlan(points, 1, 1, modulus); err != nil {
			t.Fatalf("plan %d: %v", i, err)
		}
	}
	rebuilt, err := getInterpolationPlan(originalPoints, 1, 1, modulus)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt == original {
		t.Fatal("oldest plan survived after the cache exceeded its capacity")
	}
}

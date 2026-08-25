package piop

import (
	"testing"

	"arc-spruce.invalid/artifact/internal/boundedcache"
)

func TestCanonicalRadixQGroupPlanCacheIsBounded(t *testing.T) {
	const q = uint64(1017857)
	canonicalRadixQGroupPlans = boundedcache.New[canonicalRadixQGroupKey, *canonicalRadixQGroupPlan](canonicalRadixQGroupPlanCapacity)
	first, err := canonicalRadixQGroupParamsCached(1, q)
	if err != nil {
		t.Fatal(err)
	}
	for count := 2; count <= canonicalRadixQGroupPlanCapacity+1; count++ {
		if _, err := canonicalRadixQGroupParamsCached(count, q); err != nil {
			t.Fatalf("group %d: %v", count, err)
		}
	}
	rebuilt, err := canonicalRadixQGroupParamsCached(1, q)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt == first {
		t.Fatal("least-recently-used radix plan was retained beyond cache capacity")
	}
}

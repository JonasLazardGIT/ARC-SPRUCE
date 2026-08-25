package piop

import (
	"sync"
	"testing"

	"arc-spruce.invalid/artifact/internal/boundedcache"
)

func TestSemanticInterpolationPlanCacheIsImmutableAndConcurrent(t *testing.T) {
	const q = uint64(1017857)
	points := make([]uint64, 97)
	for i := range points {
		points[i] = uint64(1009 + 7919*i)
	}
	plan, err := semanticInterpolationPlanCached(points, q)
	if err != nil {
		t.Fatal(err)
	}
	original := append([]uint64(nil), points...)
	points[0]++
	cached, err := semanticInterpolationPlanCached(original, q)
	if err != nil {
		t.Fatal(err)
	}
	if cached != plan {
		t.Fatal("equivalent point set did not reuse interpolation plan")
	}

	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, cacheErr := semanticInterpolationPlanCached(original, q)
			if cacheErr != nil {
				t.Errorf("cached plan: %v", cacheErr)
				return
			}
			if got != plan {
				t.Errorf("concurrent lookup returned a different plan")
			}
		}()
	}
	wg.Wait()
}

func TestSemanticInterpolationPlanCacheIsBounded(t *testing.T) {
	const q = uint64(1017857)
	semanticInterpolationCache = boundedcache.New[string, *interpolationPlan](semanticInterpolationCacheCapacity)
	firstPoints := []uint64{1, 2, 20}
	first, err := semanticInterpolationPlanCached(firstPoints, q)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < semanticInterpolationCacheCapacity; i++ {
		points := []uint64{1, uint64(100 + i), uint64(200 + i)}
		if _, err := semanticInterpolationPlanCached(points, q); err != nil {
			t.Fatalf("plan %d: %v", i, err)
		}
	}
	rebuilt, err := semanticInterpolationPlanCached(firstPoints, q)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt == first {
		t.Fatal("least-recently-used plan was retained beyond cache capacity")
	}
}

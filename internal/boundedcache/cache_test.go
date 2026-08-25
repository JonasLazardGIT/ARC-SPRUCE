package boundedcache

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCacheEvictsLeastRecentlyUsed(t *testing.T) {
	cache := New[int, int](2)
	for _, key := range []int{1, 2} {
		if _, err := cache.GetOrCreate(key, func() (int, error) { return key * 10, nil }); err != nil {
			t.Fatal(err)
		}
	}
	if value, err := cache.GetOrCreate(1, func() (int, error) {
		t.Fatal("rebuilt retained entry")
		return 0, nil
	}); err != nil || value != 10 {
		t.Fatalf("retained entry=(%d,%v) want (10,nil)", value, err)
	}
	if _, err := cache.GetOrCreate(3, func() (int, error) { return 30, nil }); err != nil {
		t.Fatal(err)
	}
	rebuilt := false
	if value, err := cache.GetOrCreate(2, func() (int, error) {
		rebuilt = true
		return 20, nil
	}); err != nil || value != 20 || !rebuilt {
		t.Fatalf("evicted entry=(%d,%v), rebuilt=%t", value, err, rebuilt)
	}
	if got := retainedEntryCount(cache); got != 2 {
		t.Fatalf("cache length=%d want 2", got)
	}
}

func TestCacheSuppressesConcurrentConstruction(t *testing.T) {
	cache := New[string, *int](2)
	var builds atomic.Int64
	start := make(chan struct{})
	results := make([]*int, 24)
	var wait sync.WaitGroup
	for i := range results {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			<-start
			value, err := cache.GetOrCreate("shared", func() (*int, error) {
				builds.Add(1)
				value := 7
				return &value, nil
			})
			if err != nil {
				t.Errorf("get or create: %v", err)
			}
			results[index] = value
		}(i)
	}
	close(start)
	wait.Wait()
	if builds.Load() != 1 {
		t.Fatalf("constructions=%d want 1", builds.Load())
	}
	for i := 1; i < len(results); i++ {
		if results[i] != results[0] {
			t.Fatalf("caller %d received a different value", i)
		}
	}
}

func TestCacheDoesNotRetainConstructionError(t *testing.T) {
	cache := New[int, int](1)
	wantErr := errors.New("build failed")
	if _, err := cache.GetOrCreate(1, func() (int, error) { return 0, wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("error=%v want %v", err, wantErr)
	}
	if got := retainedEntryCount(cache); got != 0 {
		t.Fatalf("failed entry retained: length=%d", got)
	}
	got, err := cache.GetOrCreate(1, func() (int, error) { return 9, nil })
	if err != nil || got != 9 {
		t.Fatalf("retry=(%d,%v) want (9,nil)", got, err)
	}
}

func retainedEntryCount[K comparable, V any](cache *Cache[K, V]) int {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return len(cache.entries)
}

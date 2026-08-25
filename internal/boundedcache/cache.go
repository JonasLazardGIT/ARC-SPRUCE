// Package boundedcache provides small, concurrency-safe LRU caches for
// immutable protocol preparation data.
package boundedcache

import (
	"container/list"
	"sync"
)

type entry[K comparable, V any] struct {
	key      K
	value    V
	err      error
	ready    chan struct{}
	building bool
}

// Cache is a fixed-entry-count LRU cache. Concurrent requests for a missing
// key share one construction. Waiting callers receive a construction error,
// but failed entries are removed from the cache.
//
// Values must be immutable after insertion. A builder must not call back into
// the same cache, because construction of a new key may wait for capacity.
type Cache[K comparable, V any] struct {
	mu       sync.Mutex
	capacity int
	entries  map[K]*list.Element
	order    list.List
}

// New returns an empty cache with the specified positive entry limit.
// Capacity is an internal, compile-time policy; an invalid value is therefore
// a programmer error.
func New[K comparable, V any](capacity int) *Cache[K, V] {
	if capacity <= 0 {
		panic("boundedcache: capacity must be positive")
	}
	return &Cache[K, V]{
		capacity: capacity,
		entries:  make(map[K]*list.Element, capacity),
	}
}

// GetOrCreate returns an existing value or constructs and caches one. At most
// one builder runs for a given key. The cache never contains more than its
// configured number of entries, including entries under construction.
func (c *Cache[K, V]) GetOrCreate(key K, build func() (V, error)) (V, error) {
	for {
		c.mu.Lock()
		if element := c.entries[key]; element != nil {
			c.order.MoveToFront(element)
			item := element.Value.(*entry[K, V])
			if !item.building {
				value, err := item.value, item.err
				c.mu.Unlock()
				return value, err
			}
			ready := item.ready
			c.mu.Unlock()
			<-ready
			return item.value, item.err
		}

		if len(c.entries) < c.capacity {
			item := &entry[K, V]{key: key, ready: make(chan struct{}), building: true}
			element := c.order.PushFront(item)
			c.entries[key] = element
			c.mu.Unlock()

			value, err := build()

			c.mu.Lock()
			item.value = value
			item.err = err
			item.building = false
			if err != nil {
				delete(c.entries, key)
				c.order.Remove(element)
			}
			close(item.ready)
			c.mu.Unlock()
			return value, err
		}

		// Prefer evicting the least-recently-used completed entry. If every
		// entry is still being constructed, wait for the oldest construction
		// rather than exceeding the hard bound.
		var victim *list.Element
		for element := c.order.Back(); element != nil; element = element.Prev() {
			if !element.Value.(*entry[K, V]).building {
				victim = element
				break
			}
		}
		if victim != nil {
			item := victim.Value.(*entry[K, V])
			delete(c.entries, item.key)
			c.order.Remove(victim)
			c.mu.Unlock()
			continue
		}
		oldest := c.order.Back().Value.(*entry[K, V])
		ready := oldest.ready
		c.mu.Unlock()
		<-ready
	}
}

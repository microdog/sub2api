// Package detectioncache bounds short-lived rule matches and model predictions.
package detectioncache

import (
	"container/list"
	"sync"
	"time"
)

// Cache is a byte-budgeted LRU of immutable, validated predictions. Entries
// expire from insertion, even when hot. It never takes ownership of inputs.
type Cache[V any] struct {
	mu      sync.Mutex
	limit   int
	used    int
	ttl     time.Duration
	order   list.List
	entries map[[32]byte]*list.Element
}

type entry[V any] struct {
	key     [32]byte
	value   V
	expires time.Time
	cost    int
}

func New[V any](maxBytes int, ttl time.Duration) *Cache[V] {
	return &Cache[V]{limit: maxBytes, ttl: ttl, entries: make(map[[32]byte]*list.Element)}
}

func (c *Cache[V]) remove(e *list.Element) {
	v, _ := e.Value.(*entry[V])
	delete(c.entries, v.key)
	c.order.Remove(e)
	c.used -= v.cost
}

func (c *Cache[V]) Get(key [32]byte) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		v, _ := e.Value.(*entry[V])
		if time.Now().Before(v.expires) {
			c.order.MoveToFront(e)
			return v.value, true
		}
		c.remove(e)
	}
	var zero V
	return zero, false
}

// Put charges for map/list metadata even for a negative result. The caller
// supplies the retained payload size including any backing buffers.
func (c *Cache[V]) Put(key [32]byte, value V, size int) {
	const overhead = 256
	if size < 0 || size > c.limit-overhead {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.entries[key]; old != nil {
		v, _ := old.Value.(*entry[V])
		if time.Now().Before(v.expires) {
			return // Racing scans of the same immutable input must not extend retention.
		}
		c.remove(old)
	}
	cost := size + overhead
	for c.used > c.limit-cost {
		c.remove(c.order.Back())
	}
	e := &entry[V]{key: key, value: value, expires: time.Now().Add(c.ttl), cost: cost}
	c.entries[key] = c.order.PushFront(e)
	c.used += cost
}

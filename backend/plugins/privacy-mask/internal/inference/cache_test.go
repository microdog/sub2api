package inference

import (
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
)

func TestWindowReuseIsolationAndBudget(t *testing.T) {
	a := Options{Partition: strings.Repeat("b", 64)}
	b := Options{Partition: strings.Repeat("c", 64)}
	batch := Options{Partition: a.Partition, Batching: true}
	ids := []int32{0, 300, 2}
	key := WindowKey(a, ids)
	other := WindowKey(b, ids)
	c := detectioncache.New[[]float32](1024, time.Minute)
	c.Put(key, nil, 256)
	for _, k := range [][32]byte{other, WindowKey(a, ids[:2]), WindowKey(batch, ids)} {
		if _, ok := c.Get(k); ok {
			t.Fatal("reused a window across scope, length or execution mode")
		}
	}
	c.Put(other, []float32{1}, 256)
	if v, ok := c.Get(key); !ok || v != nil {
		t.Fatal("a cached negative was not distinguishable from a miss")
	}
	c.Put(WindowKey(a, ids[:2]), []float32{2}, 256)
	if _, ok := c.Get(other); ok {
		t.Fatal("least recently used result survived capacity eviction")
	}
	c.Put(other, nil, 1025)
	if _, ok := c.Get(key); !ok {
		t.Fatal("oversize result displaced a valid prediction")
	}
	expired := detectioncache.New[int](1024, 0)
	expired.Put(key, 1, 1)
	if _, ok := expired.Get(key); ok {
		t.Fatal("expired prediction was reused")
	}
}

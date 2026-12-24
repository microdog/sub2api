package plugin

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/stretchr/testify/require"
)

func TestModelCacheCPUBatchDeduplicatesAcrossOriginalBoundaries(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	generation := inference.Generation("cpu")
	b.generation.Store(&generation)
	c.config.Inference.Batching = true
	store := cacheStore(t, c, newMemoryHost())
	var batches [][]string
	b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		batches = append(batches, req.Texts)
		results := cacheResults(req)
		for i := range req.Texts {
			results[0].Spans[i] = []inference.Span{{Start: 0, End: 1, Label: "private_person", Score: 1}}
		}
		return results, nil
	}
	texts := make([]string, 0, 257)
	for i := range 256 {
		if i == 128 {
			texts = append(texts, texts[0])
		}
		texts = append(texts, "Jane "+strconv.Itoa(i))
	}
	first, err := c.detect(t.Context(), texts, store)
	require.NoError(t, err)
	require.Len(t, batches, 2)
	require.Len(t, batches[0], 128)
	require.Len(t, batches[1], 128)
	require.Equal(t, "Jane 128", batches[1][0])
	require.Equal(t, first[0], first[128])
	second, err := c.detect(t.Context(), texts, store)
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.EqualValues(t, 2, b.calls.Load())
}

func TestModelCacheBatchGroupingRequiresKnownIndependentGeneration(t *testing.T) {
	for _, test := range []struct {
		name       string
		generation string
		model      string
		secondRows int
	}{
		{"CPU Guard", inference.Generation("cpu"), inference.Guard, 2},
		{"future Guard", strings.Repeat("a", 64), inference.Guard, 2},
		{"NVIDIA Guard", inference.Generation("nvidia"), inference.Guard, 1},
		{"Intel Guard", inference.Generation("intel"), inference.Guard, 1},
		{"CPU Filter", inference.Generation("cpu"), inference.Filter, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, b := cacheSettings(t, "memory", test.model)
			b.generation.Store(&test.generation)
			c.config.Inference.Batching = true
			store := cacheStore(t, c, newMemoryHost())
			var rows []int
			b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
				rows = append(rows, len(req.Texts))
				return cacheResults(req), nil
			}
			for _, texts := range [][]string{{"Jane", "Alice"}, {"Jane", "Bob"}, {"Jane", "Bob"}} {
				_, err := c.detect(t.Context(), texts, store)
				require.NoError(t, err)
			}
			require.Equal(t, []int{2, test.secondRows}, rows)
		})
	}
}

func TestModelCoalescingEqualCPUGroups(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	generation := inference.Generation("cpu")
	b.generation.Store(&generation)
	c.config.Inference.Batching = true
	store := cacheStore(t, c, newMemoryHost())
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	b.scan = func(ctx context.Context, req inference.Request) ([]inference.Result, error) {
		started <- struct{}{}
		select {
		case <-release:
			return cacheResults(req), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	first := cacheDetectAsync(c, t.Context(), []string{"Jane", "Alice"}, store)
	cacheReceive(t, started)
	work := &inference.Work{}
	waiter := &cacheLookupSignal{Context: inference.WithWork(t.Context(), work), work: work, ready: make(chan struct{})}
	second := cacheDetectAsync(c, waiter, []string{"Jane", "Alice", "Jane"}, store)
	cacheReceive(t, waiter.ready)
	release <- struct{}{}
	require.NoError(t, cacheReceive(t, first))
	require.NoError(t, cacheReceive(t, second))
	require.EqualValues(t, 1, b.calls.Load())
	_, _, joined, _ := c.models.cacheStats()
	require.EqualValues(t, 2, joined)
}

func TestModelCoalescingAdmittedCallsProgressAndWorkersStayBounded(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	store := cacheStore(t, c, newMemoryHost())
	started := make(chan struct{}, maxPredictionWorkers)
	release := make(chan struct{})
	defer close(release)
	b.scan = func(ctx context.Context, req inference.Request) ([]inference.Result, error) {
		if b.calls.Load() > maxPredictionWorkers {
			return nil, context.Canceled
		}
		started <- struct{}{}
		select {
		case <-release:
			return cacheResults(req), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	pending := make([]<-chan error, maxPredictionWorkers)
	for i := range pending {
		pending[i] = cacheDetectAsync(c, t.Context(), []string{"Jane " + strconv.Itoa(i)}, store)
	}
	for range pending {
		cacheReceive(t, started)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := c.detect(ctx, []string{"overflow"}, store)
	require.Error(t, err)
	require.EqualValues(t, maxPredictionWorkers, b.calls.Load())
	for range pending {
		release <- struct{}{}
	}
	for _, done := range pending {
		require.NoError(t, cacheReceive(t, done))
	}
}

func TestModelCoalescingNeverSharesFlightsAcrossSessions(t *testing.T) {
	host := newMemoryHost()
	first, b := cacheSettings(t, "memory")
	second, other := cacheSettings(t, "memory")
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	b.scan = func(ctx context.Context, req inference.Request) ([]inference.Result, error) {
		started <- struct{}{}
		select {
		case <-release:
			return cacheResults(req), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	pending := cacheDetectAsync(first, t.Context(), []string{"Jane"}, cacheStore(t, first, host))
	cacheReceive(t, started)
	_, err := second.detect(t.Context(), []string{"Jane"}, cacheStore(t, second, host))
	require.NoError(t, err)
	require.EqualValues(t, 1, other.calls.Load())
	release <- struct{}{}
	require.NoError(t, cacheReceive(t, pending))
}

func TestModelSharedCacheWarmEntriesBypassOffAndTestConfig(t *testing.T) {
	host := &predictionHost{memoryHost: newMemoryHost()}
	c, b := cacheSettings(t, "shared")
	store := cacheStore(t, c, host)
	_, err := c.detect(t.Context(), []string{"Jane"}, store)
	require.NoError(t, err)
	sets, gets := host.sets.Load(), host.gets.Load()
	b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		if req.Partition != "" {
			t.Error("cache bypass sent a nonempty native cache partition")
		}
		return cacheResults(req), nil
	}
	c.config.CacheMode = "off"
	for range 2 {
		_, err = c.detect(t.Context(), []string{"Jane"}, store)
		require.NoError(t, err)
	}
	c.config.CacheMode = "shared"
	for range 2 {
		_, err = c.detect(t.Context(), []string{"Jane"}, nil)
		require.NoError(t, err)
	}
	require.EqualValues(t, 5, b.calls.Load())
	require.Equal(t, sets, host.sets.Load())
	require.Equal(t, gets, host.gets.Load())
}

func TestModelSharedCacheStaleGenerationAndBatchDomainMiss(t *testing.T) {
	host := &predictionHost{memoryHost: newMemoryHost()}
	initial, _ := cacheSettings(t, "shared")
	_, err := initial.detect(t.Context(), []string{"Jane"}, cacheStore(t, initial, host))
	require.NoError(t, err)
	for _, change := range []string{"generation", "batching"} {
		c, b := cacheSettings(t, "shared")
		if change == "generation" {
			generation := inference.Generation("intel")
			b.generation.Store(&generation)
		} else {
			c.config.Inference.Batching = true
		}
		_, err := c.detect(t.Context(), []string{"Jane"}, cacheStore(t, c, host))
		require.NoError(t, err)
		require.EqualValues(t, 1, b.calls.Load())
	}
}

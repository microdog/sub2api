package plugin

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
	"github.com/Wei-Shaw/sub2api/pkg/masking"
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type cacheBackend struct {
	calls      atomic.Int64
	heads      atomic.Int64
	generation atomic.Pointer[string]
	headError  atomic.Bool
	scan       func(context.Context, inference.Request) ([]inference.Result, error)
}

func (b *cacheBackend) Generation(context.Context, []string) (string, error) {
	b.heads.Add(1)
	if b.headError.Load() {
		return "", errors.New("offline")
	}
	return *b.generation.Load(), nil
}

func (b *cacheBackend) Scan(ctx context.Context, req inference.Request) ([]inference.Result, error) {
	b.calls.Add(1)
	if b.scan != nil {
		return b.scan(ctx, req)
	}
	return cacheResults(req), nil
}

func (*cacheBackend) Close() {}

func cacheResults(req inference.Request) []inference.Result {
	results := make([]inference.Result, len(req.Models))
	for model, name := range req.Models {
		spans := make([][]inference.Span, len(req.Texts))
		for field := range spans {
			spans[field] = []inference.Span{}
		}
		results[model] = inference.Result{Model: name, Spans: spans}
	}
	return results
}

func cacheSettings(t *testing.T, mode string, names ...string) (*settings, *cacheBackend) {
	t.Helper()
	if len(names) == 0 {
		names = []string{inference.Guard}
	}
	models := make(map[string]float64, len(names))
	for _, name := range names {
		models[name] = 0.8
	}
	c := &settings{key: bytes.Repeat([]byte{1}, 32), config: Config{
		CacheMode: mode, Policy: masking.Policy{Personal: true}, MappingTTLSeconds: 86400,
		Inference: &modelConfig{Mode: "external", Models: models, TimeoutMS: 2000},
	}}
	b := &cacheBackend{}
	generation := inference.Generation("nvidia")
	b.generation.Store(&generation)
	c.models = newSession(c.config.Inference)
	c.models.scanner = b
	c.models.start.Do(func() {})
	close(c.models.ready)
	t.Cleanup(c.models.cancel)
	return c, b
}

func cacheStore(t *testing.T, c *settings, client pluginv1.HostServiceClient, identity ...int64) *mappingStore {
	t.Helper()
	id := &pluginv1.ContentRequestStart{UserId: 1, ApiKeyId: 2, GroupId: 3}
	if len(identity) == 3 {
		id.UserId, id.ApiKeyId, id.GroupId = identity[0], identity[1], identity[2]
	}
	store, _, err := newMappingStore(t.Context(), client, c, id)
	require.NoError(t, err)
	return store
}

func cacheReceive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case value := <-ch:
		return value
	case <-timer.C:
		t.Fatal("cache operation did not finish")
		var zero T
		return zero
	}
}

func cacheDetectAsync(c *settings, ctx context.Context, texts []string, store *mappingStore) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := c.detect(ctx, texts, store)
		done <- err
	}()
	return done
}

func TestModelCacheDedupReappliesThresholdsAndPolicy(t *testing.T) {
	c, b := cacheSettings(t, "memory", inference.Guard, inference.Filter)
	store := cacheStore(t, c, newMemoryHost())
	b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		if len(req.Texts) != 1 || req.Partition != store.partition || req.Generation != *b.generation.Load() {
			return nil, errors.New("incorrect deduplicated request")
		}
		results := cacheResults(req)
		results[0].Spans[0] = []inference.Span{{Start: 0, End: 4, Label: "private_person", Score: 0.6}}
		results[1].Spans[0] = []inference.Span{{Start: 5, End: 8, Label: "private_date", Score: 0.9}}
		return results, nil
	}
	texts := make([]string, inference.MaxTexts+2)
	for i := range texts {
		texts[i] = "Jane Doe"
	}
	first, err := c.detect(t.Context(), texts, store)
	require.NoError(t, err)
	for _, detections := range first {
		require.Equal(t, []masking.Detection{{Start: 5, End: 8, Kind: "date"}}, detections)
	}
	updated := *c
	model := *c.config.Inference
	model.Models = map[string]float64{inference.Guard: 0.5, inference.Filter: 0.95}
	updated.config.Inference = &model
	updated.configureModels(c)
	require.Same(t, c.models, updated.models)
	second, err := updated.detect(t.Context(), []string{"Jane Doe"}, store)
	require.NoError(t, err)
	require.Equal(t, [][]masking.Detection{{{Start: 0, End: 4, Kind: "person"}}}, second)
	updated.config.Policy = masking.Policy{Secrets: true}
	third, err := updated.detect(t.Context(), []string{"Jane Doe"}, store)
	require.NoError(t, err)
	require.Empty(t, third[0])
	require.EqualValues(t, 1, b.calls.Load())
	require.EqualValues(t, 3, b.heads.Load())
	hits, misses, joined, shared := c.models.cacheStats()
	require.EqualValues(t, 2, hits)
	require.EqualValues(t, 1, misses)
	require.Zero(t, joined)
	require.Zero(t, shared)
}

func TestModelCacheIsolationAndGeneration(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	host := newMemoryHost()
	for _, identity := range [][]int64{{1, 2, 3}, {4, 2, 3}, {1, 5, 3}, {1, 2, 6}} {
		store := cacheStore(t, c, host, identity...)
		for range 2 {
			result, err := c.detect(t.Context(), []string{"Jane"}, store)
			require.NoError(t, err)
			require.Empty(t, result[0])
		}
	}
	require.EqualValues(t, 4, b.calls.Load())
	store := cacheStore(t, c, host)
	generation := inference.Generation("intel")
	b.generation.Store(&generation)
	_, err := c.detect(t.Context(), []string{"Jane"}, store)
	require.NoError(t, err)
	require.EqualValues(t, 5, b.calls.Load())
	c.config.Inference.Batching = true
	_, err = c.detect(t.Context(), []string{"Jane"}, store)
	require.NoError(t, err)
	require.EqualValues(t, 6, b.calls.Load())
	store.partition = strings.Repeat("f", 64)
	_, err = c.detect(t.Context(), []string{"Jane"}, store)
	require.NoError(t, err)
	require.EqualValues(t, 7, b.calls.Load())
	for _, invalid := range []string{"", strings.Repeat("F", 64), strings.Repeat("0", 63)} {
		b.generation.Store(&invalid)
		result, err := c.detect(t.Context(), []string{"Jane"}, store)
		require.Error(t, err)
		require.Nil(t, result)
	}
	b.headError.Store(true)
	_, err = c.detect(t.Context(), []string{"Jane"}, store)
	require.Error(t, err)
	require.EqualValues(t, 7, b.calls.Load())
}

func TestModelCacheOffAndNilStoreStillDedup(t *testing.T) {
	for _, mode := range []string{"off", "memory", "shared"} {
		t.Run(mode, func(t *testing.T) {
			c, b := cacheSettings(t, mode)
			c.config.Inference.Batching = true
			var store *mappingStore
			if mode == "off" {
				store = cacheStore(t, c, newMemoryHost())
			}
			b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
				if len(req.Texts) != 1 || req.Partition != "" || !req.Batching {
					return nil, errors.New("bypass changed request options or lost deduplication")
				}
				return cacheResults(req), nil
			}
			for range 2 {
				_, err := c.detect(t.Context(), []string{"Jane", "Jane"}, store)
				require.NoError(t, err)
			}
			require.EqualValues(t, 2, b.calls.Load())
		})
	}
}

func TestModelCacheRejectsMalformedCompleteResults(t *testing.T) {
	cases := map[string]func([]inference.Result) []inference.Result{
		"missing model":  func(r []inference.Result) []inference.Result { return r[:1] },
		"model order":    func(r []inference.Result) []inference.Result { r[0], r[1] = r[1], r[0]; return r },
		"null spans":     func(r []inference.Result) []inference.Result { r[1].Spans[0] = nil; return r },
		"missing field":  func(r []inference.Result) []inference.Result { r[0].Spans = r[0].Spans[:0]; return r },
		"unknown label":  func(r []inference.Result) []inference.Result { r[0].Spans[0][0].Label = "unknown"; return r },
		"out of bounds":  func(r []inference.Result) []inference.Result { r[0].Spans[0][0].End = 50; return r },
		"utf8 offset":    func(r []inference.Result) []inference.Result { r[0].Spans[0][0].Start = 1; return r },
		"nan score":      func(r []inference.Result) []inference.Result { r[0].Spans[0][0].Score = math.NaN(); return r },
		"negative score": func(r []inference.Result) []inference.Result { r[0].Spans[0][0].Score = -0.1; return r },
	}
	for name, corrupt := range cases {
		t.Run(name, func(t *testing.T) {
			c, b := cacheSettings(t, "memory", inference.Guard, inference.Filter)
			store := cacheStore(t, c, newMemoryHost())
			b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
				r := cacheResults(req)
				r[0].Spans[0] = []inference.Span{{Start: 0, End: 2, Label: "private_person", Score: 0.1}}
				return corrupt(r), nil
			}
			for range 2 {
				result, err := c.detect(t.Context(), []string{"éJane"}, store)
				require.Error(t, err)
				require.Nil(t, result)
			}
			require.EqualValues(t, 2, b.calls.Load())
		})
	}
}

func TestModelCacheRawSpanLimitsIncludeAllModelsAndDuplicates(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		models []string
		fields int
		spans  int
		unique bool
	}{
		{"duplicates", []string{inference.Guard}, 129, 128, false},
		{"CPU batch duplicates", []string{inference.Guard}, 129, 128, false},
		{"all models", []string{inference.Guard, inference.Filter}, 1, inference.MaxSpans/2 + 1, false},
		{"across batches", []string{inference.Guard}, 129, 128, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			c, b := cacheSettings(t, "memory", scenario.models...)
			if scenario.name == "CPU batch duplicates" {
				c.config.Inference.Batching = true
				generation := inference.Generation("cpu")
				b.generation.Store(&generation)
			}
			store := cacheStore(t, c, newMemoryHost())
			b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
				results := cacheResults(req)
				for m := range results {
					for f := range results[m].Spans {
						spans := make([]inference.Span, scenario.spans)
						for i := range spans {
							spans[i] = inference.Span{Start: 0, End: 1, Label: "private_person", Score: 0.01}
						}
						results[m].Spans[f] = spans
					}
				}
				return results, nil
			}
			texts := make([]string, scenario.fields)
			for i := range texts {
				texts[i] = "Jane"
				if scenario.unique {
					texts[i] += strconv.Itoa(i)
				}
			}
			result, err := c.detect(t.Context(), texts, store)
			if scenario.name == "all models" {
				// Combined model spans exceed the wire limit during validation.
				typed := requireDetectFailure(t, err, "predict_failed")
				require.ErrorIs(t, typed.cause, masking.ErrDetection)
			} else {
				_ = requireDetectFailure(t, err, "prediction_limit")
			}
			require.Nil(t, result)
			if scenario.name == "duplicates" {
				// This must fail identically after warming the valid per-field
				// cache. Low scores never exempt occurrences from the cap.
				_, err = c.detect(t.Context(), texts, store)
				require.Error(t, err)
				require.EqualValues(t, 1, b.calls.Load())
			}
		})
	}
}

func TestModelBatchLimitsRemainBoundedAfterDedup(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	store := cacheStore(t, c, newMemoryHost())
	var sizes []int
	b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		if inference.ValidateRequest(req) != nil {
			return nil, errors.New("batch exceeded detector limits")
		}
		sizes = append(sizes, len(req.Texts))
		return cacheResults(req), nil
	}
	texts := make([]string, 129)
	for i := range texts {
		texts[i] = "Jane " + strconv.Itoa(i)
	}
	_, err := c.detect(t.Context(), texts, store)
	require.NoError(t, err)
	require.Equal(t, []int{128, 1}, sizes)
	sizes = nil
	large := strings.Repeat("x", inference.MaxBytes/2)
	_, err = c.detect(t.Context(), []string{large + "1", large + "2", large + "3"}, store)
	require.NoError(t, err)
	require.Equal(t, []int{1, 1, 1}, sizes)
	for _, invalid := range []string{"", string([]byte{0xff}), strings.Repeat("x", inference.MaxBytes+1)} {
		_, err = c.detect(t.Context(), []string{invalid}, store)
		require.Error(t, err)
	}
}

func TestModelCacheTTLAndByteBudget(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		bytes int
		ttl   time.Duration
	}{
		{"expired", 32 << 20, -time.Second},
		{"over budget", 256, time.Hour},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			c, b := cacheSettings(t, "memory")
			c.models.cache = detectioncache.New[*predictionSet](scenario.bytes, scenario.ttl)
			store := cacheStore(t, c, newMemoryHost())
			for range 2 {
				_, err := c.detect(t.Context(), []string{"Jane"}, store)
				require.NoError(t, err)
			}
			require.EqualValues(t, 2, b.calls.Load())
		})
	}
}

func TestModelCoalescingPartialOverlapStartsOwnedWorkBeforeWaiting(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	store := cacheStore(t, c, newMemoryHost())
	started := make(chan []string, 2)
	release := make(chan struct{})
	defer close(release)
	b.scan = func(ctx context.Context, req inference.Request) ([]inference.Result, error) {
		started <- req.Texts
		if req.Texts[0] == "Jane" {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return cacheResults(req), nil
	}
	first := cacheDetectAsync(c, t.Context(), []string{"Jane", "Alice"}, store)
	require.Equal(t, []string{"Jane", "Alice"}, cacheReceive(t, started))
	second := cacheDetectAsync(c, t.Context(), []string{"Alice", "Bob"}, store)
	require.Equal(t, []string{"Bob"}, cacheReceive(t, started))
	// A channel send releases only the blocked first scan. The deferred close
	// also unblocks it if an assertion aborts this test.
	release <- struct{}{}
	require.NoError(t, cacheReceive(t, first))
	require.NoError(t, cacheReceive(t, second))
	require.EqualValues(t, 2, b.calls.Load())
	_, _, joined, _ := c.models.cacheStats()
	require.EqualValues(t, 1, joined)
}

// RecordLookup reads the Work value only after a caller has joined a flight.
// This signals that exact point without polling or scheduler-dependent sleeps.
type cacheLookupSignal struct {
	context.Context
	work  *inference.Work
	ready chan struct{}
	once  sync.Once
}

func (c *cacheLookupSignal) Value(key any) any {
	value := c.Context.Value(key)
	if work, ok := value.(*inference.Work); ok && work == c.work {
		c.once.Do(func() { close(c.ready) })
	}
	return value
}

func TestModelCoalescingCancellationKeepsOtherCallerAlive(t *testing.T) {
	for _, cancelOwner := range []bool{true, false} {
		t.Run(strconv.FormatBool(cancelOwner), func(t *testing.T) {
			c, b := cacheSettings(t, "memory")
			store := cacheStore(t, c, newMemoryHost())
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			defer close(release)
			ownerWork := &inference.Work{}
			b.scan = func(ctx context.Context, req inference.Request) ([]inference.Result, error) {
				inference.RecordForward(ctx, 1, 7)
				started <- struct{}{}
				select {
				case <-release:
					return cacheResults(req), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			ownerCtx, cancelFirst := context.WithCancel(inference.WithWork(t.Context(), ownerWork))
			defer cancelFirst()
			first := cacheDetectAsync(c, ownerCtx, []string{"Jane"}, store)
			cacheReceive(t, started)
			waiterWork := &inference.Work{}
			waiter := &cacheLookupSignal{Context: inference.WithWork(t.Context(), waiterWork), work: waiterWork, ready: make(chan struct{})}
			waiterCtx, cancelSecond := context.WithCancel(waiter)
			defer cancelSecond()
			second := cacheDetectAsync(c, waiterCtx, []string{"Jane"}, store)
			cacheReceive(t, waiter.ready)
			canceled, live := first, second
			if cancelOwner {
				cancelFirst()
			} else {
				cancelSecond()
				canceled, live = second, first
			}
			require.Error(t, cacheReceive(t, canceled))
			release <- struct{}{}
			require.NoError(t, cacheReceive(t, live))
			require.EqualValues(t, 1, b.calls.Load())
			require.EqualValues(t, 1, ownerWork.Forwards.Load())
			require.EqualValues(t, len("Jane"), waiterWork.HitBytes.Load())
		})
	}
}

func TestModelCoalescingAbandonsCanceledAndRetiredSessions(t *testing.T) {
	for _, retire := range []bool{false, true} {
		t.Run(strconv.FormatBool(retire), func(t *testing.T) {
			c, b := cacheSettings(t, "memory")
			store := cacheStore(t, c, newMemoryHost())
			started, canceled := make(chan struct{}, 1), make(chan struct{}, 1)
			b.scan = func(ctx context.Context, req inference.Request) ([]inference.Result, error) {
				if b.calls.Load() == 1 {
					started <- struct{}{}
					<-ctx.Done()
					canceled <- struct{}{}
					return nil, ctx.Err()
				}
				return cacheResults(req), nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := cacheDetectAsync(c, ctx, []string{"Jane"}, store)
			cacheReceive(t, started)
			if retire {
				c.models.cancel()
			} else {
				cancel()
			}
			require.Error(t, cacheReceive(t, first))
			cacheReceive(t, canceled)
			if !retire {
				_, err := c.detect(t.Context(), []string{"Jane"}, store)
				require.NoError(t, err)
				require.EqualValues(t, 2, b.calls.Load())
			}
		})
	}
}

func TestModelCacheCPUBatchPreservesOrderedPeerGroup(t *testing.T) {
	c, b := cacheSettings(t, "memory")
	generation := inference.Generation("cpu")
	b.generation.Store(&generation)
	c.config.Inference.Batching = true
	store := cacheStore(t, c, newMemoryHost())
	b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		if len(req.Texts) != 2 || !req.Batching {
			return nil, errors.New("CPU batch group was repacked")
		}
		results := cacheResults(req)
		results[0].Spans[0] = []inference.Span{{Start: 0, End: len(req.Texts[1])%4 + 1, Label: "private_person", Score: 1}}
		return results, nil
	}
	for _, test := range []struct {
		texts []string
		end   int
		calls int64
	}{
		{[]string{"Jane", "Alice", "Jane"}, 2, 1},
		{[]string{"Jane", "Alice"}, 2, 1},
		{[]string{"Jane", "Bo"}, 3, 2},
		{[]string{"Alice", "Jane"}, 1, 3},
	} {
		results, err := c.detect(t.Context(), test.texts, store)
		require.NoError(t, err)
		require.Equal(t, test.end, results[0][0].End)
		require.Equal(t, test.calls, b.calls.Load())
	}
}

// Count only inference-cache host operations, keeping the existing mapping
// fixture's storage behavior available to production entry-point tests.
type predictionHost struct {
	*memoryHost
	gets atomic.Int64
	sets atomic.Int64
	slow bool
}

func (h *predictionHost) KVGet(ctx context.Context, request *pluginv1.KVGetRequest, options ...grpc.CallOption) (*pluginv1.KVGetResponse, error) {
	if request.Namespace == predictionNamespace {
		h.gets.Add(1)
		if h.slow {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	return h.memoryHost.KVGet(ctx, request, options...)
}

func (h *predictionHost) KVSet(ctx context.Context, request *pluginv1.KVSetRequest, options ...grpc.CallOption) (*pluginv1.KVSetResponse, error) {
	if request.Namespace == predictionNamespace {
		h.sets.Add(1)
	}
	return h.memoryHost.KVSet(ctx, request, options...)
}

func TestModelSharedCacheRestartWarmAndReplayDoesNotRefresh(t *testing.T) {
	host := &predictionHost{memoryHost: newMemoryHost()}
	first, backend := cacheSettings(t, "shared", inference.Guard, inference.Filter)
	store := cacheStore(t, first, host)
	backend.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
		results := cacheResults(req)
		results[0].Spans[0] = []inference.Span{{Start: 0, End: 4, Label: "private_person", Score: 0.9}}
		return results, nil
	}
	want, err := first.detect(t.Context(), []string{"Jane", "nobody"}, store)
	require.NoError(t, err)
	require.EqualValues(t, 1, backend.calls.Load())
	require.EqualValues(t, 2, host.sets.Load())
	ciphertexts := make(map[string][]byte)
	for key, value := range host.values {
		require.Len(t, strings.TrimPrefix(key, predictionNamespace+"/"), 4)
		require.LessOrEqual(t, len(value), maxSharedPrediction)
		require.NotContains(t, string(value), "Jane")
		require.NotContains(t, string(value), "private_person")
		require.EqualValues(t, 3600, host.ttls[key])
		ciphertexts[key] = bytes.Clone(value)
	}
	second, restarted := cacheSettings(t, "shared", inference.Guard, inference.Filter)
	got, err := second.detect(t.Context(), []string{"Jane", "nobody"}, cacheStore(t, second, host))
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Zero(t, restarted.calls.Load())
	require.EqualValues(t, 2, host.sets.Load())
	require.Equal(t, ciphertexts, host.values)
	_, _, _, shared := second.models.cacheStats()
	require.EqualValues(t, 2, shared)
	// Model selection and tenant scope must also survive a process restart.
	for _, identity := range [][]int64{{9, 2, 3}, {1, 8, 3}, {1, 2, 7}} {
		isolated, b := cacheSettings(t, "shared", inference.Guard, inference.Filter)
		_, err = isolated.detect(t.Context(), []string{"Jane"}, cacheStore(t, isolated, host, identity...))
		require.NoError(t, err)
		require.EqualValues(t, 1, b.calls.Load())
	}
	changedModels, selected := cacheSettings(t, "shared", inference.Guard)
	_, err = changedModels.detect(t.Context(), []string{"Jane"}, cacheStore(t, changedModels, host))
	require.NoError(t, err)
	require.EqualValues(t, 1, selected.calls.Load())
}

func TestModelSharedCacheCorruptionExpiryAndValidationAreMisses(t *testing.T) {
	for _, scenario := range []string{"corrupt", "expired", "invalid result", "null negative", "collision", "oversized"} {
		t.Run(scenario, func(t *testing.T) {
			host := &predictionHost{memoryHost: newMemoryHost()}
			c, b := cacheSettings(t, "shared")
			store := cacheStore(t, c, host)
			req := inference.Request{Models: c.models.names, Generation: *b.generation.Load(), Options: inference.Options{Partition: store.partition}}
			unit := predictionUnit{key: predictionKey(req, []string{"Jane"}, store.cacheKey, false), texts: []string{"Jane"}}
			shared := newSharedPredictions(store)
			value := &predictionSet{Results: cacheResults(inference.Request{Models: c.models.names, Texts: unit.texts})}
			if scenario == "expired" {
				shared.now = func() time.Time { return time.Now().Add(-sharedPredictionTTL - time.Second) }
			}
			if scenario == "invalid result" {
				value.Results[0].Spans[0] = []inference.Span{{Start: 0, End: 1, Label: "unsupported", Score: 1}}
			}
			if scenario == "null negative" {
				value.Results[0].Spans[0] = nil
			}
			if scenario == "collision" {
				unit.key[31] ^= 1 // same deterministic slot, different full AAD
			}
			shared.put(t.Context(), unit, value)
			slot := host.storageKey(predictionNamespace, sharedPredictionSlot(unit.key))
			if scenario == "corrupt" {
				host.values[slot][len(host.values[slot])-1] ^= 1
			}
			if scenario == "oversized" {
				host.values[slot] = make([]byte, maxSharedPrediction+1)
			}
			results, err := c.detect(t.Context(), []string{"Jane"}, store)
			require.NoError(t, err)
			require.Empty(t, results[0])
			require.EqualValues(t, 1, b.calls.Load())
		})
	}
}

func TestModelSharedCacheUnavailableAndBoundedHostWork(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(strconv.FormatBool(slow), func(t *testing.T) {
			host := &predictionHost{memoryHost: newMemoryHost(), slow: slow}
			host.fail = !slow
			c, b := cacheSettings(t, "shared")
			_, err := c.detect(t.Context(), []string{"Jane", "Alice", "Bob"}, cacheStore(t, c, host))
			require.NoError(t, err)
			require.EqualValues(t, 1, b.calls.Load())
			require.EqualValues(t, 1, host.gets.Load())
			require.Zero(t, host.sets.Load())
		})
	}
	t.Run("operation budget", func(t *testing.T) {
		host := &predictionHost{memoryHost: newMemoryHost()}
		c, _ := cacheSettings(t, "shared")
		store := cacheStore(t, c, host)
		shared := newSharedPredictions(store)
		for i := range maxSharedOperations + 5 {
			unit := predictionUnit{key: [32]byte{byte(i), byte(i >> 8)}, texts: []string{"Jane"}}
			shared.get(t.Context(), inference.Request{}, unit)
		}
		require.EqualValues(t, maxSharedOperations, host.gets.Load())
	})
	t.Run("oversized predictions stay local", func(t *testing.T) {
		host := &predictionHost{memoryHost: newMemoryHost()}
		c, b := cacheSettings(t, "shared")
		b.scan = func(_ context.Context, req inference.Request) ([]inference.Result, error) {
			results := cacheResults(req)
			results[0].Spans[0] = make([]inference.Span, 100)
			for i := range results[0].Spans[0] {
				results[0].Spans[0][i] = inference.Span{Start: 0, End: 4, Label: "private_person", Score: 1}
			}
			return results, nil
		}
		_, err := c.detect(t.Context(), []string{"Jane"}, cacheStore(t, c, host))
		require.NoError(t, err)
		require.Zero(t, host.sets.Load())
	})
}

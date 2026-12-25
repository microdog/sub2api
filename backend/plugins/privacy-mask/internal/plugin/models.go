package plugin

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
	"github.com/Wei-Shaw/sub2api/pkg/masking"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

type modelConfig struct {
	Mode       string             `json:"mode"`
	Models     map[string]float64 `json:"models"`
	TimeoutMS  int                `json:"timeout_ms"`
	CPUThreads int                `json:"cpu_threads,omitempty"`
	Batching   bool               `json:"batching,omitempty"`
}

func (m *modelConfig) normalize(policy masking.Policy) error {
	if m == nil {
		return nil
	}
	if m.Mode != "internal" && m.Mode != "external" {
		return errors.New("choose internal or external inference")
	}
	if m.Mode == "internal" && !detectors.NativeSupported {
		return errors.New("internal inference is unavailable in this external-only build")
	}
	if err := inference.ValidateModels(slices.Sorted(maps.Keys(m.Models))); err != nil {
		return errors.New("select AstrLink Guard, Privacy Filter or both")
	}
	if !slices.ContainsFunc(masking.Categories(), func(category masking.Category) bool {
		return policy.Enabled(category.Kind) && slices.ContainsFunc(category.Models, func(model string) bool {
			_, selected := m.Models[model]
			return selected
		})
	}) {
		return errors.New("enable a category supported by the selected models or choose rules only")
	}
	for _, score := range m.Models {
		if !(score > 0 && score <= 1) {
			return errors.New("model confidence thresholds must be greater than zero and at most one")
		}
	}
	if m.TimeoutMS == 0 {
		m.TimeoutMS = 30000
	}
	if m.TimeoutMS < 100 || m.TimeoutMS > 120000 {
		return errors.New("inference timeout must be between 100 and 120000 milliseconds")
	}
	if m.CPUThreads < 0 || m.CPUThreads > 256 || (m.Mode == "external" && m.CPUThreads != 0) {
		return errors.New("set CPU threads only for internal inference, between 0 and 256")
	}
	return nil
}

// detectError preserves the stage that failed while still matching
// masking.ErrDetection, which the masking engine replaces detector errors with.
type detectError struct {
	reason string
	cause  error
}

func (e *detectError) Error() string {
	if e.cause != nil {
		return "privacy detection failed (" + e.reason + "): " + e.cause.Error()
	}
	return "privacy detection failed (" + e.reason + ")"
}

func (e *detectError) Is(target error) bool {
	return target == masking.ErrDetection
}

func (e *detectError) Unwrap() error {
	return e.cause
}

type backend interface {
	inference.Scanner
	Generation(context.Context, []string) (string, error)
	Close()
}

// The host stages the previous saved configuration before applying the new
// one, even when turning inference off. Loading during ApplyConfig would make
// a broken previous deployment impossible to repair. First use (including
// TestConfig) starts one warm-up shared by all requests in this generation.
type modelSession struct {
	names   []string
	start   sync.Once
	ready   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	scanner backend
	// loadErr is written by load before close(ready) and read only after
	// <-ready, so a plain field is safe without synchronization.
	loadErr error
	state   atomic.Pointer[string]

	cache   *detectioncache.Cache[*predictionSet]
	cacheMu sync.Mutex
	flights map[[32]byte]*predictionFlight
	slots   chan struct{}
	hits    atomic.Uint64
	misses  atomic.Uint64
	joined  atomic.Uint64
	shared  atomic.Uint64
}

func newSession(m *modelConfig) *modelSession {
	ctx, cancel := context.WithCancel(context.Background())
	s := &modelSession{
		names: slices.Sorted(maps.Keys(m.Models)), ready: make(chan struct{}), ctx: ctx, cancel: cancel,
		cache:   detectioncache.New[*predictionSet](32<<20, 10*time.Minute),
		flights: make(map[[32]byte]*predictionFlight), slots: make(chan struct{}, maxPredictionWorkers),
	}
	s.setState("untested")
	return s
}

func (s *modelSession) cacheStats() (hits, misses, joined, shared uint64) {
	return s.hits.Load(), s.misses.Load(), s.joined.Load(), s.shared.Load()
}

func (s *modelSession) setState(state string) {
	if old := s.state.Load(); old == nil || *old != state {
		s.state.Store(&state)
	}
}

func (s *modelSession) failedLoad() bool {
	select {
	case <-s.ready:
		return s.scanner == nil
	default:
		return false
	}
}

func (s *modelSession) load(m *modelConfig) {
	s.setState("loading")
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	scanner, err := openBackend(ctx, m, s.names)
	cancel()
	if err != nil {
		s.loadErr = err
		s.setState("unavailable")
		close(s.ready)
		return
	}
	s.scanner = scanner
	close(s.ready)
	<-s.ctx.Done()
	scanner.Close()
}

// Thresholds and request options do not change the loaded weights. Reusing
// this session also preserves its bounded cache when only policy changes.
func (c *settings) configureModels(previous *settings) {
	m := c.config.Inference
	if previous != nil && previous.models != nil {
		old := previous.config.Inference
		if m != nil && old.Mode == m.Mode && old.CPUThreads == m.CPUThreads && slices.Equal(previous.models.names, slices.Sorted(maps.Keys(m.Models))) && !previous.models.failedLoad() {
			c.models = previous.models
			return
		}
		previous.models.cancel()
	}
	if m != nil {
		c.models = newSession(m)
	}
}

func (c *settings) detect(parent context.Context, texts []string, store *mappingStore) ([][]masking.Detection, error) {
	m, session := c.config.Inference, c.models
	if session == nil {
		return nil, &detectError{reason: "model_session_missing"}
	}
	if session.ctx.Err() != nil {
		return nil, &detectError{reason: "model_session_closed"}
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(m.TimeoutMS)*time.Millisecond)
	defer cancel()
	session.start.Do(func() { go session.load(m) })
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-session.ctx.Done():
		return nil, &detectError{reason: "model_session_closed"}
	case <-session.ready:
	}
	if session.scanner == nil {
		return nil, &detectError{reason: "model_load_failed", cause: session.loadErr}
	}
	generation, err := session.scanner.Generation(ctx, session.names)
	if err != nil {
		if parent.Err() == nil {
			session.setState("unavailable")
		}
		return nil, &detectError{reason: "generation_check_failed", cause: err}
	}
	if !inference.ValidDigest(generation) {
		if parent.Err() == nil {
			session.setState("unavailable")
		}
		return nil, &detectError{reason: "generation_invalid"}
	}
	for _, text := range texts {
		if len(text) == 0 || len(text) > inference.MaxBytes || !utf8.ValidString(text) {
			return nil, &detectError{reason: "invalid_text"}
		}
	}
	caching := store != nil && c.config.CacheMode != "off" && len(store.cacheKey) == 32 && inference.ValidDigest(store.partition)
	var key []byte
	req := inference.Request{Models: session.names, Generation: generation, Options: inference.Options{Batching: m.Batching}}
	if caching {
		key = store.cacheKey
		req.Partition = store.partition
	}
	var shared *sharedPredictions
	if caching && c.config.CacheMode == "shared" {
		shared = newSharedPredictions(store)
	}
	// CPU Guard's dynamic quantization can depend on its batch peers. Such a
	// batch is a single reuse unit, including its ordered deduplicated fields.
	grouped := m.Batching && slices.Contains(session.names, inference.Guard) && generation != intelBatchGeneration && generation != nvidiaBatchGeneration
	predictions, err := session.predict(ctx, req, texts, key, shared, grouped)
	if err != nil {
		if parent.Err() == nil && ctx.Err() == nil {
			session.setState("unavailable")
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var typed *detectError
		if errors.As(err, &typed) {
			return nil, err
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, &detectError{reason: "predict_failed", cause: err}
	}
	detections := make([][]masking.Detection, len(texts))
	for i, spans := range predictions {
		for model, modelSpans := range spans {
			name := session.names[model]
			for _, span := range modelSpans {
				kind := inference.Kind(name, span.Label)
				minimum, ok := c.config.Policy.Thresholds[kind]
				if !ok {
					minimum = m.Models[name]
				}
				if span.Score < minimum || !c.config.Policy.Enabled(kind) {
					continue
				}
				detections[i] = append(detections[i], masking.Detection{Start: span.Start, End: span.End, Kind: kind})
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session.setState("ready")
	return detections, nil
}

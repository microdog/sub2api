package plugin

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

type modelConfig struct {
	Mode       string             `json:"mode"`
	Models     map[string]float64 `json:"models"`
	TimeoutMS  int                `json:"timeout_ms"`
	CPUThreads int                `json:"cpu_threads,omitempty"`
}

func (m *modelConfig) normalize(policy masking.Policy) error {
	if m == nil {
		return nil
	}
	if m.Mode != "internal" && m.Mode != "external" {
		return errors.New("Choose internal or external inference")
	}
	if m.Mode == "internal" && !detectors.NativeSupported {
		return errors.New("Internal inference is unavailable in this external-only build")
	}
	if !policy.Secrets && !policy.Personal {
		return errors.New("Enable secrets or personal data detection when using a model")
	}
	if err := inference.ValidateModels(slices.Sorted(maps.Keys(m.Models))); err != nil {
		return errors.New("Select AstrLink Guard, Privacy Filter or both")
	}
	for _, score := range m.Models {
		if !(score > 0 && score <= 1) {
			return errors.New("Model confidence thresholds must be greater than zero and at most one")
		}
	}
	if m.TimeoutMS == 0 {
		m.TimeoutMS = 30000
	}
	if m.TimeoutMS < 100 || m.TimeoutMS > 120000 {
		return errors.New("Inference timeout must be between 100 and 120000 milliseconds")
	}
	if m.CPUThreads < 0 || m.CPUThreads > 256 || (m.Mode == "external" && m.CPUThreads != 0) {
		return errors.New("Set CPU threads only for internal inference, between 0 and 256")
	}
	return nil
}

type backend interface {
	inference.Scanner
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
	state   atomic.Pointer[string]
}

func newSession(m *modelConfig) *modelSession {
	ctx, cancel := context.WithCancel(context.Background())
	s := &modelSession{names: slices.Sorted(maps.Keys(m.Models)), ready: make(chan struct{}), ctx: ctx, cancel: cancel}
	s.setState("untested")
	return s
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
		s.setState("unavailable")
		close(s.ready)
		return
	}
	s.scanner = scanner
	close(s.ready)
	<-s.ctx.Done()
	scanner.Close()
}

// Re-applying the saved configuration for a health test must not load another
// copy of the weights. Failed initialization can be retried by that test.
func (c *settings) configureModels(previous *settings) {
	m := c.config.Inference
	if previous != nil && previous.models != nil {
		old := previous.config.Inference
		if m != nil && old.Mode == m.Mode && old.CPUThreads == m.CPUThreads && maps.Equal(old.Models, m.Models) && !previous.models.failedLoad() {
			c.models = previous.models
			return
		}
		previous.models.cancel()
	}
	if m != nil {
		c.models = newSession(m)
	}
}

func (c *settings) detect(parent context.Context, texts []string) ([][]masking.Detection, error) {
	m, session := c.config.Inference, c.models
	if session == nil || session.ctx.Err() != nil {
		return nil, masking.ErrDetection
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(m.TimeoutMS)*time.Millisecond)
	defer cancel()
	session.start.Do(func() { go session.load(m) })
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-session.ctx.Done():
		return nil, masking.ErrDetection
	case <-session.ready:
	}
	if session.scanner == nil {
		return nil, masking.ErrDetection
	}
	detections := make([][]masking.Detection, len(texts))
	remaining := inference.MaxSpans
	for start := 0; start < len(texts); {
		end := start
		bytesLeft := inference.MaxBytes
		for end < len(texts) && end-start < inference.MaxTexts && len(texts[end]) <= bytesLeft {
			bytesLeft -= len(texts[end])
			end++
		}
		if end == start {
			return nil, masking.ErrDetection
		}
		req := inference.Request{Models: session.names, Texts: texts[start:end]}
		results, err := session.scanner.Scan(ctx, req)
		if err != nil {
			if parent.Err() == nil {
				session.setState("unavailable")
			}
			return nil, masking.ErrDetection
		}
		// Both scanners validate the complete batch, including rejected or
		// low-confidence detections, before we apply policy to the results.
		for _, result := range results {
			minScore := m.Models[result.Model]
			for i, spans := range result.Spans {
				remaining -= len(spans)
				if remaining < 0 {
					return nil, masking.ErrDetection
				}
				for _, span := range spans {
					if span.Score < minScore {
						continue
					}
					kind := inference.Kind(result.Model, span.Label)
					if kind == "named_secret" && !c.config.Policy.Secrets || kind != "named_secret" && !c.config.Policy.Personal {
						continue
					}
					detections[start+i] = append(detections[start+i], masking.Detection{Start: span.Start, End: span.End, Kind: kind})
				}
			}
		}
		start = end
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session.setState("ready")
	return detections, nil
}

// Package inference defines the detector boundary shared by the plugin and
// the standalone service. Only text enters it; replacement policy, credentials
// for upstream providers, identities and reversible mappings stay in the plugin.
package inference

import "context"

const (
	Guard  = "astrlink-guard"
	Filter = "privacy-filter"
)

// Span uses half-open UTF-8 byte offsets into the original input. Label is
// the model's native entity name. Thresholds are applied only by the plugin.
type Span struct {
	Start int     `json:"start"`
	End   int     `json:"end"`
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

// A Plan owns the per-request decoding state. Step runs at most one native
// forward (possibly batched), yielding the model between calls. Results are
// complete only when Step returns true, nil. Close also releases partial work.
type Plan interface {
	Step(context.Context) (bool, error)
	Results() [][]Span
	Close()
}

// Model is a loaded detector. Plan, Step and Close on a model or any of its
// plans are serialized. Plans must not retain mutable native output buffers.
type Model interface {
	Plan(context.Context, []string, Options) (Plan, error)
	Detect(context.Context, string) ([]Span, error)
	Close()
}

// DetectOne uses the very same decoder as scheduled inference.
func DetectOne(ctx context.Context, m Model, text string) ([]Span, error) {
	p, err := m.Plan(ctx, []string{text}, Options{})
	if err != nil {
		return nil, err
	}
	defer p.Close()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		done, err := p.Step(ctx)
		if err != nil {
			return nil, err
		}
		if done {
			return p.Results()[0], nil
		}
	}
}

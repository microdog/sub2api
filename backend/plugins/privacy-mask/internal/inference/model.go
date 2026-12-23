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

// Model is a loaded native detector. Callers serialize use, including Close.
type Model interface {
	Detect(context.Context, string) ([]Span, error)
	Close()
}

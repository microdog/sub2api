package inference

import "context"

// Batches keep fields separate: windows never carry context between strings.
const (
	MaxTexts = 128
	MaxBytes = 4 << 20
	MaxSpans = 16384
)

// Options travel with each scan. Partition is a domain-separated opaque digest,
// never a tenant ID or a key used for mappings. Empty disables window reuse.
type Options struct {
	Partition string `json:"partition,omitempty"`
	Batching  bool   `json:"batching,omitempty"`
}

type Request struct {
	Models     []string `json:"models"`
	Texts      []string `json:"texts"`
	Generation string   `json:"generation,omitempty"`
	Options
}

// Result contains one non-null list per input string, in request order.
type Result struct {
	Model string   `json:"model"`
	Spans [][]Span `json:"spans"`
}

type Scanner interface {
	Scan(context.Context, Request) ([]Result, error)
}

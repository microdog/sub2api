package inference

import "context"

// Batches keep fields separate: windows never carry context between strings.
const (
	MaxTexts = 128
	MaxBytes = 4 << 20
	MaxSpans = 16384
)

type Request struct {
	Models []string `json:"models"`
	Texts  []string `json:"texts"`
}

// Result contains one non-null list per input string, in request order.
type Result struct {
	Model string   `json:"model"`
	Spans [][]Span `json:"spans"`
}

type Scanner interface {
	Scan(context.Context, Request) ([]Result, error)
}

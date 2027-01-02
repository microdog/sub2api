package inference

import (
	"context"
	"errors"
)

// Failure classes name why a scan failed without exposing native diagnostics,
// which can include fragments of user input. Only these fixed strings leave
// the detectors package.
const (
	ClassTokenLimit    = "token_limit"
	ClassSpanLimit     = "span_limit"
	ClassInvalidOutput = "invalid_output"
	ClassModelClosed   = "model_closed"
	ClassCanceled      = "canceled"
	ClassTimeout       = "timeout"
	ClassNative        = "native"
)

// Classified attaches a failure class to an engine error. Its message is
// unchanged, so callers keep the original text while logs report the class.
type Classified struct {
	Class string
	Err   error
}

func (e *Classified) Error() string { return e.Err.Error() }

func (e *Classified) Unwrap() error { return e.Err }

// Fail marks err with a failure class.
func Fail(class string, err error) error {
	if err == nil {
		return nil
	}
	return &Classified{Class: class, Err: err}
}

// ModelError names the selected model whose detector failed. The model name
// is a fixed identifier, never input text.
type ModelError struct {
	Model string
	Err   error
}

func (e *ModelError) Error() string { return e.Model + ": " + e.Err.Error() }

func (e *ModelError) Unwrap() error { return e.Err }

// ModelOf returns the model named by err, or "" when none is known.
func ModelOf(err error) string {
	var model *ModelError
	if errors.As(err, &model) {
		return model.Model
	}
	return ""
}

// Reason returns the failure class of err. Unmarked errors, including native
// diagnostics, share ClassNative.
func Reason(err error) string {
	var classified *Classified
	if errors.As(err, &classified) {
		return classified.Class
	}
	switch {
	case errors.Is(err, context.Canceled):
		return ClassCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return ClassTimeout
	default:
		return ClassNative
	}
}

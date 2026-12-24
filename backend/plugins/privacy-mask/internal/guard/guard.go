// Package guard runs the pinned AstrLink Guard token classifier locally.
package guard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"runtime"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const (
	positions  = 512
	window     = positions - 2 // reserve <s> and </s>
	overlap    = 128
	stride     = window - overlap
	pad        = 1
	labelCount = 21
)

// Output columns in the publisher's config: O, then B/I pairs in order.
var kinds = [...]string{
	"email", "phone", "account", "payment_card", "ip_address", "url",
	"common_secret", "private_address", "private_date", "private_person",
}

type windowRunner interface {
	// run evaluates ids including the boundary tokens. The result aliases the
	// runner's output buffer and is valid until the next forward or close.
	run(ids []int64) ([]float32, error)
	close()
}

type batchWindowRunner interface {
	// Each input is an independent tensor row. Returned rows exclude padding
	// and alias the runner until the next forward or close.
	runBatch(ids [][]int64) ([][]float32, error)
}

type model struct {
	tok    *tokenizer
	runner windowRunner
	device string
	cache  *detectioncache.Cache[[]tokenPrediction]
	ids    [guardBatchRows * (positions + 1)]int64 // shared only by serialized Steps
}

// Open loads the requested device without falling back to another device.
// root is the administrator-provisioned asset root (above the guard directory).
func Open(root, device string, threads int) (inference.Model, error) {
	if device != "cpu" && device != "nvidia" && device != "intel" {
		return nil, errors.New("guard: unsupported device (use cpu, nvidia or intel)")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return nil, errors.New("guard: native runtime requires Linux amd64")
	}
	if threads < 0 {
		return nil, errors.New("guard: threads must not be negative")
	}
	if threads == 0 {
		threads = min(4, max(1, runtime.GOMAXPROCS(0)/2))
	}
	threads = min(threads, runtime.GOMAXPROCS(0))
	dir, err := filepath.Abs(filepath.Join(root, "guard"))
	if err != nil {
		return nil, fmt.Errorf("guard: resolve asset directory: %w", err)
	}
	b, err := verifiedTokenizer(dir)
	if err != nil {
		return nil, err
	}
	tok, err := loadTokenizer(b)
	if err != nil {
		return nil, fmt.Errorf("guard: invalid tokenizer: %w", err)
	}
	r, err := openNative(dir, device, threads)
	if err != nil {
		return nil, fmt.Errorf("guard %s: %w", device, err)
	}
	// Forces driver/library initialization and verifies the model output before
	// accepting traffic; only synthetic token IDs enter this startup run.
	if logits, err := r.run([]int64{0, 2}); err != nil || len(logits) != 2*labelCount || !finiteLogits(logits) {
		r.close()
		if err == nil {
			err = errors.New("invalid model output")
		}
		return nil, fmt.Errorf("guard %s: startup inference: %w", device, err)
	}
	return &model{tok: tok, runner: r, device: device}, nil
}

func (m *model) Close() {
	if m.runner != nil {
		m.runner.close()
		m.runner = nil
		m.tok = nil
		m.cache = nil
	}
}

func (m *model) Detect(ctx context.Context, text string) ([]inference.Span, error) {
	return inference.DetectOne(ctx, m, text)
}

func finiteLogits(logits []float32) bool {
	for _, v := range logits {
		if math.Float32bits(v)&0x7f800000 == 0x7f800000 {
			return false
		}
	}
	return true
}

// prepareWindow populates the padded GPU input or the dynamically sized CPU
// input. The token type input is all zero and can be reused unchanged.
func prepareWindow(input, mask, ids []int64) {
	copy(input, ids)
	for i := range ids {
		mask[i] = 1
	}
	for i := len(ids); i < len(input); i++ {
		input[i], mask[i] = pad, 0
	}
}

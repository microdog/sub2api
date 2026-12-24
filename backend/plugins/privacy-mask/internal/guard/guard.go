// Package guard runs the pinned AstrLink Guard token classifier locally.
package guard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"unicode/utf8"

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
	// runner's output buffer and is valid until the next run or close.
	run(ids []int64) ([]float32, error)
	close()
}

type model struct {
	tok    *tokenizer
	runner windowRunner
	device string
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
	}
}

func (m *model) Detect(ctx context.Context, text string) ([]inference.Span, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.runner == nil {
		return nil, errors.New("guard: model is closed")
	}
	if len(text) > inference.MaxBytes {
		return nil, errors.New("guard: input exceeds byte limit")
	}
	if !utf8.ValidString(text) {
		return nil, errors.New("guard: invalid UTF-8 input")
	}
	toks, err := m.tok.encode(ctx, text)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, ctx.Err()
	}
	spans, err := detectWindows(ctx, m.runner, toks)
	if err != nil {
		return nil, fmt.Errorf("guard %s: %w", m.device, err)
	}
	return spans, nil
}

// The middle half of each overlap belongs to each adjacent window. Decode
// the winning per-token labels as one sequence so entities cross the seam.
// Keep the earlier prediction on ties, and do not retain window logits.
func detectWindows(ctx context.Context, r windowRunner, toks []token) ([]inference.Span, error) {
	var ids [positions]int64
	var spans []inference.Span
	cur := -1
	for start := 0; start < len(toks); start += stride {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(start+window, len(toks))
		for i, t := range toks[start:end] {
			ids[i+1] = int64(t.id)
		}
		n := end - start + 2
		ids[n-1] = 2
		logits, err := r.run(ids[:n])
		if err != nil {
			return nil, err
		}
		if len(logits) != n*labelCount || !finiteLogits(logits) {
			return nil, errors.New("invalid model output")
		}
		left, right := start, end
		if left > 0 {
			left += overlap / 2
		}
		if right < len(toks) {
			right -= overlap / 2
		}
		for i := left; i < right; i++ {
			t := toks[i]
			if t.start == t.end {
				continue
			}
			at := (i - start + 1) * labelCount
			best, score := tokenScore(logits[at : at+labelCount])
			if best == 0 {
				cur = -1
				continue
			}
			kind := kinds[(best-1)/2]
			if best%2 == 1 || cur < 0 || spans[cur].Label != kind {
				if len(spans) == inference.MaxSpans {
					return nil, errors.New("span limit exceeded")
				}
				cur = len(spans)
				spans = append(spans, inference.Span{Start: t.start, End: t.end, Label: kind, Score: score})
			} else {
				spans[cur].End = max(spans[cur].End, t.end)
				spans[cur].Score = min(spans[cur].Score, score)
			}
		}
		if end == len(toks) {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return spans, nil
}

func tokenScore(row []float32) (int, float64) {
	best := 0
	for i, v := range row[1:] {
		if v > row[best] {
			best = i + 1
		}
	}
	if best == 0 {
		return best, 0
	}
	var sum float64
	mx := float64(row[best])
	for _, v := range row {
		sum += math.Exp(float64(v) - mx)
	}
	return best, 1 / sum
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

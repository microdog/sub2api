//go:build linux && amd64

package filter

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const (
	filterBatchRows   = 8
	filterBatchTokens = 8192
)

type nativeWindow struct {
	ids    *int32
	length int32
	_      [3]int32 // pf_window.start, lo, hi
}

type nativeWindowInput struct {
	field uintptr
	index int32
	_     int32
}

type planField struct {
	text    string
	handle  uintptr
	windows int
	next    int
}

type filterPlan struct {
	model     *model
	opts      inference.Options
	fields    []planField
	results   [][]inference.Span
	field     int
	spanCount int
	done      bool
	closed    bool
	err       error
}

type windowJob struct {
	field  int
	index  int
	tokens int
	row    int
	key    [32]byte
	cached []float32
}

func (m *model) Plan(ctx context.Context, texts []string, opts inference.Options) (inference.Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(texts) > inference.MaxTexts {
		return nil, errors.New("privacy-filter input exceeds text limit")
	}
	remaining := inference.MaxBytes
	for _, text := range texts {
		if len(text) > remaining {
			return nil, errors.New("privacy-filter input exceeds byte limit")
		}
		remaining -= len(text)
		if !utf8.ValidString(text) {
			return nil, errors.New("privacy-filter input must be valid UTF-8")
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx == 0 {
		return nil, inference.Fail(inference.ClassModelClosed, errors.New("privacy-filter model is closed"))
	}
	if opts.Partition != "" && m.cache == nil {
		m.cache = detectioncache.New[[]float32](64<<20, 10*time.Minute)
	}
	p := &filterPlan{model: m, opts: opts, fields: make([]planField, len(texts)), results: make([][]inference.Span, len(texts))}
	for i, text := range texts {
		p.fields[i].text = text
		p.results[i] = []inference.Span{}
	}
	m.plans[p] = struct{}{}
	return p, nil
}

func (p *filterPlan) Step(ctx context.Context) (bool, error) {
	m := p.model
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.done || p.err != nil {
		return p.done, p.err
	}
	if p.closed || m.closed {
		return false, inference.Fail(inference.ClassModelClosed, errors.New("privacy-filter model or plan is closed"))
	}
	err := ctx.Err()
	if err == nil {
		err = p.stepWindows(ctx)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		p.err = err
		p.release()
		return false, err
	}
	p.done = p.field == len(p.fields)
	if p.done {
		p.release()
	}
	return p.done, nil
}

func (p *filterPlan) Results() [][]inference.Span {
	if !p.done {
		return nil
	}
	return p.results
}

func (p *filterPlan) Close() {
	p.model.mu.Lock()
	defer p.model.mu.Unlock()
	p.release()
}

// release runs under the model lock while the library is still loaded.
func (p *filterPlan) release() {
	if p.closed {
		return
	}
	for i := range p.fields {
		if p.fields[i].handle != 0 {
			p.model.freeField(p.fields[i].handle)
		}
	}
	p.fields = nil
	p.closed = true
	delete(p.model.plans, p)
	if !p.done {
		p.results = nil
	}
}

func (m *model) nativeError(operation string) error {
	message := m.lastError(m.ctx)
	if message == "" {
		message = "native operation failed"
	}
	err := fmt.Errorf("privacy-filter %s: %s", operation, message)
	// The patched library reports fixed texts here, never input content, so
	// they can classify the failure without changing the message.
	for _, limit := range [...]struct{ text, class string }{
		{"token inference limit", inference.ClassTokenLimit},
		{"entity limit exceeded", inference.ClassSpanLimit},
		{"non-finite logits", inference.ClassInvalidOutput},
	} {
		if strings.Contains(message, limit.text) {
			return inference.Fail(limit.class, err)
		}
	}
	return err
}

// Tokenize only fields reached by this step. At most one current long field
// plus the bounded dispatch remains live, and decoding frees it immediately.
func (p *filterPlan) stepWindows(ctx context.Context) error {
	m := p.model
	var jobs [filterBatchRows]windowJob
	var inputs [filterBatchRows]nativeWindowInput
	var rowLengths [filterBatchRows]int
	var rowKeys [filterBatchRows][32]byte
	limit := 1
	if p.opts.Batching {
		limit = filterBatchRows
	}
	njobs, nrows, tokens := 0, 0, 0
	cache := p.opts.Partition != ""
	for njobs < limit && p.field < len(p.fields) {
		if err := ctx.Err(); err != nil {
			return err
		}
		field := &p.fields[p.field]
		if field.text == "" {
			p.field++
			continue
		}
		if field.handle == 0 {
			field.handle = m.prepareField(m.ctx, unsafe.Pointer(unsafe.StringData(field.text)), uintptr(len(field.text)))
			runtime.KeepAlive(field.text)
			if field.handle == 0 {
				return m.nativeError("tokenization")
			}
			field.windows = int(m.windowCount(field.handle))
			if field.windows < 0 {
				return inference.Fail(inference.ClassInvalidOutput, errors.New("privacy-filter returned invalid native windows"))
			}
			if field.windows == 0 {
				m.freeField(field.handle)
				field.handle = 0
				field.text = ""
				p.field++
				continue
			}
		}
		var window nativeWindow
		if m.fieldWindow(field.handle, int32(field.next), &window) != 0 || window.ids == nil || window.length <= 0 || window.length > 4096 {
			return inference.Fail(inference.ClassInvalidOutput, errors.New("privacy-filter returned invalid native window"))
		}
		job := windowJob{field: p.field, index: field.next, tokens: int(window.length), row: nrows}
		if cache {
			job.key = inference.WindowKey(p.opts, unsafe.Slice(window.ids, int(window.length)))
			job.cached, _ = m.cache.Get(job.key)
		}
		if job.cached == nil {
			if tokens+job.tokens > filterBatchTokens {
				break
			}
			inputs[nrows] = nativeWindowInput{field: field.handle, index: int32(field.next)}
			rowLengths[nrows] = job.tokens * m.labels
			rowKeys[nrows] = job.key
			tokens += job.tokens
			nrows++
		}
		jobs[njobs] = job
		njobs++
		field.next++
		if field.next == field.windows {
			p.field++
		}
	}
	var nativeOutput *float32
	var count uintptr
	if nrows > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		inference.RecordForward(ctx, nrows, tokens)
		rc := m.forward(m.ctx, &inputs[0], uintptr(nrows), &nativeOutput, &count)
		if nativeOutput != nil {
			defer m.freeBuffer(unsafe.Pointer(nativeOutput))
		}
		if rc != 0 {
			return m.nativeError("forward")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if nativeOutput == nil || count != uintptr(tokens*m.labels) {
			return inference.Fail(inference.ClassInvalidOutput, errors.New("privacy-filter returned invalid native logits"))
		}
	}
	var rows [filterBatchRows][]float32
	logits := unsafe.Slice(nativeOutput, int(count))
	for i := range nrows {
		n := rowLengths[i]
		rows[i], logits = logits[:n:n], logits[n:]
		if cache {
			rows[i] = append(make([]float32, 0, len(rows[i])), rows[i]...)
			m.cache.Put(rowKeys[i], rows[i], cap(rows[i])*4)
		}
	}
	for _, job := range jobs[:njobs] {
		if err := ctx.Err(); err != nil {
			return err
		}
		field := &p.fields[job.field]
		row := job.cached
		if row == nil {
			row = rows[job.row]
		}
		if len(row) != job.tokens*m.labels || m.accept(m.ctx, field.handle, int32(job.index), unsafe.SliceData(row), uintptr(len(row))) != 0 {
			return m.nativeError("window stitch")
		}
		runtime.KeepAlive(row)
		if job.index+1 == field.windows {
			if err := p.decodeField(job.field); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (p *filterPlan) decodeField(index int) error {
	m := p.model
	field := &p.fields[index]
	var entities *nativeEntity
	var count uintptr
	if m.decode(m.ctx, field.handle, unsafe.Pointer(unsafe.StringData(field.text)), uintptr(len(field.text)), &entities, &count) != 0 {
		if entities != nil {
			m.freeEntities(entities, count)
		}
		return m.nativeError("field decode")
	}
	runtime.KeepAlive(field.text)
	spans, err := m.copyEntities(field.text, entities, count)
	if err != nil {
		return err
	}
	if p.spanCount+len(spans) > inference.MaxSpans {
		return inference.Fail(inference.ClassSpanLimit, errors.New("privacy-filter span limit exceeded"))
	}
	p.spanCount += len(spans)
	p.results[index] = spans
	m.freeField(field.handle)
	field.handle = 0
	field.text = ""
	return nil
}

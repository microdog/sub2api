package guard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

const guardBatchRows = 4

// A cached window stores only a winning label and its exact score per token,
// without alignment padding, offsets or IDs. Even the discarded overlap is
// included: the same window can later be terminal and own more tokens.
type tokenPrediction [1 + 8]byte

var errInvalidOutput = inference.Fail(inference.ClassInvalidOutput, errors.New("invalid model output"))

type planField struct {
	text   string
	tokens []token
}

type planWindow struct {
	field, start, end int
	row               int
	cached            []tokenPrediction
}

type guardPlan struct {
	model     *model
	opts      inference.Options
	fields    []planField
	results   [][]inference.Span
	field     int
	start     int
	cur       int
	spanCount int
	done      bool
	err       error
}

func (m *model) Plan(ctx context.Context, texts []string, opts inference.Options) (inference.Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.runner == nil {
		return nil, inference.Fail(inference.ClassModelClosed, errors.New("guard: model is closed"))
	}
	if len(texts) > inference.MaxTexts {
		return nil, errors.New("guard: input exceeds text limit")
	}
	remaining := inference.MaxBytes
	for _, text := range texts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(text) > remaining {
			return nil, errors.New("guard: input exceeds byte limit")
		}
		remaining -= len(text)
		if !utf8.ValidString(text) {
			return nil, errors.New("guard: invalid UTF-8 input")
		}
	}
	p := &guardPlan{model: m, opts: opts, fields: make([]planField, len(texts)), results: make([][]inference.Span, len(texts))}
	for i, text := range texts {
		p.fields[i].text = text
		p.results[i] = []inference.Span{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Partition != "" && m.cache == nil {
		m.cache = detectioncache.New[[]tokenPrediction](32<<20, 10*time.Minute)
	}
	return p, nil
}

func (p *guardPlan) Step(ctx context.Context) (bool, error) {
	if p.done || p.err != nil {
		return p.done, p.err
	}
	if p.model == nil || p.model.runner == nil {
		return false, inference.Fail(inference.ClassModelClosed, errors.New("guard: model or plan is closed"))
	}
	if err := ctx.Err(); err != nil {
		p.err = err
		return false, err
	}
	if p.field < len(p.fields) {
		if err := p.stepWindows(ctx); err != nil {
			p.err = fmt.Errorf("guard %s: %w", p.model.device, err)
			return false, p.err
		}
	}
	p.done = p.field == len(p.fields)
	if p.done {
		p.fields = nil
	}
	return p.done, nil
}

func (p *guardPlan) Results() [][]inference.Span {
	if !p.done {
		return nil
	}
	return p.results
}

func (p *guardPlan) Close() {
	p.model = nil
	p.fields = nil
	if !p.done {
		p.results = nil
	}
}

// Select windows in document order, then submit misses as separate tensor
// rows. Nothing retains the native buffers after this call returns.
func (p *guardPlan) stepWindows(ctx context.Context) error {
	var jobs [guardBatchRows]planWindow
	var rows [guardBatchRows][]int64
	var keys [guardBatchRows][32]byte
	m := p.model
	cache := p.opts.Partition != ""
	// CPU dynamic INT8 activation scales depend on all rows. Select the full
	// batch before looking it up so hits cannot change the context of misses.
	// GPU weights do not use this shared dynamic quantization across rows.
	grouped := cache && p.opts.Batching && m.device == "cpu"
	limit := 1
	if p.opts.Batching {
		limit = len(jobs)
	}
	var used int
	defer func() { clear(m.ids[:used]) }()
	njobs, nrows, packed := 0, 0, 0
	for njobs < limit && p.field < len(p.fields) {
		field := &p.fields[p.field]
		tokens := field.tokens
		if tokens == nil {
			var err error
			tokens, err = m.tok.encode(ctx, field.text)
			if err != nil {
				return err
			}
			field.text = ""
			if len(tokens) == 0 {
				p.field++
				continue
			}
			field.tokens = tokens
		}
		end := min(p.start+window, len(tokens))
		job := &jobs[njobs]
		*job = planWindow{field: p.field, start: p.start, end: end, row: nrows}
		njobs++
		if end == len(tokens) {
			p.field++
			p.start = 0
		} else {
			p.start += stride
		}
		n := end - job.start + 2
		m.ids[packed] = int64(n)
		next := packed + 1 + n
		used = max(used, next)
		ids := m.ids[packed+1 : next : next]
		ids[0], ids[n-1] = 0, 2
		for i, t := range tokens[job.start:end] {
			ids[i+1] = int64(t.id)
		}
		if cache && !grouped {
			key := inference.WindowKey(p.opts, ids)
			if cached, ok := m.cache.Get(key); ok {
				job.cached = cached
				continue
			}
			// Share identical misses within this Step, too.
			var i int
			for i = 0; i < nrows && keys[i] != key; i++ {
			}
			if i < nrows {
				job.row = i
				continue
			}
			keys[nrows] = key
		}
		rows[nrows] = ids
		nrows++
		packed = next
	}
	if njobs == 0 {
		return ctx.Err()
	}
	var groupKey [32]byte
	var groupPred []tokenPrediction
	if grouped {
		ids := rows[0]
		if nrows > 1 {
			// Each row has its length immediately before the IDs. This
			// encoding cannot alias a singleton, which starts with BOS.
			ids = m.ids[:packed]
		}
		groupKey = inference.WindowKey(p.opts, ids)
		groupPred, _ = m.cache.Get(groupKey)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Each packed row includes a length, BOS and EOS in addition to its tokens.
	tokens := packed - 3*nrows
	var singleton [1][]float32
	var logits [][]float32
	ran := nrows > 0 && groupPred == nil
	if ran {
		var err error
		if nrows == 1 {
			inference.RecordForward(ctx, 1, tokens)
			singleton[0], err = m.runner.run(rows[0])
			logits = singleton[:]
		} else {
			runner, ok := m.runner.(batchWindowRunner)
			if !ok {
				return errors.New("native runner does not support batching")
			}
			inference.RecordForward(ctx, nrows, tokens)
			logits, err = runner.runBatch(rows[:nrows])
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			return err
		}
		if len(logits) != nrows {
			return errInvalidOutput
		}
		for i, row := range logits {
			if len(row) != len(rows[i])*labelCount || !finiteLogits(row) {
				return errInvalidOutput
			}
		}
	}
	var predictions [guardBatchRows][]tokenPrediction
	if grouped {
		if ran {
			groupPred = make([]tokenPrediction, tokens)
		}
		remaining := groupPred
		for i, ids := range rows[:nrows] {
			n := len(ids) - 2
			predictions[i], remaining = remaining[:n], remaining[n:]
			if ran {
				predictWindow(predictions[i], logits[i])
			}
		}
		if ran {
			m.cache.Put(groupKey, groupPred, len(groupPred)*len(tokenPrediction{}))
		}
	} else if cache {
		for i, row := range logits {
			pred := make([]tokenPrediction, len(rows[i])-2)
			predictWindow(pred, row)
			m.cache.Put(keys[i], pred, len(pred)*len(tokenPrediction{}))
			predictions[i] = pred
		}
	}
	for _, job := range jobs[:njobs] {
		pred := job.cached
		if pred == nil {
			pred = predictions[job.row]
		}
		var row []float32
		if pred == nil {
			row = logits[job.row]
		}
		if err := p.stitch(job, pred, row); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func predictWindow(out []tokenPrediction, logits []float32) {
	for i := range out {
		at := (i + 1) * labelCount
		best, score := tokenScore(logits[at : at+labelCount])
		out[i][0] = byte(best)
		if best != 0 {
			binary.LittleEndian.PutUint64(out[i][1:], math.Float64bits(score))
		}
	}
}

// The middle half of each overlap belongs to each adjacent window. Preserve
// BIO continuity between windows of the same field, but never across fields.
func (p *guardPlan) stitch(job planWindow, pred []tokenPrediction, logits []float32) error {
	field := &p.fields[job.field]
	left, right := job.start, job.end
	if left > 0 {
		left += overlap / 2
	} else {
		p.cur = -1
	}
	if right < len(field.tokens) {
		right -= overlap / 2
	}
	spans := p.results[job.field]
	for i := left; i < right; i++ {
		t := field.tokens[i]
		if t.start == t.end {
			continue
		}
		var best int
		var score float64
		if pred == nil {
			at := (i - job.start + 1) * labelCount
			best, score = tokenScore(logits[at : at+labelCount])
		} else {
			at := i - job.start
			best = int(pred[at][0])
			if best != 0 {
				score = math.Float64frombits(binary.LittleEndian.Uint64(pred[at][1:]))
			}
		}
		if best == 0 {
			p.cur = -1
			continue
		}
		kind := kinds[(best-1)/2]
		if best%2 == 1 || p.cur < 0 || spans[p.cur].Label != kind {
			if p.spanCount == inference.MaxSpans {
				return inference.Fail(inference.ClassSpanLimit, errors.New("span limit exceeded"))
			}
			p.spanCount++
			p.cur = len(spans)
			spans = append(spans, inference.Span{Start: t.start, End: t.end, Label: kind, Score: score})
		} else {
			span := &spans[p.cur]
			span.End = max(span.End, t.end)
			span.Score = min(span.Score, score)
		}
	}
	p.results[job.field] = spans
	if job.end == len(field.tokens) {
		field.tokens = nil
	}
	return nil
}

func tokenScore(row []float32) (int, float64) {
	best := 0
	for i, v := range row[1:] {
		if v > row[best] { // keep the earlier column on ties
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

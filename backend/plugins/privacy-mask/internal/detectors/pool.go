// Package detectors owns the native models used both inside the plugin and
// in each replica of the external inference service.
package detectors

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

var errUnavailable = errors.New("privacy detector unavailable")

// Limit live decoders even if an embedding application has no admission cap.
const maxPlans = 16

type Pool struct {
	workers    map[string]chan *batch
	generation string
	stop       chan struct{}
	wg         sync.WaitGroup
}

type batch struct {
	ctx     context.Context
	texts   []string
	options inference.Options
	plan    inference.Plan
	work    *inference.Work
	queued  time.Time
	done    chan outcome
}

type outcome struct {
	spans [][]inference.Span
	err   error
}

// Open loads and warms exactly the selected models before advertising readiness.
func Open(ctx context.Context, root, device string, threads int, models []string) (*Pool, error) {
	if err := inference.ValidateModels(models); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(root) || (device != "cpu" && device != "nvidia" && device != "intel") || threads < 0 || threads > 256 {
		return nil, errors.New("invalid model runtime settings")
	}
	if threads == 0 {
		threads = min(runtime.GOMAXPROCS(0), 8)
	}
	pool := &Pool{workers: make(map[string]chan *batch, len(models)), generation: inference.Generation(device), stop: make(chan struct{})}
	for _, name := range models {
		if err := ctx.Err(); err != nil {
			pool.Close()
			return nil, err
		}
		model, err := openNative(name, root, device, threads)
		if err != nil {
			pool.Close()
			return nil, err
		}
		pool.start(name, model)
	}
	if _, err := pool.Scan(ctx, inference.Request{Models: models, Texts: []string{"Contact Jane Doe at jane@example.org."}}); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func (p *Pool) start(name string, model inference.Model) {
	jobs := make(chan *batch, 1)
	p.workers[name] = jobs
	p.wg.Go(func() {
		defer model.Close()
		// A model and its native output buffers have exactly one owner. Rotate
		// the decoder, not the native session. Admit new arrivals before putting
		// the current scan back, so a short field can pass a long history.
		var queue [maxPlans]*batch
		head, n := 0, 0
		defer func() {
			for _, b := range queue {
				if b != nil && b.plan != nil {
					b.plan.Close()
				}
			}
		}()
		for {
			if n == 0 {
				select {
				case <-p.stop:
					return
				case queue[head] = <-jobs:
					n++
				}
			}
			select {
			case <-p.stop:
				return
			default:
			}
			b := queue[head]
			queue[head] = nil
			head = (head + 1) % maxPlans
			n--
			more := b.advance(model)
			limit := maxPlans
			if more {
				limit--
			}
		admit:
			for n < limit {
				select {
				case queue[(head+n)%maxPlans] = <-jobs:
					n++
				default:
					break admit
				}
			}
			if more {
				queue[(head+n)%maxPlans] = b
				n++
			}
		}
	})
}

func (b *batch) advance(model inference.Model) bool {
	if b.work != nil {
		b.work.QueueNanos.Add(int64(time.Since(b.queued)))
	}
	err := b.ctx.Err()
	if err == nil && b.plan == nil {
		b.plan, err = model.Plan(b.ctx, b.texts, b.options)
	}
	var spans [][]inference.Span
	if err == nil {
		var done bool
		done, err = b.plan.Step(b.ctx)
		if err == nil && !done {
			if b.work != nil {
				b.queued = time.Now()
			}
			return true
		}
		if err == nil {
			spans = b.plan.Results()
		}
	}
	if b.plan != nil {
		b.plan.Close()
	}
	if err != nil {
		// Native diagnostics can include fragments of user input; keep only
		// the content-free failure class.
		class := inference.Reason(err)
		err = inference.Fail(class, fmt.Errorf("%w: %s", errUnavailable, class))
	}
	b.done <- outcome{spans: spans, err: err}
	return false
}

func (p *Pool) Generation(ctx context.Context, models []string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	select {
	case <-p.stop:
		return "", errUnavailable
	default:
	}
	for _, name := range models {
		if p.workers[name] == nil {
			return "", errUnavailable
		}
	}
	return p.generation, nil
}

func (p *Pool) Scan(ctx context.Context, req inference.Request) ([]inference.Result, error) {
	if err := inference.ValidateRequest(req); err != nil {
		return nil, err
	}
	if req.Generation != "" && req.Generation != p.generation {
		return nil, errUnavailable
	}
	results := make([]inference.Result, len(req.Models))
	done := make(chan outcome, 1)
	for i, name := range req.Models {
		worker := p.workers[name]
		if worker == nil {
			return nil, &inference.ModelError{Model: name, Err: errUnavailable}
		}
		job := &batch{ctx: ctx, texts: req.Texts, options: req.Options, done: done, work: inference.WorkFrom(ctx)}
		if job.work != nil {
			job.queued = time.Now()
		}
		select {
		case <-p.stop:
			return nil, &inference.ModelError{Model: name, Err: errUnavailable}
		case <-ctx.Done():
			return nil, ctx.Err()
		case worker <- job:
		}
		select {
		case <-p.stop:
			return nil, &inference.ModelError{Model: name, Err: errUnavailable}
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-done:
			if result.err != nil {
				return nil, &inference.ModelError{Model: name, Err: result.err}
			}
			results[i] = inference.Result{Model: name, Spans: result.spans}
		}
	}
	if err := inference.ValidateResults(req, results); err != nil {
		return nil, err
	}
	return results, nil
}

func (p *Pool) Close() {
	close(p.stop)
	p.wg.Wait()
}

// Package detectors owns the native models used both inside the plugin and
// in each replica of the external inference service.
package detectors

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

var errUnavailable = errors.New("privacy detector unavailable")

type Pool struct {
	workers map[string]chan batch
	stop    chan struct{}
	wg      sync.WaitGroup
}

type batch struct {
	ctx   context.Context
	texts []string
	done  chan outcome
}

type outcome struct {
	spans [][]inference.Span
	err   error
}

// Open loads and warms exactly the selected models before advertising readiness.
// A native context is never shared by simultaneous calls. One worker per model
// also bounds native work that cannot be interrupted mid-kernel on cancellation.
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
	pool := &Pool{workers: make(map[string]chan batch, len(models)), stop: make(chan struct{})}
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
		jobs := make(chan batch)
		pool.workers[name] = jobs
		pool.wg.Go(func() {
			defer model.Close()
			for {
				select {
				case <-pool.stop:
					return
				case job := <-jobs:
					job.done <- run(model, job)
				}
			}
		})
	}
	if _, err := pool.Scan(ctx, inference.Request{Models: models, Texts: []string{"Contact Jane Doe at jane@example.org."}}); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func run(model inference.Model, job batch) outcome {
	result := make([][]inference.Span, len(job.texts))
	remaining := inference.MaxSpans
	for i, text := range job.texts {
		if err := job.ctx.Err(); err != nil {
			return outcome{err: err}
		}
		spans, err := model.Detect(job.ctx, text)
		if err != nil || len(spans) > remaining {
			return outcome{err: errUnavailable}
		}
		remaining -= len(spans)
		if spans == nil {
			spans = []inference.Span{}
		}
		result[i] = spans
	}
	return outcome{spans: result}
}

func (p *Pool) Scan(ctx context.Context, req inference.Request) ([]inference.Result, error) {
	if err := inference.ValidateRequest(req); err != nil {
		return nil, err
	}
	results := make([]inference.Result, len(req.Models))
	job := batch{ctx: ctx, texts: req.Texts, done: make(chan outcome, 1)}
	for i, name := range req.Models {
		worker := p.workers[name]
		if worker == nil {
			return nil, errUnavailable
		}
		select {
		case <-p.stop:
			return nil, errUnavailable
		case <-ctx.Done():
			return nil, ctx.Err()
		case worker <- job:
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-job.done:
			if result.err != nil {
				return nil, result.err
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

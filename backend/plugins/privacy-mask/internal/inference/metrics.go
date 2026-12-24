package inference

import (
	"context"
	"sync/atomic"
)

// Work measures the cost of a scan or a set of concurrent scans. No prompt
// identifiers, labels or contents are recorded. Tokens count repeated overlap
// but exclude padding. Cache bytes count the input at the detector boundary.
type Work struct {
	Forwards   atomic.Int64
	Rows       atomic.Int64
	Tokens     atomic.Int64
	InputBytes atomic.Int64
	HitBytes   atomic.Int64
	QueueNanos atomic.Int64
}

type workKey struct{}

func WithWork(ctx context.Context, w *Work) context.Context {
	return context.WithValue(ctx, workKey{}, w)
}

func WorkFrom(ctx context.Context) *Work {
	w, _ := ctx.Value(workKey{}).(*Work)
	return w
}

func RecordForward(ctx context.Context, rows, tokens int) {
	if w := WorkFrom(ctx); w != nil {
		w.Forwards.Add(1)
		w.Rows.Add(int64(rows))
		w.Tokens.Add(int64(tokens))
	}
}

func RecordLookup(ctx context.Context, size int, hit bool) {
	if w := WorkFrom(ctx); w != nil {
		w.InputBytes.Add(int64(size))
		if hit {
			w.HitBytes.Add(int64(size))
		}
	}
}

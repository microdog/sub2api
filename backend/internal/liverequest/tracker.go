package liverequest

import (
	"context"
	"sync"
	"time"
)

const (
	trackerStoreTimeout  = 300 * time.Millisecond
	trackerFlushInterval = 500 * time.Millisecond
	sseBufferLimit       = 1 << 20
)

type trackerCtxKey struct{}

// Tracker is the per-request live state carried in the request context. All
// methods are nil-receiver safe and safe for concurrent use.
type Tracker struct {
	store *Store

	mu    sync.Mutex
	entry Entry

	heuristicTokens int
	ratio           float64
	ratioModel      string
	ratioFetched    bool

	sseBuf []byte

	dirty     bool
	lastFlush time.Time
	finished  bool

	writeMu  sync.Mutex
	regReady chan struct{}
	storeWG  sync.WaitGroup
}

// NewTracker creates a Tracker for base and begins registering it in the
// store asynchronously. Snapshot reflects base immediately.
func NewTracker(store *Store, base Entry) *Tracker {
	e := cloneEntry(base)
	now := time.Now()
	if store != nil {
		now = store.nowTime()
	}
	if e.StartedAtMs == 0 {
		e.StartedAtMs = now.UnixMilli()
	}
	if e.RequestType == "" {
		if e.Stream {
			e.RequestType = "stream"
		} else {
			e.RequestType = "sync"
		}
	}
	t := &Tracker{
		store:     store,
		entry:     e,
		lastFlush: time.Now(),
	}
	if store.enabled() {
		snap := cloneEntry(e)
		t.regReady = make(chan struct{})
		go func() {
			defer close(t.regReady)
			t.writeMu.Lock()
			defer t.writeMu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), trackerStoreTimeout)
			defer cancel()
			_ = store.Register(ctx, snap)
		}()
	}
	return t
}

// WithTracker attaches t to ctx.
func WithTracker(ctx context.Context, t *Tracker) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, trackerCtxKey{}, t)
}

// TrackerFromContext returns the Tracker attached to ctx, or nil.
func TrackerFromContext(ctx context.Context) *Tracker {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(trackerCtxKey{}).(*Tracker)
	return t
}

func (t *Tracker) nowMs() int64 {
	if t != nil && t.store != nil {
		return t.store.nowMs()
	}
	return time.Now().UnixMilli()
}

// waitRegistered blocks until the initial Register call (if any) has finished.
func (t *Tracker) waitRegistered() {
	if t.regReady != nil {
		<-t.regReady
	}
}

// flushAsync writes snap via Store.Update in a goroutine, serialized with the
// initial register and any other flushes.
func (t *Tracker) flushAsync(snap Entry) {
	if !t.store.enabled() {
		return
	}
	t.storeWG.Add(1)
	go func() {
		defer t.storeWG.Done()
		t.waitRegistered()
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), trackerStoreTimeout)
		defer cancel()
		_ = t.store.Update(ctx, snap)
	}()
}

// maybeFlushLocked throttles asynchronous store updates. Caller holds t.mu.
func (t *Tracker) maybeFlushLocked() {
	if !t.store.enabled() || t.finished || !t.dirty {
		return
	}
	now := time.Now()
	if !t.lastFlush.IsZero() && now.Sub(t.lastFlush) < trackerFlushInterval {
		return
	}
	t.lastFlush = now
	t.dirty = false
	t.flushAsync(cloneEntry(t.entry))
}

func (t *Tracker) recomputeEstimateLocked() {
	if t.ratio > 0 {
		t.entry.EstOutputTokens = int(float64(t.entry.ContentBytes) * t.ratio)
	} else {
		t.entry.EstOutputTokens = t.heuristicTokens
	}
}

// SetModel records the resolved model and fetches its token/byte ratio once.
func (t *Tracker) SetModel(ctx context.Context, model string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	if t.entry.Model == "" && model != "" {
		// Make the model visible on the first poll instead of waiting out the
		// update throttle.
		t.lastFlush = time.Time{}
	}
	t.entry.Model = model
	if model == "" {
		t.ratio = 0
		t.recomputeEstimateLocked()
		t.dirty = true
		t.maybeFlushLocked()
		t.mu.Unlock()
		return
	}
	needFetch := t.store.enabled() && (model != t.ratioModel || !t.ratioFetched)
	if !needFetch {
		t.dirty = true
		t.maybeFlushLocked()
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()

	base := ctx
	if base == nil {
		base = context.Background()
	}
	rctx, cancel := context.WithTimeout(base, trackerStoreTimeout)
	r := t.store.Ratio(rctx, model)
	cancel()

	t.mu.Lock()
	if !t.finished && t.entry.Model == model {
		t.ratio = r
		t.ratioModel = model
		t.ratioFetched = true
		t.recomputeEstimateLocked()
	}
	t.dirty = true
	t.maybeFlushLocked()
	t.mu.Unlock()
}

// SetStream sets Stream and updates RequestType without clobbering ws_v2.
func (t *Tracker) SetStream(ctx context.Context, stream bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	t.entry.Stream = stream
	if t.entry.RequestType != "ws_v2" {
		if stream {
			t.entry.RequestType = "stream"
		} else {
			t.entry.RequestType = "sync"
		}
	}
	t.dirty = true
	t.maybeFlushLocked()
	t.mu.Unlock()
}

// SetRequestType sets RequestType ("sync", "stream", or "ws_v2").
func (t *Tracker) SetRequestType(ctx context.Context, rt string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	t.entry.RequestType = rt
	t.dirty = true
	t.maybeFlushLocked()
	t.mu.Unlock()
}

// SetEffort sets the request's reasoning effort.
func (t *Tracker) SetEffort(ctx context.Context, effort string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	t.entry.ReasoningEffort = effort
	t.dirty = true
	t.maybeFlushLocked()
	t.mu.Unlock()
}

// SetInputTokens records the prompt input token count.
func (t *Tracker) SetInputTokens(n int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	v := n
	t.entry.InputTokens = &v
	t.dirty = true
	t.maybeFlushLocked()
	t.mu.Unlock()
}

// ObserveWrite records raw bytes written to the client. It sets FirstTokenMs
// as a fallback for sync/non-SSE responses.
func (t *Tracker) ObserveWrite(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	if t.entry.FirstTokenMs == nil {
		d := t.nowMs() - t.entry.StartedAtMs
		if d < 0 {
			d = 0
		}
		t.entry.FirstTokenMs = new(int(d))
		t.dirty = true
	}
	t.maybeFlushLocked()
}

// ObserveSSE consumes SSE bytes, extracting content bytes, heuristic tokens,
// input tokens, and first-token timing from complete events.
func (t *Tracker) ObserveSSE(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}

	t.sseBuf = append(t.sseBuf, p...)
	now := t.nowMs()
	changed := false

	buf := t.sseBuf
	pos := 0
	for {
		idx, sepLen := findSSEEventEnd(buf[pos:])
		if idx < 0 {
			break
		}
		event := buf[pos : pos+idx]
		pos += idx + sepLen

		eff, hasData := parseSSEEvent(event)
		if !hasData {
			continue
		}
		if t.entry.FirstTokenMs == nil {
			d := now - t.entry.StartedAtMs
			if d < 0 {
				d = 0
			}
			t.entry.FirstTokenMs = new(int(d))
			changed = true
		}
		if eff.hasInputTokens {
			v := eff.inputTokens
			t.entry.InputTokens = &v
			changed = true
		}
		if eff.contentBytes > 0 {
			t.entry.ContentBytes += eff.contentBytes
			t.heuristicTokens += eff.tokens
			changed = true
		}
	}
	if pos > 0 {
		n := copy(buf, buf[pos:])
		buf = buf[:n]
	}
	if len(buf) > sseBufferLimit {
		// Drop an oversized incomplete event/line rather than growing forever.
		buf = buf[:0]
	}
	t.sseBuf = buf

	if changed {
		t.recomputeEstimateLocked()
		t.dirty = true
		t.maybeFlushLocked()
	}
}

// Finish marks the request done and flushes the final snapshot to the store.
func (t *Tracker) Finish(failed bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	t.finished = true
	t.entry.Done = true
	t.entry.Failed = failed
	now := t.nowMs()
	if t.entry.FinishedAtMs == 0 {
		t.entry.FinishedAtMs = now
	}
	if t.entry.DurationMs == nil {
		d := t.entry.FinishedAtMs - t.entry.StartedAtMs
		if d < 0 {
			d = 0
		}
		t.entry.DurationMs = new(int(d))
	}
	// EstOutputTokens is maintained by recomputeEstimateLocked; leave it as is.
	snap := cloneEntry(t.entry)
	t.dirty = false
	store := t.store
	t.mu.Unlock()

	if !store.enabled() {
		return
	}
	t.waitRegistered()
	t.storeWG.Wait()
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), trackerStoreTimeout)
	defer cancel()
	_ = store.Finish(ctx, snap)
}

// Snapshot returns a copy of the tracker's current state.
func (t *Tracker) Snapshot() Entry {
	if t == nil {
		return Entry{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return cloneEntry(t.entry)
}

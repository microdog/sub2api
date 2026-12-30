package liverequest

import (
	"context"
	"sync"
	"time"
)

const (
	trackerStoreTimeout  = 300 * time.Millisecond
	trackerFlushInterval = 500 * time.Millisecond
	// trackerHeartbeatInterval refreshes the live key TTL for requests that
	// produce no content updates (sync requests, long silent thinking). It must
	// stay well below liveTTL.
	trackerHeartbeatInterval = 60 * time.Second
	// trackerFinishWait bounds how long Finish blocks the handler return on the
	// final store write; slow Redis must not hold the connection open.
	trackerFinishWait = 100 * time.Millisecond
	sseBufferLimit    = 1 << 20
)

type trackerCtxKey struct{}

// Telemetry holds request-path timing and size measurements for the usage log.
// It is populated by the tracker and read once the request is complete.
type Telemetry struct {
	TTFBMs           *int
	FirstTextMs      *int
	FirstReasoningMs *int
	RequestBytes     *int64
	ResponseBytes    *int64
	UpstreamBytes    *int64
}

// Tracker is the per-request live state carried in the request context. All
// methods are nil-receiver safe and safe for concurrent use.
type Tracker struct {
	store *Store

	mu    sync.Mutex
	entry Entry

	heuristicTokens int
	ratio           float64
	ratioModel      string

	// clockStart is what every timing is measured from: the start of the
	// current forward attempt, or the request arrival before the first one.
	clockStart time.Time
	// responding is set once any response data other than a ping was written.
	// It fixes clockStart and TTFB; the first token may come later.
	responding       bool
	ttfbMs           *int
	firstTextMs      *int
	firstReasoningMs *int
	requestBytes     *int64
	upstreamBytes    *int64
	responseBytes    int64

	sseBuf []byte

	dirty       bool
	lastFlush   time.Time
	flushQueued bool
	finished    bool

	writeMu  sync.Mutex
	regReady chan struct{}
	hbStop   chan struct{}
	hbOnce   sync.Once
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
	t := &Tracker{
		store:      store,
		entry:      e,
		clockStart: time.UnixMilli(e.StartedAtMs),
		lastFlush:  time.Now(),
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
		t.hbStop = make(chan struct{})
		go t.heartbeat()
	}
	return t
}

// heartbeat keeps the live key alive while a request produces no content
// updates. It stops when Finish closes hbStop.
func (t *Tracker) heartbeat() {
	ticker := time.NewTicker(trackerHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.hbStop:
			return
		case <-ticker.C:
			t.mu.Lock()
			if t.finished {
				t.mu.Unlock()
				return
			}
			t.flushLocked()
			t.mu.Unlock()
		}
	}
}

func (t *Tracker) stopHeartbeat() {
	if t.hbStop == nil {
		return
	}
	t.hbOnce.Do(func() { close(t.hbStop) })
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

// flushLocked queues an asynchronous Store.Update, serialized with the initial
// register and any other flushes. The entry is copied when the write starts, so
// calls made while one is queued share it and a write never carries state older
// than the previous one. Caller holds t.mu.
func (t *Tracker) flushLocked() {
	if !t.store.enabled() || t.finished {
		return
	}
	t.lastFlush = time.Now()
	t.dirty = false
	if t.flushQueued {
		return
	}
	t.flushQueued = true
	go func() {
		t.waitRegistered()
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		t.mu.Lock()
		t.flushQueued = false
		if t.finished {
			t.mu.Unlock()
			return
		}
		snap := cloneEntry(t.entry)
		t.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), trackerStoreTimeout)
		defer cancel()
		_ = t.store.Update(ctx, snap)
	}()
}

// maybeFlushLocked throttles counter updates. Caller holds t.mu.
func (t *Tracker) maybeFlushLocked() {
	if !t.dirty || time.Since(t.lastFlush) < trackerFlushInterval {
		return
	}
	t.flushLocked()
}

// setMeta applies a request metadata change and publishes it without the
// counter throttle: nothing else may be written until the first output, so a
// throttled change would stay invisible until then.
func (t *Tracker) setMeta(apply func(e *Entry)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	before := t.entry
	apply(&t.entry)
	if t.entry != before {
		t.flushLocked()
	}
}

func (t *Tracker) recomputeEstimateLocked() {
	if t.ratio > 0 {
		t.entry.EstOutputTokens = int(float64(t.entry.ContentBytes) * t.ratio)
	} else {
		t.entry.EstOutputTokens = t.heuristicTokens
	}
}

// SetModel records the resolved model and refreshes its token/byte ratio in
// the background. The ratio lookup must never add a Redis round-trip to the
// gateway path: until it arrives the heuristic estimate is used.
func (t *Tracker) SetModel(ctx context.Context, model string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	changed := t.entry.Model != model
	t.entry.Model = model
	needFetch := t.store.enabled() && model != "" && model != t.ratioModel
	if model == "" {
		t.ratio = 0
		t.ratioModel = ""
		t.recomputeEstimateLocked()
	} else if needFetch {
		t.ratio = 0
		t.ratioModel = model
		t.recomputeEstimateLocked()
	}
	if changed {
		t.flushLocked()
	}
	t.mu.Unlock()

	if needFetch {
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), trackerStoreTimeout)
			r := t.store.Ratio(rctx, model)
			cancel()
			t.mu.Lock()
			if !t.finished && t.entry.Model == model {
				t.ratio = r
				t.recomputeEstimateLocked()
				t.dirty = true
				t.maybeFlushLocked()
			}
			t.mu.Unlock()
		}()
	}
}

// SetStream sets Stream and updates RequestType without clobbering ws_v2.
func (t *Tracker) SetStream(ctx context.Context, stream bool) {
	t.setMeta(func(e *Entry) {
		e.Stream = stream
		if e.RequestType == "ws_v2" {
			return
		}
		if stream {
			e.RequestType = "stream"
		} else {
			e.RequestType = "sync"
		}
	})
}

// SetRequestType sets RequestType ("sync", "stream", or "ws_v2").
func (t *Tracker) SetRequestType(ctx context.Context, rt string) {
	t.setMeta(func(e *Entry) { e.RequestType = rt })
}

// SetEffort sets the request's reasoning effort.
func (t *Tracker) SetEffort(ctx context.Context, effort string) {
	t.setMeta(func(e *Entry) { e.ReasoningEffort = effort })
}

// BeginAttempt records the account now serving the request and restarts the
// timing clock at start, the instant the usage log's duration and first-token
// time are measured from. Queueing and earlier failed attempts are therefore
// excluded from every timing alike. Once the response has begun the clock is
// fixed.
func (t *Tracker) BeginAttempt(start time.Time, accountID int64, accountName string) {
	t.setMeta(func(e *Entry) {
		e.AccountID = accountID
		e.AccountName = accountName
		if !t.responding {
			t.clockStart = start
			t.ttfbMs = nil
		}
	})
}

// elapsedMsLocked returns the time since clockStart. Caller holds t.mu.
func (t *Tracker) elapsedMsLocked() int {
	return int(max(0, t.store.nowTime().Sub(t.clockStart).Milliseconds()))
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
// and FirstTextMs as a fallback for sync/non-SSE responses: the first body
// bytes are the first visible output.
func (t *Tracker) ObserveWrite(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	t.responseBytes += int64(len(p))
	t.responding = true
	if t.entry.FirstTokenMs == nil {
		t.entry.FirstTokenMs = new(t.elapsedMsLocked())
		t.dirty = true
	}
	if t.firstTextMs == nil {
		t.firstTextMs = new(t.elapsedMsLocked())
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
	t.responseBytes += int64(len(p))

	t.sseBuf = append(t.sseBuf, p...)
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
		t.responding = true
		if eff.output && t.entry.FirstTokenMs == nil {
			t.entry.FirstTokenMs = new(t.elapsedMsLocked())
			changed = true
		}
		if eff.textBytes > 0 && t.firstTextMs == nil {
			t.firstTextMs = new(t.elapsedMsLocked())
		}
		if eff.reasoningBytes > 0 && t.firstReasoningMs == nil {
			t.firstReasoningMs = new(t.elapsedMsLocked())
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

// MarkTTFB records the elapsed time until the latest upstream response headers
// arrived, overwriting any earlier value. Upstream calls made after the
// response has begun did not produce the first byte and are ignored.
func (t *Tracker) MarkTTFB() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished || t.responding {
		return
	}
	t.ttfbMs = new(t.elapsedMsLocked())
}

// SetUpstreamBytes records the upstream response body size when n >= 0,
// overwriting any earlier value.
func (t *Tracker) SetUpstreamBytes(n int64) {
	if t == nil || n < 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	v := n
	t.upstreamBytes = &v
}

// SetRequestBytes records the client request body size when n > 0.
func (t *Tracker) SetRequestBytes(n int64) {
	if t == nil || n <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	v := n
	t.requestBytes = &v
}

// Telemetry returns a copy of the request-path timing and size measurements.
// It remains readable after Finish.
func (t *Tracker) Telemetry() Telemetry {
	if t == nil {
		return Telemetry{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	tel := Telemetry{
		TTFBMs:           clonePtr(t.ttfbMs),
		FirstTextMs:      clonePtr(t.firstTextMs),
		FirstReasoningMs: clonePtr(t.firstReasoningMs),
		RequestBytes:     clonePtr(t.requestBytes),
		UpstreamBytes:    clonePtr(t.upstreamBytes),
	}
	if t.responseBytes > 0 {
		v := t.responseBytes
		tel.ResponseBytes = &v
	}
	return tel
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
	t.stopHeartbeat()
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
	// Write the final row in the background and wait only briefly: a slow Redis
	// must not delay the end of the request. Store.Update skips entries that are
	// already done, so a late flush cannot clobber this write, and Store.Finish
	// merges under WATCH with any exact values written by Complete.
	done := make(chan struct{})
	go func() {
		defer close(done)
		t.waitRegistered()
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), trackerStoreTimeout)
		defer cancel()
		_ = store.Finish(ctx, snap)
	}()
	select {
	case <-done:
	case <-time.After(trackerFinishWait):
	}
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

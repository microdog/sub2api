// Package liverequest tracks in-flight LLM gateway requests in Redis so any
// replica can list them, along with recently finished requests kept for a
// short retention window.
package liverequest

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	liveTTL         = 5 * time.Minute
	doneRetention   = 60 * time.Second
	maxIndexEntries = 500
	maxRecent       = 10
	calibrationTTL  = 7 * 24 * time.Hour
)

const (
	reqKeyPrefix   = "live:req:"
	globalIndexKey = "live:idx"
	userIndexPref  = "live:idx:u:"
	calKeyPrefix   = "live:cal:"
)

// Entry is the stored snapshot of one request.
type Entry struct {
	RequestID       string `json:"request_id"`
	UserID          int64  `json:"user_id"`
	UserName        string `json:"user_name,omitempty"`
	APIKeyID        int64  `json:"api_key_id"`
	APIKeyName      string `json:"api_key_name,omitempty"`
	GroupID         *int64 `json:"group_id,omitempty"`
	GroupName       string `json:"group_name,omitempty"`
	AccountID       int64  `json:"account_id,omitempty"` // upstream account; admin-only, never shown to users
	AccountName     string `json:"account_name,omitempty"`
	Model           string `json:"model,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	RequestType     string `json:"request_type,omitempty"` // "sync" | "stream" | "ws_v2"; empty until the body is parsed
	Stream          bool   `json:"stream"`
	Endpoint        string `json:"endpoint,omitempty"`
	StartedAtMs     int64  `json:"started_at_ms"`
	FinishedAtMs    int64  `json:"finished_at_ms,omitempty"`
	Done            bool   `json:"done"`
	Failed          bool   `json:"failed,omitempty"`
	FirstTokenMs    *int   `json:"first_token_ms,omitempty"`
	InputTokens     *int   `json:"input_tokens,omitempty"`
	OutputTokens    *int   `json:"output_tokens,omitempty"`
	EstOutputTokens int    `json:"est_output_tokens,omitempty"`
	ContentBytes    int64  `json:"content_bytes,omitempty"`
	DurationMs      *int   `json:"duration_ms,omitempty"`
}

// Filter selects which entries List returns.
type Filter struct {
	UserID   int64 // 0 = all users (admin)
	APIKeyID int64
	GroupID  int64
	Model    string
	Now      time.Time // zero = time.Now()
}

// Store persists live request entries in Redis. A Store built with a nil
// client is a safe no-op whose List returns nil.
type Store struct {
	rdb *redis.Client

	clockMu sync.RWMutex
	now     func() time.Time
}

// NewStore creates a Store backed by rdb. If rdb is nil, the returned Store
// is a no-op.
func NewStore(rdb *redis.Client) *Store {
	return &Store{rdb: rdb, now: time.Now}
}

// SetClock replaces the clock used for timestamps and retention checks. It is
// primarily a test hook.
func (s *Store) SetClock(now func() time.Time) {
	if s == nil {
		return
	}
	if now == nil {
		now = time.Now
	}
	s.clockMu.Lock()
	s.now = now
	s.clockMu.Unlock()
}

func (s *Store) nowTime() time.Time {
	if s == nil {
		return time.Now()
	}
	s.clockMu.RLock()
	fn := s.now
	s.clockMu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func (s *Store) nowMs() int64 {
	return s.nowTime().UnixMilli()
}

func (s *Store) enabled() bool {
	return s != nil && s.rdb != nil
}

func reqKey(id string) string    { return reqKeyPrefix + id }
func userIndex(u int64) string   { return userIndexPref + strconv.FormatInt(u, 10) }
func calKey(model string) string { return calKeyPrefix + model }
func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneEntry(e Entry) Entry {
	e.GroupID = clonePtr(e.GroupID)
	e.FirstTokenMs = clonePtr(e.FirstTokenMs)
	e.InputTokens = clonePtr(e.InputTokens)
	e.OutputTokens = clonePtr(e.OutputTokens)
	e.DurationMs = clonePtr(e.DurationMs)
	return e
}

// Register stores a new live entry and adds it to the global and per-user
// indexes.
func (s *Store) Register(ctx context.Context, e Entry) error {
	if !s.enabled() || e.RequestID == "" {
		return nil
	}
	ctx = ctxOrBackground(ctx)
	if e.StartedAtMs == 0 {
		e.StartedAtMs = s.nowMs()
	}
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	key := reqKey(e.RequestID)
	score := float64(e.StartedAtMs)
	pipe := s.rdb.Pipeline()
	pipe.ZAdd(ctx, globalIndexKey, redis.Z{Score: score, Member: e.RequestID})
	pipe.ZRemRangeByRank(ctx, globalIndexKey, 0, -(maxIndexEntries + 1))
	if e.UserID > 0 {
		uidx := userIndex(e.UserID)
		pipe.ZAdd(ctx, uidx, redis.Z{Score: score, Member: e.RequestID})
		pipe.ZRemRangeByRank(ctx, uidx, 0, -(maxIndexEntries + 1))
	}
	pipe.Set(ctx, key, payload, liveTTL)
	_, err = pipe.Exec(ctx)
	return err
}

// Update overwrites a live entry only if it still exists, refreshing the live
// TTL. Completed entries are left untouched so exact usage values written by
// Complete are never clobbered.
func (s *Store) Update(ctx context.Context, e Entry) error {
	if !s.enabled() || e.RequestID == "" {
		return nil
	}
	ctx = ctxOrBackground(ctx)
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	key := reqKey(e.RequestID)
	err = s.rdb.Watch(ctx, func(tx *redis.Tx) error {
		cur, err := tx.Get(ctx, key).Result()
		if err == redis.Nil {
			return nil
		}
		if err != nil {
			return err
		}
		var existing Entry
		if json.Unmarshal([]byte(cur), &existing) == nil && existing.Done {
			return nil
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, payload, liveTTL)
			return nil
		})
		return err
	}, key)
	if err == redis.Nil {
		return nil
	}
	return err
}

// Finish marks an entry done, keeps it for the retention window, and merges
// with exact values already written by Complete. The read-merge-write runs
// under WATCH so a concurrent Complete (usage worker) cannot be lost.
func (s *Store) Finish(ctx context.Context, e Entry) error {
	if !s.enabled() || e.RequestID == "" {
		return nil
	}
	ctx = ctxOrBackground(ctx)
	key := reqKey(e.RequestID)
	nowMs := s.nowMs()

	return s.rdb.Watch(ctx, func(tx *redis.Tx) error {
		res := cloneEntry(e)
		res.Done = true

		var stored Entry
		storedFound := false
		cur, err := tx.Get(ctx, key).Result()
		switch err {
		case nil:
			if json.Unmarshal([]byte(cur), &stored) == nil {
				storedFound = true
			}
		case redis.Nil:
		default:
			return err
		}

		if storedFound {
			if res.RequestID == "" {
				res.RequestID = stored.RequestID
			}
			if res.Model == "" {
				res.Model = stored.Model
			}
			if res.ReasoningEffort == "" {
				res.ReasoningEffort = stored.ReasoningEffort
			}
			if res.APIKeyName == "" {
				res.APIKeyName = stored.APIKeyName
			}
			if res.GroupName == "" {
				res.GroupName = stored.GroupName
			}
			if res.GroupID == nil {
				res.GroupID = clonePtr(stored.GroupID)
			}
			if res.Endpoint == "" {
				res.Endpoint = stored.Endpoint
			}
			if res.StartedAtMs == 0 {
				res.StartedAtMs = stored.StartedAtMs
			}

			exact := stored.Done && stored.OutputTokens != nil
			if exact {
				res.OutputTokens = clonePtr(stored.OutputTokens)
				res.InputTokens = clonePtr(stored.InputTokens)
				res.FirstTokenMs = clonePtr(stored.FirstTokenMs)
				res.DurationMs = clonePtr(stored.DurationMs)
				res.Done = true
				res.Failed = stored.Failed
				if stored.FinishedAtMs > 0 {
					res.FinishedAtMs = stored.FinishedAtMs
				}
				if stored.EstOutputTokens > 0 {
					res.EstOutputTokens = stored.EstOutputTokens
				}
			} else {
				if res.OutputTokens == nil {
					res.OutputTokens = clonePtr(stored.OutputTokens)
				}
				if res.InputTokens == nil {
					res.InputTokens = clonePtr(stored.InputTokens)
				}
				if res.FirstTokenMs == nil {
					res.FirstTokenMs = clonePtr(stored.FirstTokenMs)
				}
				if res.EstOutputTokens == 0 {
					res.EstOutputTokens = stored.EstOutputTokens
				}
			}
		}

		if res.FinishedAtMs == 0 {
			res.FinishedAtMs = nowMs
		}
		if res.DurationMs == nil {
			d := res.FinishedAtMs - res.StartedAtMs
			if d < 0 {
				d = 0
			}
			res.DurationMs = new(int(d))
		}
		if res.StartedAtMs == 0 {
			res.StartedAtMs = nowMs
		}

		payload, err := json.Marshal(res)
		if err != nil {
			return err
		}
		score := float64(res.StartedAtMs)
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, payload, doneRetention)
			pipe.ZAdd(ctx, globalIndexKey, redis.Z{Score: score, Member: res.RequestID})
			if res.UserID > 0 {
				pipe.ZAdd(ctx, userIndex(res.UserID), redis.Z{Score: score, Member: res.RequestID})
			}
			return nil
		})
		return err
	}, key)
}

// Complete merges exact usage values into an entry that was identified by any
// of the given IDs, marks it done, and feeds the token/byte calibration model.
func (s *Store) Complete(ctx context.Context, requestID string, fallbackIDs []string, model string, outputTokens int, inputTokens *int, firstTokenMs *int, durationMs *int) error {
	if !s.enabled() {
		return nil
	}
	ctx = ctxOrBackground(ctx)

	ids := make([]string, 0, 1+len(fallbackIDs))
	if requestID != "" {
		ids = append(ids, requestID)
	}
	ids = append(ids, fallbackIDs...)

	var (
		foundKey string
		e        Entry
		found    bool
	)
	for _, id := range ids {
		if id == "" {
			continue
		}
		key := reqKey(id)
		val, err := s.rdb.Get(ctx, key).Result()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(val), &e); err != nil {
			continue
		}
		if e.RequestID == "" {
			e.RequestID = id
		}
		foundKey = key
		found = true
		break
	}
	if !found {
		return nil
	}

	out := outputTokens
	e.OutputTokens = &out
	if inputTokens != nil {
		e.InputTokens = clonePtr(inputTokens)
	}
	if firstTokenMs != nil {
		e.FirstTokenMs = clonePtr(firstTokenMs)
	}
	if durationMs != nil {
		e.DurationMs = clonePtr(durationMs)
	}
	e.Done = true
	if e.FinishedAtMs == 0 {
		e.FinishedAtMs = s.nowMs()
	}
	e.EstOutputTokens = outputTokens

	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}

	// Calibrate under the entry's own (requested) model so the ratio lookup in
	// Tracker.SetModel finds it even when channel/model mapping rewrites the
	// model recorded on the usage log.
	calModel := e.Model
	if calModel == "" {
		calModel = model
	}

	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, foundKey, payload, doneRetention)
	if calModel != "" && outputTokens > 0 && e.ContentBytes > 0 && (e.Stream || e.RequestType == "stream") {
		ck := calKey(calModel)
		pipe.HIncrBy(ctx, ck, "bytes", e.ContentBytes)
		pipe.HIncrBy(ctx, ck, "tokens", int64(outputTokens))
		pipe.HIncrBy(ctx, ck, "samples", 1)
		pipe.Expire(ctx, ck, calibrationTTL)
	}
	_, err = pipe.Exec(ctx)
	return err
}

// Ratio returns the calibrated tokens-per-byte ratio for model, or 0 when
// there are not enough samples to calibrate.
func (s *Store) Ratio(ctx context.Context, model string) float64 {
	if !s.enabled() || model == "" {
		return 0
	}
	ctx = ctxOrBackground(ctx)
	m, err := s.rdb.HGetAll(ctx, calKey(model)).Result()
	if err != nil || len(m) == 0 {
		return 0
	}
	parse := func(k string) int64 {
		v, _ := strconv.ParseInt(m[k], 10, 64)
		return v
	}
	bytes, tokens, samples := parse("bytes"), parse("tokens"), parse("samples")
	if samples < 3 || bytes <= 0 || tokens <= 0 {
		return 0
	}
	return float64(tokens) / float64(bytes)
}

// List returns live (not done) entries and recently finished entries matching
// the filter.
func (s *Store) List(ctx context.Context, f Filter) (live []Entry, recent []Entry, err error) {
	if !s.enabled() {
		return nil, nil, nil
	}
	ctx = ctxOrBackground(ctx)

	idxKey := globalIndexKey
	if f.UserID > 0 {
		idxKey = userIndex(f.UserID)
	}
	ids, err := s.rdb.ZRangeArgs(ctx, redis.ZRangeArgs{
		Key:   idxKey,
		Start: 0,
		Stop:  maxIndexEntries - 1,
		Rev:   true,
	}).Result()
	if err != nil {
		return nil, nil, err
	}
	if len(ids) == 0 {
		return nil, nil, nil
	}

	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = reqKey(id)
	}
	vals, err := s.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, nil, err
	}

	now := f.Now
	if now.IsZero() {
		now = s.nowTime()
	}
	nowMs := now.UnixMilli()

	var stale []string
	for i, v := range vals {
		if v == nil {
			stale = append(stale, ids[i])
			continue
		}
		var raw []byte
		switch tv := v.(type) {
		case string:
			raw = []byte(tv)
		case []byte:
			raw = tv
		default:
			stale = append(stale, ids[i])
			continue
		}
		var e Entry
		if json.Unmarshal(raw, &e) != nil {
			stale = append(stale, ids[i])
			continue
		}
		if e.RequestID == "" {
			e.RequestID = ids[i]
		}
		if f.UserID > 0 && e.UserID != f.UserID {
			continue
		}
		if f.APIKeyID > 0 && e.APIKeyID != f.APIKeyID {
			continue
		}
		if f.GroupID > 0 && (e.GroupID == nil || *e.GroupID != f.GroupID) {
			continue
		}
		if f.Model != "" && !strings.EqualFold(strings.TrimSpace(e.Model), strings.TrimSpace(f.Model)) {
			continue
		}
		if e.Done {
			if e.FinishedAtMs <= 0 {
				continue
			}
			if nowMs-e.FinishedAtMs > doneRetention.Milliseconds() {
				continue
			}
			recent = append(recent, e)
			continue
		}
		live = append(live, e)
	}

	if len(stale) > 0 {
		_ = s.rdb.ZRem(ctx, idxKey, toAnySlice(stale)...).Err()
	}

	sort.SliceStable(live, func(i, j int) bool {
		return live[i].StartedAtMs > live[j].StartedAtMs
	})
	sort.SliceStable(recent, func(i, j int) bool {
		return recent[i].FinishedAtMs > recent[j].FinishedAtMs
	})
	if len(recent) > maxRecent {
		recent = recent[:maxRecent]
	}
	return live, recent, nil
}

func toAnySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

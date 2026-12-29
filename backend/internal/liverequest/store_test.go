package liverequest

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newTestStore(t *testing.T) (*Store, *miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return NewStore(rdb), mr, rdb
}

func getEntry(t *testing.T, rdb *redis.Client, id string) Entry {
	t.Helper()
	raw, err := rdb.Get(context.Background(), reqKey(id)).Result()
	require.NoError(t, err)
	var e Entry
	require.NoError(t, json.Unmarshal([]byte(raw), &e))
	return e
}

func TestStoreRegisterListFiltersAndPerUserIndex(t *testing.T) {
	s, mr, rdb := newTestStore(t)
	ctx := context.Background()
	base := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return base })

	entries := []Entry{
		{RequestID: "r1", UserID: 1, APIKeyID: 10, GroupID: new(int64(100)), Model: "Claude-Sonnet", StartedAtMs: base.UnixMilli() - 4000, Stream: true, RequestType: "stream"},
		{RequestID: "r2", UserID: 1, APIKeyID: 11, GroupID: new(int64(200)), Model: "gpt-4", StartedAtMs: base.UnixMilli() - 3000},
		{RequestID: "r3", UserID: 2, APIKeyID: 10, Model: "gemini", StartedAtMs: base.UnixMilli() - 2000},
		{RequestID: "r4", UserID: 1, APIKeyID: 10, GroupID: new(int64(100)), Model: "claude-sonnet", StartedAtMs: base.UnixMilli() - 1000},
	}
	for _, e := range entries {
		require.NoError(t, s.Register(ctx, e))
	}

	// Global index holds every request; per-user indexes hold only that user's.
	globalMembers, err := rdb.ZRangeArgs(ctx, redis.ZRangeArgs{Key: globalIndexKey, Start: 0, Stop: -1, Rev: true}).Result()
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r3", "r2", "r1"}, globalMembers)
	user1Members, err := rdb.ZRangeArgs(ctx, redis.ZRangeArgs{Key: userIndex(1), Start: 0, Stop: -1, Rev: true}).Result()
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r2", "r1"}, user1Members)
	user2Members, err := rdb.ZRangeArgs(ctx, redis.ZRangeArgs{Key: userIndex(2), Start: 0, Stop: -1, Rev: true}).Result()
	require.NoError(t, err)
	require.Equal(t, []string{"r3"}, user2Members)

	idList := func(es []Entry) []string {
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = e.RequestID
		}
		return out
	}

	live, recent, err := s.List(ctx, Filter{})
	require.NoError(t, err)
	require.Empty(t, recent)
	require.Equal(t, []string{"r4", "r3", "r2", "r1"}, idList(live))

	live, _, err = s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r2", "r1"}, idList(live))

	live, _, err = s.List(ctx, Filter{UserID: 2})
	require.NoError(t, err)
	require.Equal(t, []string{"r3"}, idList(live))

	live, _, err = s.List(ctx, Filter{APIKeyID: 10})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r3", "r1"}, idList(live))

	live, _, err = s.List(ctx, Filter{GroupID: 100})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r1"}, idList(live))

	live, _, err = s.List(ctx, Filter{Model: "  CLAUDE-sonnet "})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r1"}, idList(live))

	// Update overwrites a live entry and refreshes the live TTL.
	updated := entries[0]
	updated.Endpoint = "/v1/messages"
	updated.APIKeyName = "key1-new"
	updated.Model = "claude-opus"
	require.NoError(t, s.Update(ctx, updated))
	got := getEntry(t, rdb, "r1")
	require.Equal(t, "/v1/messages", got.Endpoint)
	require.Equal(t, "key1-new", got.APIKeyName)
	require.Equal(t, "claude-opus", got.Model)

	// Update never creates a missing entry.
	require.NoError(t, s.Update(ctx, Entry{RequestID: "missing", StartedAtMs: base.UnixMilli()}))
	_, err = rdb.Get(ctx, reqKey("missing")).Result()
	require.ErrorIs(t, err, redis.Nil)

	// Finish keeps the stored metadata that the finishing snapshot omitted.
	require.NoError(t, s.Finish(ctx, Entry{
		RequestID:   "r1",
		UserID:      1,
		StartedAtMs: base.UnixMilli() - 4000,
		Failed:      true,
	}))
	got = getEntry(t, rdb, "r1")
	require.True(t, got.Done)
	require.True(t, got.Failed)
	require.Equal(t, "claude-opus", got.Model)
	require.Equal(t, "/v1/messages", got.Endpoint)
	require.Equal(t, base.UnixMilli(), got.FinishedAtMs)
	require.NotNil(t, got.DurationMs)
	require.Equal(t, 4000, *got.DurationMs)

	live, recent, err = s.List(ctx, Filter{})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r3", "r2"}, idList(live))
	require.Equal(t, []string{"r1"}, idList(recent))

	// Per-user index still includes the recently finished entry.
	live, recent, err = s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r2"}, idList(live))
	require.Equal(t, []string{"r1"}, idList(recent))

	// Second finish five seconds later: recent sorts by FinishedAtMs desc.
	finishedLater := base.Add(5 * time.Second)
	s.SetClock(func() time.Time { return finishedLater })
	require.NoError(t, s.Finish(ctx, Entry{
		RequestID:   "r2",
		UserID:      1,
		StartedAtMs: base.UnixMilli() - 3000,
	}))
	live, recent, err = s.List(ctx, Filter{})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r3"}, idList(live))
	require.Equal(t, []string{"r2", "r1"}, idList(recent))
	got = getEntry(t, rdb, "r2")
	require.Equal(t, 8000, *got.DurationMs)

	// Advance past retention: recent entries are dropped even if keys remain.
	expiredNow := base.Add(5*time.Second + doneRetention + time.Second)
	s.SetClock(func() time.Time { return expiredNow })
	live, recent, err = s.List(ctx, Filter{})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r3"}, idList(live))
	require.Empty(t, recent)

	// Let miniredis expire the finished keys; readers prune stale index members.
	mr.FastForward(doneRetention + time.Second)
	live, recent, err = s.List(ctx, Filter{})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r3"}, idList(live))
	require.Empty(t, recent)
	members, err := rdb.ZRange(ctx, globalIndexKey, 0, -1).Result()
	require.NoError(t, err)
	require.NotContains(t, members, "r1")
	require.NotContains(t, members, "r2")
	// Listing through the per-user index prunes that index as well.
	live, recent, err = s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"r4"}, idList(live))
	require.Empty(t, recent)
	user1Members, err = rdb.ZRange(ctx, userIndex(1), 0, -1).Result()
	require.NoError(t, err)
	require.NotContains(t, user1Members, "r1")
	require.NotContains(t, user1Members, "r2")
}

func TestStoreListCapsRecent(t *testing.T) {
	s, _, _ := newTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return now })

	for i := range 25 {
		require.NoError(t, s.Register(ctx, Entry{
			RequestID:    "done-" + string(rune('a'+i)),
			UserID:       1,
			StartedAtMs:  now.UnixMilli() - int64(i)*1000,
			FinishedAtMs: now.UnixMilli() - int64(i)*10,
			Done:         true,
		}))
	}
	live, recent, err := s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Empty(t, live)
	require.Len(t, recent, maxRecent)
	// Most recently finished first.
	for i := 1; i < len(recent); i++ {
		require.GreaterOrEqual(t, recent[i-1].FinishedAtMs, recent[i].FinishedAtMs)
	}
	require.Equal(t, "done-a", recent[0].RequestID)
}

func TestStoreCompleteMergesExactValuesAndFinishPreservesThem(t *testing.T) {
	s, _, rdb := newTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return now })

	require.NoError(t, s.Register(ctx, Entry{
		RequestID:    "exact",
		UserID:       1,
		Model:        "m",
		StartedAtMs:  now.UnixMilli() - 1000,
		Stream:       true,
		RequestType:  "stream",
		ContentBytes: 100,
	}))

	input := 12
	ft := 300
	dur := 900
	require.NoError(t, s.Complete(ctx, "exact", nil, "m", 40, &input, &ft, &dur))
	got := getEntry(t, rdb, "exact")
	require.True(t, got.Done)
	require.False(t, got.Failed)
	require.NotNil(t, got.OutputTokens)
	require.Equal(t, 40, *got.OutputTokens)
	require.NotNil(t, got.InputTokens)
	require.Equal(t, 12, *got.InputTokens)
	require.NotNil(t, got.FirstTokenMs)
	require.Equal(t, 300, *got.FirstTokenMs)
	require.NotNil(t, got.DurationMs)
	require.Equal(t, 900, *got.DurationMs)
	require.Equal(t, 40, got.EstOutputTokens)
	require.Equal(t, now.UnixMilli(), got.FinishedAtMs)

	// A non-nil usage FirstTokenMs replaces a larger stored value; nil fields
	// are left untouched.
	smallerFT := 250
	dur2 := 800
	require.NoError(t, s.Complete(ctx, "exact", nil, "m", 50, nil, &smallerFT, &dur2))
	got = getEntry(t, rdb, "exact")
	require.Equal(t, 50, *got.OutputTokens)
	require.Equal(t, 12, *got.InputTokens)
	require.Equal(t, 250, *got.FirstTokenMs)
	require.Equal(t, 800, *got.DurationMs)
	require.Equal(t, 50, got.EstOutputTokens)

	// The usage value also wins when it is larger, so the live row matches the
	// usage record.
	largerFT := 700
	require.NoError(t, s.Complete(ctx, "exact", nil, "m", 50, nil, &largerFT, nil))
	got = getEntry(t, rdb, "exact")
	require.Equal(t, 700, *got.FirstTokenMs)

	// Finish with a tracker snapshot must preserve all exact values, while
	// filling metadata that the tracker did not have.
	require.NoError(t, s.Finish(ctx, Entry{
		RequestID:       "exact",
		UserID:          1,
		StartedAtMs:     now.UnixMilli() - 1000,
		ReasoningEffort: "high",
		OutputTokens:    new(999),
		InputTokens:     new(1),
		FirstTokenMs:    new(9999),
		DurationMs:      new(9999),
		EstOutputTokens: 777,
	}))
	got = getEntry(t, rdb, "exact")
	require.True(t, got.Done)
	require.False(t, got.Failed)
	require.Equal(t, 50, *got.OutputTokens)
	require.Equal(t, 12, *got.InputTokens)
	require.Equal(t, 700, *got.FirstTokenMs)
	require.Equal(t, 800, *got.DurationMs)
	require.Equal(t, 50, got.EstOutputTokens)
	require.Equal(t, "m", got.Model)
	require.Equal(t, "high", got.ReasoningEffort)

	// Finish without Complete writes the tracker's estimate and failure flag
	// and computes DurationMs from timestamps.
	require.NoError(t, s.Register(ctx, Entry{
		RequestID:   "nonexact",
		UserID:      1,
		StartedAtMs: now.UnixMilli() - 2000,
	}))
	require.NoError(t, s.Finish(ctx, Entry{
		RequestID:       "nonexact",
		UserID:          1,
		StartedAtMs:     now.UnixMilli() - 2000,
		Failed:          true,
		FirstTokenMs:    new(150),
		EstOutputTokens: 7,
	}))
	got = getEntry(t, rdb, "nonexact")
	require.True(t, got.Done)
	require.True(t, got.Failed)
	require.Nil(t, got.OutputTokens)
	require.Equal(t, 7, got.EstOutputTokens)
	require.NotNil(t, got.DurationMs)
	require.Equal(t, 2000, *got.DurationMs)
	require.Equal(t, 150, *got.FirstTokenMs)

	// Update skips entries already marked done by Complete.
	require.NoError(t, s.Update(ctx, Entry{
		RequestID:   "exact",
		Model:       "overwritten",
		StartedAtMs: now.UnixMilli() - 1000,
	}))
	got = getEntry(t, rdb, "exact")
	require.Equal(t, "m", got.Model)
	require.Equal(t, 50, *got.OutputTokens)
}

func TestStoreCompleteFallbackIDsAndNoEntry(t *testing.T) {
	s, _, rdb := newTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return now })

	require.NoError(t, s.Register(ctx, Entry{
		RequestID:   "fb",
		UserID:      1,
		StartedAtMs: now.UnixMilli() - 500,
		Stream:      true,
	}))
	require.NoError(t, s.Complete(ctx, "unknown", []string{"absent", "fb"}, "m", 9, nil, nil, nil))
	got := getEntry(t, rdb, "fb")
	require.True(t, got.Done)
	require.NotNil(t, got.OutputTokens)
	require.Equal(t, 9, *got.OutputTokens)

	// No candidate exists: no-op, no error, no key written.
	require.NoError(t, s.Complete(ctx, "missing", []string{"also-missing"}, "m", 9, nil, nil, nil))
	_, err := rdb.Get(ctx, reqKey("missing")).Result()
	require.ErrorIs(t, err, redis.Nil)
}

func TestStoreCalibrationAndRatio(t *testing.T) {
	s, mr, _ := newTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return now })

	base := Entry{
		UserID:       1,
		Model:        "cal-model",
		StartedAtMs:  now.UnixMilli() - 1000,
		Stream:       true,
		RequestType:  "stream",
		ContentBytes: 100,
	}
	complete := func(id string, output int, model string) {
		e := base
		e.RequestID = id
		require.NoError(t, s.Register(ctx, e))
		require.NoError(t, s.Complete(ctx, id, nil, model, output, nil, nil, nil))
	}

	complete("c1", 30, "cal-model")
	require.Zero(t, s.Ratio(ctx, "cal-model"))
	complete("c2", 30, "cal-model")
	require.Zero(t, s.Ratio(ctx, "cal-model"))
	complete("c3", 40, "cal-model")
	require.InDelta(t, 100.0/300.0, s.Ratio(ctx, "cal-model"), 1e-9)

	ttl := mr.TTL(calKey("cal-model"))
	require.Greater(t, ttl, 6*24*time.Hour)
	require.LessOrEqual(t, ttl, calibrationTTL)

	// Non-stream entries do not feed calibration.
	ns := base
	ns.RequestID = "ns"
	ns.Stream = false
	ns.RequestType = "sync"
	ns.ContentBytes = 1000
	require.NoError(t, s.Register(ctx, ns))
	require.NoError(t, s.Complete(ctx, "ns", nil, "cal-model", 500, nil, nil, nil))
	require.InDelta(t, 100.0/300.0, s.Ratio(ctx, "cal-model"), 1e-9)

	// Entries without a model do not feed calibration.
	st := base
	st.RequestID = "st"
	st.Model = ""
	st.ContentBytes = 1000
	require.NoError(t, s.Register(ctx, st))
	require.NoError(t, s.Complete(ctx, "st", nil, "", 500, nil, nil, nil))
	require.InDelta(t, 100.0/300.0, s.Ratio(ctx, "cal-model"), 1e-9)

	// Calibration follows the entry's requested model even when the usage
	// record carries a mapped/upstream model name.
	for i := range 3 {
		mapped := base
		mapped.RequestID = fmt.Sprintf("mapped-%d", i)
		mapped.Model = "requested-model"
		mapped.ContentBytes = 100
		require.NoError(t, s.Register(ctx, mapped))
		require.NoError(t, s.Complete(ctx, mapped.RequestID, nil, "upstream-model", 10, nil, nil, nil))
	}
	require.Zero(t, s.Ratio(ctx, "upstream-model"))
	require.InDelta(t, 10.0/100.0, s.Ratio(ctx, "requested-model"), 1e-9)

	// Zero output tokens and zero content bytes do not create samples.
	zeroOut := base
	zeroOut.RequestID = "zero-out"
	zeroOut.Model = "zero-model"
	require.NoError(t, s.Register(ctx, zeroOut))
	require.NoError(t, s.Complete(ctx, "zero-out", nil, "zero-model", 0, nil, nil, nil))
	require.Zero(t, s.Ratio(ctx, "zero-model"))

	zeroBytes := base
	zeroBytes.RequestID = "zero-bytes"
	zeroBytes.Model = "bytes-model"
	zeroBytes.ContentBytes = 0
	require.NoError(t, s.Register(ctx, zeroBytes))
	require.NoError(t, s.Complete(ctx, "zero-bytes", nil, "bytes-model", 10, nil, nil, nil))
	require.Zero(t, s.Ratio(ctx, "bytes-model"))

	require.Zero(t, s.Ratio(ctx, ""))
	require.Zero(t, s.Ratio(ctx, "never-seen"))
}

func TestNilStoreNoop(t *testing.T) {
	s := NewStore(nil)
	ctx := context.Background()
	require.NoError(t, s.Register(ctx, Entry{RequestID: "x"}))
	require.NoError(t, s.Update(ctx, Entry{RequestID: "x"}))
	require.NoError(t, s.Finish(ctx, Entry{RequestID: "x"}))
	require.NoError(t, s.Complete(ctx, "x", []string{"y"}, "m", 10, nil, nil, nil))
	live, recent, err := s.List(ctx, Filter{})
	require.NoError(t, err)
	require.Nil(t, live)
	require.Nil(t, recent)
	require.Zero(t, s.Ratio(ctx, "m"))
	s.SetClock(func() time.Time { return time.Unix(1, 0) })

	// A Tracker backed by a no-op store still maintains its snapshot.
	tk := NewTracker(s, Entry{RequestID: "t"})
	require.NotNil(t, tk)
	tk.SetModel(ctx, "m")
	tk.SetStream(ctx, true)
	tk.SetRequestType(ctx, "stream")
	tk.SetEffort(ctx, "high")
	tk.SetInputTokens(5)
	tk.ObserveWrite([]byte("hi"))
	tk.ObserveSSE([]byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcd\"}\n\n"))
	snap := tk.Snapshot()
	require.Equal(t, "stream", snap.RequestType)
	require.True(t, snap.Stream)
	require.Equal(t, "high", snap.ReasoningEffort)
	require.NotNil(t, snap.InputTokens)
	require.Equal(t, 5, *snap.InputTokens)
	require.Equal(t, int64(4), snap.ContentBytes)
	require.Equal(t, 1, snap.EstOutputTokens)
	tk.Finish(false)
	snap = tk.Snapshot()
	require.True(t, snap.Done)
	require.NotNil(t, snap.DurationMs)
}

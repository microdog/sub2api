package liverequest

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTrackerSSEChunkingCommentsDoneAndCRLF(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	clock := base
	store := NewStore(nil)
	store.SetClock(func() time.Time { return clock })

	tk := NewTracker(store, Entry{RequestID: "r", StartedAtMs: base.UnixMilli()})

	evt := "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n"
	half := len(evt) / 2
	clock = base.Add(200 * time.Millisecond)
	tk.ObserveSSE([]byte(evt[:half]))
	snap := tk.Snapshot()
	require.Nil(t, snap.FirstTokenMs)
	require.Zero(t, snap.ContentBytes)

	clock = base.Add(1500 * time.Millisecond)
	tk.ObserveSSE([]byte(evt[half:]))
	snap = tk.Snapshot()
	require.NotNil(t, snap.FirstTokenMs)
	require.Equal(t, 1500, *snap.FirstTokenMs)
	require.Equal(t, int64(5), snap.ContentBytes)
	require.Equal(t, 2, snap.EstOutputTokens)

	// Comments and [DONE] do not move first-token timing or content, and CRLF
	// separators are accepted.
	clock = base.Add(2500 * time.Millisecond)
	tk.ObserveSSE([]byte(": keepalive\n\ndata: [DONE]\n\n"))
	tk.ObserveSSE([]byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"你好\"}\r\n\r\n"))
	snap = tk.Snapshot()
	require.Equal(t, 1500, *snap.FirstTokenMs)
	require.Equal(t, int64(11), snap.ContentBytes)
	require.Equal(t, 4, snap.EstOutputTokens)

	// Stream metadata does not set FirstTokenMs, but fixes the clock and TTFB.
	tk2 := NewTracker(store, Entry{RequestID: "r2", StartedAtMs: base.UnixMilli()})
	clock = base.Add(700 * time.Millisecond)
	tk2.ObserveSSE([]byte(": ping\n\ndata: [DONE]\n\n"))
	snap2 := tk2.Snapshot()
	require.Nil(t, snap2.FirstTokenMs)
	require.Zero(t, snap2.ContentBytes)
	tk2.MarkTTFB()
	clock = base.Add(1200 * time.Millisecond)
	tk2.ObserveSSE([]byte("data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3}}}\n\n"))
	tk2.MarkTTFB()
	tk2.BeginAttempt(clock, 1, "late")
	require.Nil(t, tk2.Snapshot().FirstTokenMs)
	require.Equal(t, 700, *tk2.Telemetry().TTFBMs)
	clock = base.Add(1900 * time.Millisecond)
	tk2.ObserveSSE([]byte("data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"f\",\"input\":{}}}\n\n"))
	snap2 = tk2.Snapshot()
	require.NotNil(t, snap2.FirstTokenMs)
	require.Equal(t, 1900, *snap2.FirstTokenMs)
	require.Zero(t, snap2.ContentBytes)

	// ObserveWrite sets the first-response fallback once.
	tk3 := NewTracker(store, Entry{RequestID: "r3", StartedAtMs: base.UnixMilli()})
	clock = base.Add(800 * time.Millisecond)
	tk3.ObserveWrite([]byte("x"))
	clock = base.Add(950 * time.Millisecond)
	tk3.ObserveWrite([]byte("y"))
	snap3 := tk3.Snapshot()
	require.NotNil(t, snap3.FirstTokenMs)
	require.Equal(t, 800, *snap3.FirstTokenMs)
	require.NotNil(t, tk3.Telemetry().FirstTextMs)
	require.Equal(t, 800, *tk3.Telemetry().FirstTextMs)
}

func TestStartsOutput(t *testing.T) {
	for data, want := range map[string]bool{
		``:                false,
		`[DONE]`:          false,
		`{"type":"ping"}`: false,
		`{"type":"message_start","message":{"content":[],"usage":{"input_tokens":3}}}`:                false,
		`{"type":"content_block_start","content_block":{"type":"text","text":""}}`:                    false,
		`{"type":"content_block_start","content_block":{"type":"thinking","thinking":""}}`:            false,
		`{"type":"content_block_start","content_block":{"type":"tool_use","name":"f","input":{}}}`:    true,
		`{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"a"}}`:             true,
		`{"type":"content_block_delta","delta":{"type":"signature_delta","signature":"a"}}`:           false,
		`{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{"}}`:       true,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`:     false,
		`{"choices":[{"delta":{"role":"assistant","content":""}}]}`:                                   false,
		`{"choices":[{"delta":{"role":"assistant","content":null,"tool_calls":[]}}]}`:                 false,
		`{"choices":[],"usage":{"prompt_tokens":1}}`:                                                  false,
		`{"choices":[{"delta":{"content":"a"}}]}`:                                                     true,
		`{"choices":[{"delta":{"reasoning_content":"a"}}]}`:                                           true,
		`{"choices":[{"delta":{"refusal":"a"}}]}`:                                                     true,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"f","arguments":""}}]}}]}`: true,
		`{"type":"response.created","response":{"id":"r"}}`:                                           false,
		`{"type":"response.output_item.added","item":{"type":"reasoning","summary":[]}}`:              false,
		`{"type":"response.output_text.delta","delta":""}`:                                            false,
		`{"type":"response.custom_tool_call_input.delta","delta":"a"}`:                                true,
		`{"candidates":[{"content":{"parts":[{"text":""}]}}]}`:                                        false,
		`{"candidates":[{"content":{"parts":[{"inlineData":{"data":"a"}}]}}]}`:                        true,
		`{"event_type":"interaction.created","interaction":{"id":"i"}}`:                               false,
		`{"event_type":"step.delta","delta":{"type":"image","data":"a"}}`:                             true,
	} {
		require.Equal(t, want, StartsOutput([]byte(data)), data)
	}

	const start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\n"
	require.False(t, SSEStartsOutput([]byte(start)))
	require.True(t, SSEStartsOutput([]byte(start+"data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"a\"}}\n\n")))
}

func TestTrackerTelemetry(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	clock := base
	store := NewStore(nil)
	store.SetClock(func() time.Time { return clock })

	tk := NewTracker(store, Entry{RequestID: "tel", StartedAtMs: base.UnixMilli()})
	require.Equal(t, Telemetry{}, tk.Telemetry())

	// TTFB overwrites on later successful responses.
	clock = base.Add(120 * time.Millisecond)
	tk.MarkTTFB()
	clock = base.Add(300 * time.Millisecond)
	tk.MarkTTFB()
	require.NotNil(t, tk.Telemetry().TTFBMs)
	require.Equal(t, 300, *tk.Telemetry().TTFBMs)

	// Reasoning arrives first; first text comes later.
	clock = base.Add(400 * time.Millisecond)
	tk.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"abc\"}}\n\n"))
	clock = base.Add(700 * time.Millisecond)
	tk.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n"))
	clock = base.Add(900 * time.Millisecond)
	tk.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\" there\"}}\n\n"))

	tel := tk.Telemetry()
	require.NotNil(t, tel.FirstReasoningMs)
	require.Equal(t, 400, *tel.FirstReasoningMs)
	require.NotNil(t, tel.FirstTextMs)
	require.Equal(t, 700, *tel.FirstTextMs)
	require.NotNil(t, tel.ResponseBytes)
	require.Greater(t, *tel.ResponseBytes, int64(0))

	// Upstream bytes overwrite; negative values are ignored.
	tk.SetUpstreamBytes(10)
	tk.SetUpstreamBytes(25)
	tk.SetUpstreamBytes(-1)
	tk.SetRequestBytes(0)
	tk.SetRequestBytes(64)
	require.Equal(t, int64(25), *tk.Telemetry().UpstreamBytes)
	require.Equal(t, int64(64), *tk.Telemetry().RequestBytes)

	// Telemetry remains readable after Finish, and late writes are ignored.
	beforeFinish := *tel.ResponseBytes
	tk.Finish(false)
	clock = base.Add(2 * time.Second)
	tk.MarkTTFB()
	tk.SetUpstreamBytes(99)
	tk.SetRequestBytes(99)
	tk.ObserveWrite([]byte("late"))
	tel = tk.Telemetry()
	require.Equal(t, 300, *tel.TTFBMs)
	require.Equal(t, int64(25), *tel.UpstreamBytes)
	require.Equal(t, int64(64), *tel.RequestBytes)
	require.Equal(t, beforeFinish, *tel.ResponseBytes)
}

// Every timing is measured from the attempt that answered: a failed first
// attempt, queueing and keepalive pings must not make TTFT and TTFB disagree.
func TestTrackerTimingsFollowTheAnsweringAttempt(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	clock := base
	store := NewStore(nil)
	store.SetClock(func() time.Time { return clock })
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }

	tk := NewTracker(store, Entry{RequestID: "failover", StartedAtMs: base.UnixMilli()})
	clock = at(1000)
	tk.ObserveSSE([]byte("data: {\"type\": \"ping\"}\n\n"))
	require.Nil(t, tk.Snapshot().FirstTokenMs, "a queue ping is not output")

	tk.BeginAttempt(at(2000), 1, "first")
	clock = at(2500)
	tk.MarkTTFB()
	require.Equal(t, 500, *tk.Telemetry().TTFBMs)

	tk.BeginAttempt(at(5000), 2, "second")
	require.Nil(t, tk.Telemetry().TTFBMs, "the failed attempt's TTFB is dropped")
	clock = at(5300)
	tk.MarkTTFB()
	clock = at(5400)
	tk.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n"))

	// Calls made after output began change neither the clock nor TTFB.
	clock = at(9000)
	tk.MarkTTFB()
	tk.BeginAttempt(at(9000), 2, "second")

	snap, tel := tk.Snapshot(), tk.Telemetry()
	require.Equal(t, int64(2), snap.AccountID)
	require.Equal(t, "second", snap.AccountName)
	require.Equal(t, 300, *tel.TTFBMs)
	require.Equal(t, 400, *snap.FirstTokenMs)
	require.Equal(t, 400, *tel.FirstTextMs)
}

func TestTrackerMultipleEventsOneChunkAndSplitSeparator(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	store := NewStore(nil)
	store.SetClock(func() time.Time { return base })
	tk := NewTracker(store, Entry{RequestID: "multi", StartedAtMs: base.UnixMilli()})

	chunk := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcd\"}\n\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"efgh\"}\n\n"
	// Split right between the two newlines that separate the events.
	split := len("data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcd\"}\n") + 1
	tk.ObserveSSE([]byte(chunk[:split]))
	tk.ObserveSSE([]byte(chunk[split:]))
	snap := tk.Snapshot()
	require.Equal(t, int64(8), snap.ContentBytes)
	require.Equal(t, 2, snap.EstOutputTokens)
}

func TestTrackerOversizedBufferDropped(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	store := NewStore(nil)
	store.SetClock(func() time.Time { return base })
	tk := NewTracker(store, Entry{RequestID: "big", StartedAtMs: base.UnixMilli()})

	big := bytes.Repeat([]byte("x"), sseBufferLimit+100)
	tk.ObserveSSE(big)
	require.Zero(t, tk.Snapshot().ContentBytes)

	tk.ObserveSSE([]byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcd\"}\n\n"))
	require.Equal(t, int64(4), tk.Snapshot().ContentBytes)
}

func TestTrackerSettersAndContextHelpers(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	store := NewStore(nil)
	store.SetClock(func() time.Time { return base })

	tk := NewTracker(store, Entry{RequestID: "set", StartedAtMs: base.UnixMilli()})
	require.Empty(t, tk.Snapshot().RequestType, "the type is unknown until the body is parsed")

	tk.SetStream(context.Background(), true)
	snap := tk.Snapshot()
	require.True(t, snap.Stream)
	require.Equal(t, "stream", snap.RequestType)

	tk.SetRequestType(context.Background(), "ws_v2")
	tk.SetStream(context.Background(), false)
	snap = tk.Snapshot()
	require.False(t, snap.Stream)
	require.Equal(t, "ws_v2", snap.RequestType)
	tk.SetStream(context.Background(), true)
	require.Equal(t, "ws_v2", tk.Snapshot().RequestType)

	tk.SetEffort(context.Background(), "high")
	tk.SetInputTokens(42)
	tk.SetModel(context.Background(), "gpt-5")
	snap = tk.Snapshot()
	require.Equal(t, "high", snap.ReasoningEffort)
	require.NotNil(t, snap.InputTokens)
	require.Equal(t, 42, *snap.InputTokens)
	require.Equal(t, "gpt-5", snap.Model)

	// Snapshot is a copy.
	*snap.InputTokens = 7
	require.Equal(t, 42, *tk.Snapshot().InputTokens)

	ctx := WithTracker(context.Background(), tk)
	require.Same(t, tk, TrackerFromContext(ctx))
	require.Nil(t, TrackerFromContext(context.Background()))
	var nilCtx context.Context
	require.Nil(t, TrackerFromContext(nilCtx))

	var nilTracker *Tracker
	nilTracker.SetModel(ctx, "m")
	nilTracker.SetStream(ctx, true)
	nilTracker.SetRequestType(ctx, "stream")
	nilTracker.SetEffort(ctx, "low")
	nilTracker.SetInputTokens(1)
	nilTracker.ObserveWrite([]byte("x"))
	nilTracker.ObserveSSE([]byte("data: [DONE]\n\n"))
	nilTracker.Finish(false)
	require.Equal(t, Entry{}, nilTracker.Snapshot())
}

func TestTrackerRatioAndEstimate(t *testing.T) {
	s, _, _ := newTestStore(t)
	ctx := context.Background()
	base := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return base })

	// Calibrate "cal" to 50/100 = 0.5 tokens per byte with three samples.
	for i := range 3 {
		id := "cal-" + string(rune('a'+i))
		require.NoError(t, s.Register(ctx, Entry{
			RequestID:    id,
			UserID:       2,
			Model:        "cal",
			StartedAtMs:  base.UnixMilli() - int64(i+1)*1000,
			Stream:       true,
			RequestType:  "stream",
			ContentBytes: 100,
		}))
		require.NoError(t, s.Complete(ctx, id, nil, "cal", 50, nil, nil, nil))
	}
	require.InDelta(t, 0.5, s.Ratio(ctx, "cal"), 1e-9)

	tk := NewTracker(s, Entry{
		RequestID:   "t1",
		UserID:      1,
		StartedAtMs: base.UnixMilli(),
		Stream:      true,
	})
	tk.SetModel(ctx, "cal")
	waitTrackerRatio(t, tk, "cal", 0.5)
	tk.ObserveSSE([]byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcdefgh\"}\n\n"))
	snap := tk.Snapshot()
	require.Equal(t, "cal", snap.Model)
	require.Equal(t, int64(8), snap.ContentBytes)
	require.Equal(t, 4, snap.EstOutputTokens) // 8 * 0.5, not the heuristic 2

	// Switching to an uncalibrated model falls back to the heuristic total.
	tk.SetModel(ctx, "uncalibrated")
	require.Equal(t, 2, tk.Snapshot().EstOutputTokens)
	tk.ObserveSSE([]byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcdefgh\"}\n\n"))
	snap = tk.Snapshot()
	require.Equal(t, int64(16), snap.ContentBytes)
	require.Equal(t, 4, snap.EstOutputTokens)

	tk.Finish(false)
	live, recent, err := s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Empty(t, live)
	require.Len(t, recent, 1)
	require.Equal(t, "t1", recent[0].RequestID)
	require.Equal(t, int64(16), recent[0].ContentBytes)
	require.Equal(t, 4, recent[0].EstOutputTokens)
	require.True(t, recent[0].Done)
	require.NotNil(t, recent[0].DurationMs)
}

func TestTrackerFinishPreservesCompleteValues(t *testing.T) {
	s, _, rdb := newTestStore(t)
	ctx := context.Background()
	base := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return base })

	tk := NewTracker(s, Entry{
		RequestID:   "req-1",
		UserID:      1,
		Model:       "m",
		StartedAtMs: base.UnixMilli() - 1000,
		Stream:      true,
	})
	require.Eventually(t, func() bool {
		_, err := rdb.Get(ctx, reqKey("req-1")).Result()
		return err == nil
	}, 2*time.Second, 5*time.Millisecond)

	tk.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n"))
	snap := tk.Snapshot()
	require.Equal(t, int64(5), snap.ContentBytes)
	require.NotNil(t, snap.FirstTokenMs)
	require.Equal(t, 1000, *snap.FirstTokenMs)

	in := 9
	ft := 400
	dur := 1500
	require.NoError(t, s.Complete(ctx, "req-1", nil, "m", 123, &in, &ft, &dur))

	tk.Finish(false)

	_, recent, err := s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Len(t, recent, 1)
	e := recent[0]
	require.True(t, e.Done)
	require.False(t, e.Failed)
	require.NotNil(t, e.OutputTokens)
	require.Equal(t, 123, *e.OutputTokens)
	require.NotNil(t, e.InputTokens)
	require.Equal(t, 9, *e.InputTokens)
	require.NotNil(t, e.FirstTokenMs)
	require.Equal(t, 400, *e.FirstTokenMs)
	require.NotNil(t, e.DurationMs)
	require.Equal(t, 1500, *e.DurationMs)
	require.Equal(t, 123, e.EstOutputTokens)
	require.Equal(t, int64(5), e.ContentBytes)
	require.Equal(t, "m", e.Model)
}

func TestTrackerConcurrentObserveSSEAndSetModel(t *testing.T) {
	s, _, _ := newTestStore(t)
	ctx := context.Background()
	tk := NewTracker(s, Entry{
		RequestID:   "conc",
		UserID:      1,
		StartedAtMs: time.Now().UnixMilli(),
		Stream:      true,
	})
	evt := []byte("data: {\"type\":\"response.output_text.delta\",\"delta\":\"abcd\"}\n\n")
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 25 {
				tk.ObserveSSE(evt)
				if i%5 == 0 {
					if g%2 == 0 {
						tk.SetModel(ctx, "m-a")
					} else {
						tk.SetModel(ctx, "m-b")
					}
					tk.SetInputTokens(g*100 + i)
					_ = tk.Snapshot()
				}
			}
		}(g)
	}
	wg.Wait()

	snap := tk.Snapshot()
	require.Equal(t, int64(4*25*4), snap.ContentBytes)
	require.Equal(t, 4*25, snap.EstOutputTokens)
	require.NotNil(t, snap.FirstTokenMs)

	tk.Finish(false)
	live, recent, err := s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Empty(t, live)
	require.Len(t, recent, 1)
	require.Equal(t, int64(4*25*4), recent[0].ContentBytes)
	require.Equal(t, 4*25, recent[0].EstOutputTokens)
}

func TestTrackerLastFlushAndFinishWithRedis(t *testing.T) {
	s, _, rdb := newTestStore(t)
	ctx := context.Background()
	base := time.UnixMilli(1_800_000_000_000)
	s.SetClock(func() time.Time { return base })

	tk := NewTracker(s, Entry{RequestID: "async", UserID: 1, StartedAtMs: base.UnixMilli()})
	require.Eventually(t, func() bool {
		_, err := rdb.Get(ctx, reqKey("async")).Result()
		return err == nil
	}, 2*time.Second, 5*time.Millisecond)

	tk.SetEffort(ctx, "medium")
	tk.Finish(false)
	got := getEntry(t, rdb, "async")
	require.Equal(t, "medium", got.ReasoningEffort)
	require.True(t, got.Done)

	// Finish is idempotent and does not panic on repeated calls.
	tk.Finish(true)
	got = getEntry(t, rdb, "async")
	require.True(t, got.Done)
	require.False(t, got.Failed)

	// Verify the entry is reachable through List after Finish (not dropped by
	// any in-flight Update).
	_, recent, err := s.List(ctx, Filter{UserID: 1})
	require.NoError(t, err)
	require.Len(t, recent, 1)
}

// Metadata set back to back right after registration must reach the store
// before any output, and the type must never be published as a wrong guess.
func TestTrackerPublishesMetadataWithoutOutput(t *testing.T) {
	s, _, rdb := newTestStore(t)
	ctx := context.Background()
	tk := NewTracker(s, Entry{RequestID: "meta", UserID: 1})
	require.Eventually(t, func() bool {
		return rdb.Exists(ctx, reqKey("meta")).Val() == 1
	}, 2*time.Second, 5*time.Millisecond)
	require.Empty(t, getEntry(t, rdb, "meta").RequestType)

	tk.SetModel(ctx, "m")
	tk.SetStream(ctx, true)
	tk.SetEffort(ctx, "high")
	require.Eventually(t, func() bool {
		e := getEntry(t, rdb, "meta")
		require.NotEqual(t, "sync", e.RequestType)
		return e.Model == "m" && e.RequestType == "stream" && e.Stream && e.ReasoningEffort == "high"
	}, 2*time.Second, time.Millisecond)
	tk.Finish(false)
}

func waitTrackerRatio(t *testing.T, tk *Tracker, model string, want float64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		tk.mu.Lock()
		got := tk.ratio
		cur := tk.entry.Model
		tk.mu.Unlock()
		if cur == model && got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ratio for %s not applied: model=%s ratio=%v want=%v", model, cur, got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

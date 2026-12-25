package service

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/stretchr/testify/require"
)

func TestApplyLiveRequestTelemetryCopiesValues(t *testing.T) {
	base := time.UnixMilli(1_800_000_000_000)
	clock := base
	store := liverequest.NewStore(nil)
	store.SetClock(func() time.Time { return clock })
	tracker := liverequest.NewTracker(store, liverequest.Entry{
		RequestID:   "telemetry",
		StartedAtMs: base.UnixMilli(),
	})

	clock = base.Add(250 * time.Millisecond)
	tracker.MarkTTFB()
	tracker.SetUpstreamBytes(50)
	tracker.SetRequestBytes(10)
	clock = base.Add(400 * time.Millisecond)
	tracker.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"abc\"}}\n\n"))
	clock = base.Add(600 * time.Millisecond)
	tracker.ObserveSSE([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n"))

	ctx := liverequest.WithTracker(context.Background(), tracker)
	log := &UsageLog{}
	ApplyLiveRequestTelemetry(ctx, log)

	require.NotNil(t, log.TTFBMs)
	require.Equal(t, 250, *log.TTFBMs)
	require.NotNil(t, log.FirstReasoningMs)
	require.Equal(t, 400, *log.FirstReasoningMs)
	require.NotNil(t, log.FirstTextMs)
	require.Equal(t, 600, *log.FirstTextMs)
	require.NotNil(t, log.RequestBytes)
	require.Equal(t, int64(10), *log.RequestBytes)
	require.NotNil(t, log.UpstreamBytes)
	require.Equal(t, int64(50), *log.UpstreamBytes)
	require.NotNil(t, log.ResponseBytes)
	require.Greater(t, *log.ResponseBytes, int64(0))

	// Nil-safe when the context, tracker, or log is absent.
	var nilCtx context.Context
	ApplyLiveRequestTelemetry(nilCtx, nil)
	ApplyLiveRequestTelemetry(context.Background(), &UsageLog{})
	ApplyLiveRequestTelemetry(nilCtx, log)
	require.Equal(t, 250, *log.TTFBMs)
}

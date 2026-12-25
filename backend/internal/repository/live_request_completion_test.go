package repository

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newServiceLiveTestStore(t *testing.T) *liverequest.Store {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return liverequest.NewStore(rdb)
}

func TestCompleteLiveRequestUsageWritesExactValues(t *testing.T) {
	store := newServiceLiveTestStore(t)
	ctx := context.Background()
	started := time.Now().Add(-2 * time.Second).UnixMilli()
	require.NoError(t, store.Register(ctx, liverequest.Entry{
		RequestID:    "client:req-1",
		UserID:       1,
		Model:        "claude-sonnet",
		Stream:       true,
		RequestType:  "stream",
		StartedAtMs:  started,
		ContentBytes: 400,
	}))

	usageCtx := context.WithValue(context.Background(), ctxkey.ClientRequestID, "req-1")
	service.CompleteLiveRequestUsage(usageCtx, store, &service.UsageLog{
		RequestID:           "client:req-1",
		Model:               "claude-sonnet",
		InputTokens:         100,
		CacheCreationTokens: 20,
		CacheReadTokens:     30,
		OutputTokens:        50,
		DurationMs:          new(2000),
		FirstTokenMs:        new(500),
	})

	_, recent, err := store.List(ctx, liverequest.Filter{UserID: 1})
	require.NoError(t, err)
	require.Len(t, recent, 1)
	entry := recent[0]
	require.True(t, entry.Done)
	require.NotNil(t, entry.OutputTokens)
	require.Equal(t, 50, *entry.OutputTokens)
	require.NotNil(t, entry.InputTokens)
	require.Equal(t, 150, *entry.InputTokens, "input includes cache creation and cache read tokens")
	require.NotNil(t, entry.DurationMs)
	require.Equal(t, 2000, *entry.DurationMs)
	require.NotNil(t, entry.FirstTokenMs)
	require.Equal(t, 500, *entry.FirstTokenMs)
	require.Equal(t, 50, entry.EstOutputTokens)
}

func TestCompleteLiveRequestUsageMatchesFallbackID(t *testing.T) {
	store := newServiceLiveTestStore(t)
	ctx := context.Background()
	require.NoError(t, store.Register(ctx, liverequest.Entry{
		RequestID:   "client:req-2",
		UserID:      1,
		Model:       "m",
		Stream:      true,
		StartedAtMs: time.Now().Add(-time.Second).UnixMilli(),
	}))

	usageCtx := context.WithValue(context.Background(), ctxkey.ClientRequestID, "req-2")
	service.CompleteLiveRequestUsage(usageCtx, store, &service.UsageLog{
		RequestID:    "upstream:abc",
		Model:        "m",
		OutputTokens: 12,
	})

	_, recent, err := store.List(ctx, liverequest.Filter{UserID: 1})
	require.NoError(t, err)
	require.Len(t, recent, 1)
	require.NotNil(t, recent[0].OutputTokens)
	require.Equal(t, 12, *recent[0].OutputTokens)
}

func TestCompleteLiveRequestUsageCalibratesRatio(t *testing.T) {
	store := newServiceLiveTestStore(t)
	ctx := context.Background()
	for i := range 3 {
		id := fmt.Sprintf("client:cal-%d", i)
		require.NoError(t, store.Register(ctx, liverequest.Entry{
			RequestID:    id,
			UserID:       1,
			Model:        "cal-model",
			Stream:       true,
			StartedAtMs:  time.Now().UnixMilli(),
			ContentBytes: 400,
		}))
		service.CompleteLiveRequestUsage(ctx, store, &service.UsageLog{
			RequestID:    id,
			Model:        "cal-model",
			OutputTokens: 50,
		})
	}
	ratio := store.Ratio(ctx, "cal-model")
	require.InDelta(t, 0.125, ratio, 0.0001)
}

package dto

import (
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/stretchr/testify/require"
)

func TestLiveRequestItemFromEntry_LiveDurationAndRate(t *testing.T) {
	nowMs := int64(100_000)
	entry := liverequest.Entry{
		RequestID:       "r1",
		UserID:          1,
		APIKeyID:        2,
		APIKeyName:      "laptop",
		GroupID:         new(int64(3)),
		GroupName:       "team",
		Model:           "claude-sonnet",
		ReasoningEffort: "high",
		RequestType:     "stream",
		Stream:          true,
		StartedAtMs:     nowMs - 5_000,
		FirstTokenMs:    new(800),
		InputTokens:     new(120),
		EstOutputTokens: 100,
		ContentBytes:    400,
	}

	item := LiveRequestItemFromEntry(entry, nowMs)
	require.Equal(t, int64(5_000), item.DurationMs)
	require.Nil(t, item.OutputTokens, "live rows have no exact output tokens")
	require.Equal(t, 100, item.EstOutputTokens)
	require.NotNil(t, item.OutputTPS)
	require.InDelta(t, 20.0, *item.OutputTPS, 0.001)
	require.Equal(t, "claude-sonnet", item.Model)
	require.Equal(t, "high", item.ReasoningEffort)
	require.Equal(t, "team", item.GroupName)
	require.Equal(t, "laptop", item.APIKeyName)
}

func TestLiveRequestItemFromEntry_LiveRateSuppressed(t *testing.T) {
	nowMs := int64(100_000)
	base := liverequest.Entry{StartedAtMs: nowMs - 5_000, EstOutputTokens: 100}

	t.Run("below minimum elapsed", func(t *testing.T) {
		e := base
		e.StartedAtMs = nowMs - 1_500
		require.Nil(t, LiveRequestItemFromEntry(e, nowMs).OutputTPS)
	})

	t.Run("no estimate", func(t *testing.T) {
		e := base
		e.EstOutputTokens = 0
		require.Nil(t, LiveRequestItemFromEntry(e, nowMs).OutputTPS)
	})

	t.Run("implausible rate is suppressed", func(t *testing.T) {
		e := base
		e.StartedAtMs = nowMs - 2_000
		e.EstOutputTokens = 1_000_000
		require.Nil(t, LiveRequestItemFromEntry(e, nowMs).OutputTPS)
	})
}

func TestLiveRequestItemFromEntry_DoneUsesExactValues(t *testing.T) {
	nowMs := int64(200_000)
	entry := liverequest.Entry{
		RequestID:       "r2",
		StartedAtMs:     100_000,
		FinishedAtMs:    130_000,
		Done:            true,
		OutputTokens:    new(1_000),
		InputTokens:     new(50),
		DurationMs:      new(20_000),
		EstOutputTokens: 900,
	}

	item := LiveRequestItemFromEntry(entry, nowMs)
	require.Equal(t, int64(20_000), item.DurationMs)
	require.NotNil(t, item.OutputTokens)
	require.Equal(t, 1_000, *item.OutputTokens)
	require.NotNil(t, item.OutputTPS)
	require.InDelta(t, 50.0, *item.OutputTPS, 0.001)
}

func TestLiveRequestItemFromEntry_DoneFallsBackToTimestamps(t *testing.T) {
	entry := liverequest.Entry{
		RequestID:    "r3",
		StartedAtMs:  1_000,
		FinishedAtMs: 4_000,
		Done:         true,
		OutputTokens: new(300),
	}

	item := LiveRequestItemFromEntry(entry, 99_000)
	require.Equal(t, int64(3_000), item.DurationMs)
	require.NotNil(t, item.OutputTPS)
	require.InDelta(t, 100.0, *item.OutputTPS, 0.001)
}

func TestLiveRequestItemFromEntry_DoneWithoutOutputHasNoRate(t *testing.T) {
	entry := liverequest.Entry{RequestID: "r4", StartedAtMs: 1_000, FinishedAtMs: 4_000, Done: true, Failed: true}
	item := LiveRequestItemFromEntry(entry, 99_000)
	require.Nil(t, item.OutputTokens)
	require.Nil(t, item.OutputTPS)
	require.True(t, item.Failed)
}

func TestBuildLiveRequestsSeparatesLists(t *testing.T) {
	now := time.UnixMilli(500_000)
	live := []liverequest.Entry{{RequestID: "a", StartedAtMs: 490_000}}
	recent := []liverequest.Entry{{RequestID: "b", StartedAtMs: 480_000, FinishedAtMs: 495_000, Done: true, OutputTokens: new(10)}}

	resp := BuildLiveRequests(live, recent, now)
	require.Equal(t, int64(500_000), resp.ServerTimeMs)
	require.Len(t, resp.Live, 1)
	require.Equal(t, "a", resp.Live[0].RequestID)
	require.Equal(t, int64(10_000), resp.Live[0].DurationMs)
	require.Len(t, resp.Recent, 1)
	require.Equal(t, "b", resp.Recent[0].RequestID)
	require.Equal(t, "1970-01-01T00:08:10Z", resp.Live[0].StartedAt)
}

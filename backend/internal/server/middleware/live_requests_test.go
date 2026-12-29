package middleware

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newLiveTestStore(t *testing.T) *liverequest.Store {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return liverequest.NewStore(rdb)
}

func liveTestAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		groupID := int64(9)
		c.Set(string(ContextKeyAPIKey), &service.APIKey{
			ID:      7,
			UserID:  3,
			Name:    "laptop",
			GroupID: &groupID,
			Group:   &service.Group{ID: groupID, Name: "team"},
			User:    &service.User{ID: 3, Username: "alice"},
		})
		c.Set(string(ContextKeyUser), AuthSubject{UserID: 3})
		ctx := context.WithValue(c.Request.Context(), ctxkey.ClientRequestID, "req-live-1")
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

func waitForLiveEntry(t *testing.T, store *liverequest.Store, filter liverequest.Filter, match func(liverequest.Entry) bool) liverequest.Entry {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		live, recent, err := store.List(context.Background(), filter)
		require.NoError(t, err)
		for _, list := range [][]liverequest.Entry{live, recent} {
			for _, e := range list {
				if match(e) {
					return e
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("matching entry not found; live=%+v recent=%+v", live, recent)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLiveRequestsTracksStreamingRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	var liveSeen liverequest.Entry
	var liveFound bool
	var tracker *liverequest.Tracker
	var rawWritten int64
	router := gin.New()
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	router.POST("/v1/messages", func(c *gin.Context) {
		ctx := c.Request.Context()
		tracker = liverequest.TrackerFromContext(ctx)
		require.NotNil(t, tracker)
		tracker.SetEffort(ctx, "high")
		tracker.SetModel(ctx, "claude-sonnet")
		tracker.SetStream(ctx, true)

		c.Writer.Header().Set("Content-Type", "text/event-stream")
		c.Writer.WriteHeader(http.StatusOK)
		ev1 := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":20}}}\n\n"
		ev2 := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello world\"}}\n\n"
		ev3 := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\" again\"}}\n\n"
		_, _ = c.Writer.WriteString(ev1)
		_, _ = c.Writer.WriteString(ev2)
		rawWritten += int64(len(ev1) + len(ev2))
		c.Writer.Flush()

		// Let the update throttle expire so the next delta flushes live counters.
		time.Sleep(550 * time.Millisecond)
		_, _ = c.Writer.WriteString(ev3)
		rawWritten += int64(len(ev3))
		c.Writer.Flush()

		liveSeen = waitForLiveEntry(t, store, liverequest.Filter{UserID: 3}, func(e liverequest.Entry) bool {
			return !e.Done && e.Model == "claude-sonnet" && e.ContentBytes == int64(len("Hello world again"))
		})
		liveFound = true
	})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/messages", nil))

	require.True(t, liveFound, "live entry must be visible while the request is running")
	require.Equal(t, "high", liveSeen.ReasoningEffort)
	require.Equal(t, "stream", liveSeen.RequestType)
	require.True(t, liveSeen.Stream)
	require.NotNil(t, liveSeen.FirstTokenMs)
	require.NotNil(t, liveSeen.InputTokens)
	require.Equal(t, 120, *liveSeen.InputTokens)
	require.Equal(t, int64(len("Hello world")+len(" again")), liveSeen.ContentBytes)
	require.Equal(t, "laptop", liveSeen.APIKeyName)
	require.Equal(t, "team", liveSeen.GroupName)
	require.Equal(t, "alice", liveSeen.UserName)
	require.Nil(t, liveSeen.OutputTokens, "live rows only carry the estimate")

	recentEntry := waitForLiveEntry(t, store, liverequest.Filter{UserID: 3}, func(e liverequest.Entry) bool {
		return e.Done
	})
	require.False(t, recentEntry.Failed)
	require.NotNil(t, recentEntry.DurationMs)
	require.GreaterOrEqual(t, *recentEntry.DurationMs, 550)
	require.Equal(t, liveSeen.EstOutputTokens, recentEntry.EstOutputTokens)

	tel := tracker.Telemetry()
	require.NotNil(t, tel.FirstTextMs, "streaming text event must record first-text timing")
	require.Nil(t, tel.FirstReasoningMs)
	require.NotNil(t, tel.ResponseBytes)
	require.Equal(t, rawWritten, *tel.ResponseBytes, "response bytes must include raw SSE framing")
}

func TestLiveRequestsCapturesRequestBodyAndResponseBytes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	const body = `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	const response = `{"ok":true}`
	var tracker *liverequest.Tracker
	router := gin.New()
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	router.POST("/v1/messages", func(c *gin.Context) {
		tracker = liverequest.TrackerFromContext(c.Request.Context())
		require.NotNil(t, tracker)
		_, _ = io.ReadAll(c.Request.Body)
		_, _ = c.Writer.WriteString(response)
		// Usage recording can snapshot telemetry from a worker before the
		// handler returns, so request bytes must already be visible here.
		inHandler := tracker.Telemetry()
		require.NotNil(t, inHandler.RequestBytes)
		require.Equal(t, int64(len(body)), *inHandler.RequestBytes)
	})

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)))

	tel := tracker.Telemetry()
	require.NotNil(t, tel.RequestBytes)
	require.Equal(t, int64(len(body)), *tel.RequestBytes)
	require.NotNil(t, tel.ResponseBytes)
	require.Equal(t, int64(len(response)), *tel.ResponseBytes)
}

func TestLiveRequestsSkipsNonPost(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	var sawTracker bool
	router := gin.New()
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	router.GET("/v1/models", func(c *gin.Context) {
		sawTracker = liverequest.TrackerFromContext(c.Request.Context()) != nil
		c.Status(http.StatusOK)
	})

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	require.False(t, sawTracker)
	live, recent, err := store.List(context.Background(), liverequest.Filter{UserID: 3})
	require.NoError(t, err)
	require.Empty(t, live)
	require.Empty(t, recent)
}

func TestLiveRequestsMarksFailedRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	router := gin.New()
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	router.POST("/v1/messages", func(c *gin.Context) {
		liverequest.TrackerFromContext(c.Request.Context()).SetModel(c.Request.Context(), "m")
		c.JSON(http.StatusBadRequest, gin.H{"error": "bad"})
	})

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/messages", nil))
	entry := waitForLiveEntry(t, store, liverequest.Filter{UserID: 3}, func(e liverequest.Entry) bool { return e.Done })
	require.True(t, entry.Failed)
	require.Equal(t, "m", entry.Model)
}

func TestLiveRequestsFinishesOnPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		defer func() { _ = recover() }()
		c.Next()
	})
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	router.POST("/v1/messages", func(c *gin.Context) {
		panic("boom")
	})

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/messages", nil))
	entry := waitForLiveEntry(t, store, liverequest.Filter{UserID: 3}, func(e liverequest.Entry) bool { return e.Done })
	require.True(t, entry.Failed)
}

func TestLiveRequestsSkipsNonInferencePaths(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	tracked := map[string]bool{}
	router := gin.New()
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	handler := func(c *gin.Context) {
		tracked[c.FullPath()] = liverequest.TrackerFromContext(c.Request.Context()) != nil
		c.Status(http.StatusOK)
	}
	router.POST("/v1/messages/count_tokens", handler)
	router.POST("/v1/embeddings", handler)
	router.POST("/v1/images/generations", handler)
	router.POST("/v1beta/models/*modelAction", handler)
	router.POST("/v1/messages", handler)

	for _, p := range []string{"/v1/messages/count_tokens", "/v1/embeddings", "/v1/images/generations"} {
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, p, nil))
	}
	require.False(t, tracked["/v1/messages/count_tokens"])
	require.False(t, tracked["/v1/embeddings"])
	require.False(t, tracked["/v1/images/generations"])

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.5:streamGenerateContent", nil))
	require.True(t, tracked["/v1beta/models/*modelAction"])

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/messages", nil))
	require.True(t, tracked["/v1/messages"])

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.5:countTokens", nil))
	require.False(t, tracked["/v1beta/models/*modelAction"])
}

func TestLiveRequestsDetectsSSEWithoutEventStreamContentType(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newLiveTestStore(t)

	var tracker *liverequest.Tracker
	router := gin.New()
	router.Use(liveTestAuth())
	router.Use(LiveRequests(store))
	router.POST("/v1/messages", func(c *gin.Context) {
		tracker = liverequest.TrackerFromContext(c.Request.Context())
		require.NotNil(t, tracker)
		// Proxies and passthrough upstreams can omit or mislabel the SSE
		// content type; the payload sniff must still parse text deltas.
		c.Writer.Header().Set("Content-Type", "application/json")
		_, _ = c.Writer.WriteString("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n\n")
	})

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/messages", nil))

	tel := tracker.Telemetry()
	require.NotNil(t, tel.FirstTextMs, "mislabeled SSE text event must record first-text timing")
	require.NotNil(t, tel.ResponseBytes)
}

package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/handler"
	adminhandler "github.com/Wei-Shaw/sub2api/internal/handler/admin"
	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newLiveRouteTestStore(t *testing.T) *liverequest.Store {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return liverequest.NewStore(rdb)
}

type liveRouteEnvelope struct {
	Code int                      `json:"code"`
	Data dto.LiveRequestsResponse `json:"data"`
}

func newLiveRouteTestRouter(store *liverequest.Store) *gin.Engine {
	gin.SetMode(gin.TestMode)
	userHandler := handler.NewUsageHandler(nil, nil, nil, nil, nil, store)
	adminUsageHandler := adminhandler.NewUsageHandler(nil, nil, nil, nil, store)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 42})
		c.Next()
	})
	router.GET("/api/v1/usage/live", userHandler.Live)
	router.GET("/api/v1/admin/usage/live", adminUsageHandler.Live)
	return router
}

func seedLiveRouteEntries(t *testing.T, store *liverequest.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	groupID := int64(5)
	require.NoError(t, store.Register(ctx, liverequest.Entry{
		RequestID: "mine-live", UserID: 42, UserName: "alice", APIKeyID: 1, GroupID: &groupID, GroupName: "team",
		AccountID: 11, AccountName: "upstream-a",
		Model: "claude-sonnet", StartedAtMs: now.Add(-3 * time.Second).UnixMilli(),
	}))
	started := now.Add(-10 * time.Second).UnixMilli()
	require.NoError(t, store.Register(ctx, liverequest.Entry{
		RequestID: "mine-done", UserID: 42, UserName: "alice", APIKeyID: 1, GroupID: &groupID, GroupName: "team",
		Model: "claude-sonnet", StartedAtMs: started,
	}))
	require.NoError(t, store.Finish(ctx, liverequest.Entry{
		RequestID: "mine-done", UserID: 42, UserName: "alice", APIKeyID: 1, GroupID: &groupID, GroupName: "team",
		AccountID: 11, AccountName: "upstream-a",
		Model: "claude-sonnet", StartedAtMs: started, OutputTokens: new(5),
	}))
	require.NoError(t, store.Register(ctx, liverequest.Entry{
		RequestID: "other-user", UserID: 7, UserName: "bob", APIKeyID: 2, Model: "claude-sonnet",
		StartedAtMs: now.Add(-2 * time.Second).UnixMilli(),
	}))
}

func TestUserLiveScopedToOwnRequests(t *testing.T) {
	store := newLiveRouteTestStore(t)
	seedLiveRouteEntries(t, store)
	router := newLiveRouteTestRouter(store)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/usage/live", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var env liveRouteEnvelope
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	require.Len(t, env.Data.Live, 1)
	require.Equal(t, "mine-live", env.Data.Live[0].RequestID)
	require.Len(t, env.Data.Recent, 1)
	require.Equal(t, "mine-done", env.Data.Recent[0].RequestID)
	require.NotNil(t, env.Data.Recent[0].OutputTokens)
	require.Equal(t, 5, *env.Data.Recent[0].OutputTokens)
	require.NotZero(t, env.Data.ServerTimeMs)
}

func TestUserLiveFilters(t *testing.T) {
	store := newLiveRouteTestStore(t)
	seedLiveRouteEntries(t, store)
	router := newLiveRouteTestRouter(store)

	t.Run("model filter excludes others", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/usage/live?model=other-model", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var env liveRouteEnvelope
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
		require.Empty(t, env.Data.Live)
		require.Empty(t, env.Data.Recent)
	})

	t.Run("api key filter", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/usage/live?api_key_id=999", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var env liveRouteEnvelope
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
		require.Empty(t, env.Data.Live)
	})

	t.Run("invalid filter is rejected", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/usage/live?api_key_id=abc", nil))
		require.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestUserLiveWithoutStoreReturnsEmpty(t *testing.T) {
	router := newLiveRouteTestRouter(nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/usage/live", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var env liveRouteEnvelope
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	require.Empty(t, env.Data.Live)
	require.Empty(t, env.Data.Recent)
}

func TestAdminLiveListsAllUsers(t *testing.T) {
	store := newLiveRouteTestStore(t)
	seedLiveRouteEntries(t, store)
	router := newLiveRouteTestRouter(store)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/usage/live", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var env liveRouteEnvelope
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	require.Len(t, env.Data.Live, 2)
	require.Equal(t, "other-user", env.Data.Live[0].RequestID)
	require.Equal(t, "mine-live", env.Data.Live[1].RequestID)
	require.Equal(t, "alice", env.Data.Live[1].UserName)
	require.Equal(t, int64(11), env.Data.Live[1].AccountID)
	require.Equal(t, "upstream-a", env.Data.Live[1].AccountName)
	require.Len(t, env.Data.Recent, 1)
	require.Equal(t, "upstream-a", env.Data.Recent[0].AccountName)
}

func TestUserLiveHidesUpstreamAccount(t *testing.T) {
	store := newLiveRouteTestStore(t)
	seedLiveRouteEntries(t, store)
	rec := httptest.NewRecorder()
	newLiveRouteTestRouter(store).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/usage/live", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "mine-live")
	require.NotContains(t, rec.Body.String(), "account")
	require.NotContains(t, rec.Body.String(), "upstream-a")
}

func TestAdminLiveFilters(t *testing.T) {
	store := newLiveRouteTestStore(t)
	seedLiveRouteEntries(t, store)
	router := newLiveRouteTestRouter(store)

	t.Run("user filter", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/usage/live?user_id=7", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var env liveRouteEnvelope
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
		require.Len(t, env.Data.Live, 1)
		require.Equal(t, "other-user", env.Data.Live[0].RequestID)
	})

	t.Run("group filter", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/usage/live?group_id=5", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var env liveRouteEnvelope
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
		require.Len(t, env.Data.Live, 1)
		require.Equal(t, "mine-live", env.Data.Live[0].RequestID)
	})

	t.Run("invalid user filter is rejected", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/usage/live?user_id=abc", nil))
		require.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

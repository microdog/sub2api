package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestClassifyContentRouteSupportedAliases(t *testing.T) {
	cases := []struct {
		path, method, protocol string
		kind                   contentRouteKind
	}{
		{"/v1/messages", http.MethodPost, contentProtocolAnthropic, contentRouteSupported},
		{"/antigravity/v1/messages/count_tokens", http.MethodPost, contentProtocolAnthropic, contentRouteSupported},
		{"/api/v3/responses", http.MethodPost, contentProtocolResponses, contentRouteSupported},
		{"/backend-api/codex/responses/compact", http.MethodPost, contentProtocolResponses, contentRouteSupported},
		{"/v1/chat/completions", http.MethodPost, contentProtocolChat, contentRouteSupported},
		{"/v1beta/models/gemini:generateContent", http.MethodPost, contentProtocolGemini, contentRouteSupported},
		{"/v1beta/models/gemini:countTokens", http.MethodPost, contentProtocolGemini, contentRouteSupported},
		{"/v1/systemone", http.MethodPost, contentProtocolText, contentRouteSupported},
		{"/v1/alpha/search", http.MethodPost, contentProtocolText, contentRouteSupported},
		{"/models", http.MethodGet, "", contentRouteDiscovery},
		{"/v1/models/gpt-4", http.MethodGet, "", contentRouteDiscovery},
		{"/v1/live/abc", http.MethodGet, "", contentRouteUnsupported},
		{"/backend-api/codex/abc", http.MethodGet, "", contentRouteUnsupported},
		{"/v1/images/tasks/abc", http.MethodGet, "", contentRouteUnsupported},
		{"/v1/realtime", http.MethodGet, "", contentRouteUnsupported},
		{"/v1/images/generations", http.MethodPost, "", contentRouteUnsupported},
	}
	for _, tc := range cases {
		t.Run(tc.path+"/"+tc.method, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(tc.method, tc.path, nil)
			kind, protocol := classifyContentRoute(c)
			require.Equal(t, tc.kind, kind)
			require.Equal(t, tc.protocol, protocol)
		})
	}
}

func TestUnsupportedContentBodyLeavesJSONAttachmentsToPolicy(t *testing.T) {
	bodies := []string{
		`{"model":"x","messages":[{"content":[{"type":"input_text","text":"ok"}]}]}`,
		`{"model":"x","messages":[{"content":[{"type":"image_url","image_url":{"url":"https://example.test/a.png"}}]}]}`,
		`{"model":"x","input":[{"type":"input_file","file_id":"file_123"}]}`,
		`{"model":"x","input":[{"type":"input_image","image_url":"data:image/png;base64,abc"}]}`,
	}
	for _, body := range bodies {
		t.Run(strings.TrimSpace(body[:24]), func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
			require.False(t, isUnsupportedContentBody(c))
		})
	}
}

func TestUnsupportedContentBodyRejectsMultipart(t *testing.T) {
	for _, contentType := range []string{"multipart/form-data; boundary=boundary", "application/x-www-form-urlencoded"} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader("--boundary"))
		c.Request.Header.Set("Content-Type", contentType)
		require.True(t, isUnsupportedContentBody(c))
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader("{}"))
	c.Request.Header.Set("Content-Type", "application/json")
	require.False(t, isUnsupportedContentBody(c))
}

type fakeContentProcessor struct {
	enabledValue    bool
	excludedGroupID int64
	admitErr        error
	admitCalls      int
	session         contentSession
	masked          []byte
	startErr        error
	info            service.ContentRequestInfo
}

func (p *fakeContentProcessor) admit(_ context.Context, identity service.ContentIdentity) (contentAdmission, error) {
	p.admitCalls++
	if p.admitErr != nil {
		return nil, p.admitErr
	}
	if !p.enabledValue || (p.excludedGroupID > 0 && p.excludedGroupID == identity.GroupID) {
		return nil, nil
	}
	return p, nil
}
func (p *fakeContentProcessor) start(info service.ContentRequestInfo, _ []byte) (contentSession, []byte, error) {
	p.info = info
	return p.session, p.masked, p.startErr
}

type fakeContentSession struct {
	startStatus  int
	startHeaders http.Header
	closed       bool
	writeErr     error
	flushErr     error
	finishErr    error
	flushed      bool
}

func (s *fakeContentSession) StartResponse(status int, headers http.Header) error {
	s.startStatus = status
	s.startHeaders = headers.Clone()
	return nil
}
func (s *fakeContentSession) WriteResponse(p []byte, dst io.Writer) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	_, err := dst.Write(p)
	return err
}
func (s *fakeContentSession) FlushResponse(dst io.Writer) error {
	if s.flushErr != nil {
		return s.flushErr
	}
	s.flushed = true
	_, err := dst.Write([]byte("flush"))
	return err
}
func (s *fakeContentSession) FinishResponse(io.Writer) error { return s.finishErr }
func (s *fakeContentSession) Close()                         { s.closed = true }

func contentTestRouter(processor *fakeContentProcessor, handler gin.HandlerFunc) *gin.Engine {
	router := gin.New()
	auth := func(c *gin.Context) {
		c.Set(string(ContextKeyAPIKey), &service.APIKey{ID: 7, UserID: 11, GroupID: new(int64(13))})
		c.Next()
	}
	router.POST("/v1/messages", auth, contentProcessingWithProcessor(processor, 1024, 512), handler)
	router.POST("/v1/systemone", auth, contentProcessingWithProcessor(processor, 1024, 512), handler)
	return router
}

func TestContentProcessingUnavailableBlocksHandler(t *testing.T) {
	processor := &fakeContentProcessor{enabledValue: true, startErr: &service.ContentProcessingError{StatusCode: http.StatusServiceUnavailable, Message: "safe unavailable"}}
	called := false
	router := contentTestRouter(processor, func(c *gin.Context) { called = true })
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"x"}`)))
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.False(t, called)
}

func TestContentProcessingUsesTrustedIdentityAndBodyLimit(t *testing.T) {
	session := &fakeContentSession{}
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(`{"model":"masked"}`)}
	router := contentTestRouter(processor, func(c *gin.Context) {
		body, _ := io.ReadAll(c.Request.Body)
		c.String(http.StatusCreated, string(body))
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"private"}`)))
	require.Equal(t, http.StatusCreated, response.Code)
	require.Equal(t, `{"model":"masked"}`, response.Body.String())
	require.Equal(t, int64(11), processor.info.Identity.UserID)
	require.Equal(t, int64(7), processor.info.Identity.APIKeyID)
	require.Equal(t, int64(13), processor.info.Identity.GroupID)
	require.Equal(t, int64(1024), processor.info.MaxBodyBytes)
	require.True(t, session.closed)
}

func TestContentResponseWriterStripsMetadataAfterPluginValidation(t *testing.T) {
	session := &fakeContentSession{}
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(`{}`)}
	router := contentTestRouter(processor, func(c *gin.Context) {
		c.Header("Content-Length", "99")
		c.Header("ETag", "stale")
		c.Header("Content-Encoding", "gzip")
		c.JSON(http.StatusAccepted, gin.H{"ok": true})
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusAccepted, response.Code)
	require.Empty(t, response.Header().Get("Content-Length"))
	require.Empty(t, response.Header().Get("ETag"))
	require.Empty(t, response.Header().Get("Content-Encoding"))
	require.Equal(t, "gzip", session.startHeaders.Get("Content-Encoding"))
}

func TestContentProcessingDisabledPreservesHandler(t *testing.T) {
	processor := &fakeContentProcessor{enabledValue: false}
	called := false
	router := contentTestRouter(processor, func(c *gin.Context) { called = true; c.Status(http.StatusNoContent) })
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
	require.True(t, called)
	require.Equal(t, http.StatusNoContent, response.Code)
}

func TestContentProcessingUsesTextLimitForExpansion(t *testing.T) {
	session := &fakeContentSession{}
	masked := strings.Repeat("x", 500)
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(masked)}
	router := contentTestRouter(processor, func(c *gin.Context) {
		body, _ := io.ReadAll(c.Request.Body)
		c.String(http.StatusOK, string(body))
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/systemone", strings.NewReader("x")))
	require.Equal(t, http.StatusOK, response.Code)
	require.Len(t, response.Body.String(), len(masked))
	require.Equal(t, int64(512), processor.info.MaxBodyBytes)
}

func TestContentResponseWriteFailureReturns503BeforeHeader(t *testing.T) {
	session := &fakeContentSession{writeErr: errors.New("plugin stream failed")}
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(`{}`)}
	router := contentTestRouter(processor, func(c *gin.Context) { c.String(http.StatusOK, "secret response") })
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.NotContains(t, response.Body.String(), "secret response")
	require.True(t, session.closed)
}

func TestContentResponseSSEFlushAndCancellationClose(t *testing.T) {
	session := &fakeContentSession{}
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(`{}`)}
	cancelled := false
	cancelRequest := func() {}
	router := contentTestRouter(processor, func(c *gin.Context) {
		c.Header("Content-Type", "text/event-stream")
		_, _ = c.Writer.Write([]byte("data: first\\n\\n"))
		c.Writer.Flush()
		cancelRequest()
		cancelled = true
		_, _ = c.Writer.Write([]byte("data: second\\n\\n"))
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancelRequest = cancel
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)).WithContext(ctx)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.True(t, cancelled)
	require.Equal(t, "text/event-stream", response.Header().Get("Content-Type"))
	require.Contains(t, response.Body.String(), "data: first")
	require.Contains(t, response.Body.String(), "data: second")
	require.True(t, session.closed)
}

func TestContentProcessingPreservesHandlerPanicRecovery(t *testing.T) {
	session := &fakeContentSession{}
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(`{}`)}
	router := gin.New()
	router.Use(gin.RecoveryWithWriter(io.Discard))
	router.POST("/v1/messages", func(c *gin.Context) {
		c.Set(string(ContextKeyAPIKey), &service.APIKey{ID: 7, UserID: 11})
	}, contentProcessingWithProcessor(processor, 1024), func(c *gin.Context) {
		panic("handler failed")
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusInternalServerError, response.Code)
	require.True(t, session.closed)
	require.Zero(t, session.startStatus)
}

func TestContentResponseFlushUsesSessionOutput(t *testing.T) {
	session := &fakeContentSession{}
	processor := &fakeContentProcessor{enabledValue: true, session: session, masked: []byte(`{}`)}
	router := contentTestRouter(processor, func(c *gin.Context) {
		_, _ = c.Writer.Write([]byte("chunk"))
		c.Writer.Flush()
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusOK, response.Code)
	require.Contains(t, response.Body.String(), "chunk")
	require.Contains(t, response.Body.String(), "flush")
	require.True(t, session.flushed)
}

func TestContentAdmissionErrorBlocksSupportedAndUnsupported(t *testing.T) {
	for _, path := range []string{"/v1/messages", "/v1/images/generations"} {
		t.Run(path, func(t *testing.T) {
			processor := &fakeContentProcessor{
				enabledValue: true,
				admitErr:     &service.ContentProcessingError{StatusCode: http.StatusServiceUnavailable, Message: "admission unavailable"},
			}
			called := false
			router := gin.New()
			auth := func(c *gin.Context) {
				c.Set(string(ContextKeyAPIKey), &service.APIKey{ID: 7, UserID: 11})
				c.Next()
			}
			router.POST(path, auth, contentProcessingWithProcessor(processor, 1024), func(c *gin.Context) { called = true })
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			require.False(t, called)
			require.Equal(t, 1, processor.admitCalls)
		})
	}
}

func TestContentProcessingGroupScopeBeforeMediaAndStreaming(t *testing.T) {
	const raw = `{"group_id":13,"input":"original"}`
	const media = `{"input":[{"type":"input_image","image_url":"https://example.test/pic"}]}`
	for _, tc := range []struct {
		name, path, body string
		group            int64
		status           int
		want             string
	}{
		{"excluded stream", "/v1/messages", raw, 13, 200, raw},
		{"other group ignores client hint", "/v1/messages", raw, 14, 200, "maskedflush"},
		{"ungrouped ignores client hint", "/v1/messages", raw, 0, 200, "maskedflush"},
		{"excluded attachment", "/v1/messages", media, 13, 200, media},
		{"protected attachment", "/v1/messages", media, 14, 200, "maskedflush"},
		{"excluded non-text route", "/v1/images/generations", raw, 13, 200, raw},
		{"protected non-text route", "/v1/images/generations", raw, 14, 415, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := &service.APIKey{ID: 7, UserID: 11}
			if tc.group != 0 {
				key.GroupID = &tc.group
			}
			session := &fakeContentSession{}
			processor := &fakeContentProcessor{enabledValue: true, excludedGroupID: 13, session: session, masked: []byte("masked")}
			router := gin.New()
			router.POST(tc.path, func(c *gin.Context) {
				c.Set(string(ContextKeyAPIKey), key)
			}, contentProcessingWithProcessor(processor, 1024), func(c *gin.Context) {
				c.Header("Content-Type", "text/event-stream")
				_, err := io.Copy(c.Writer, c.Request.Body)
				require.NoError(t, err)
				c.Writer.Flush()
			})
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			request.Header.Set("X-Group-ID", "13")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			require.Equal(t, tc.status, response.Code)
			if tc.status == http.StatusOK {
				require.Equal(t, tc.want, response.Body.String())
			}
		})
	}
}

func TestContentAdmissionDisabledSkipsUnsupportedRejection(t *testing.T) {
	processor := &fakeContentProcessor{}
	called := false
	router := gin.New()
	router.POST("/v1/images/generations", contentProcessingWithProcessor(processor, 1024), func(c *gin.Context) {
		called = true
		c.Status(http.StatusNoContent)
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/images/generations", strings.NewReader(`{}`)))
	require.True(t, called)
	require.Equal(t, http.StatusNoContent, response.Code)
	require.Equal(t, 1, processor.admitCalls)
}

func TestContentAdmissionMissingSessionFailsClosed(t *testing.T) {
	processor := &fakeContentProcessor{enabledValue: true}
	router := contentTestRouter(processor, func(c *gin.Context) { t.Fatal("handler must not run") })
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Equal(t, 1, processor.admitCalls)
}

func TestContentDiscoverySkipsAdmission(t *testing.T) {
	processor := &fakeContentProcessor{admitErr: &service.ContentProcessingError{StatusCode: http.StatusServiceUnavailable, Message: "should not be called"}}
	called := false
	router := gin.New()
	router.GET("/v1/models", contentProcessingWithProcessor(processor, 1024), func(c *gin.Context) {
		called = true
		c.Status(http.StatusNoContent)
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	require.True(t, called)
	require.Equal(t, http.StatusNoContent, response.Code)
	require.Zero(t, processor.admitCalls)
}

func findContentFailureLog(t *testing.T, logs *bytes.Buffer) map[string]any {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry["msg"] == "content_processing_failed" {
			return entry
		}
	}
	t.Fatalf("missing content_processing_failed log: %s", logs.String())
	return nil
}

func TestContentProcessingFailureLogsReasonWithoutClientLeak(t *testing.T) {
	cases := []struct {
		name      string
		processor *fakeContentProcessor
		status    int
		reason    string
	}{
		{
			name: "processing error warn",
			processor: &fakeContentProcessor{enabledValue: true, startErr: &service.ContentProcessingError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       "content_processing_unavailable",
				Message:    "safe unavailable",
				Reason:     "stream_recv:Unavailable",
			}},
			status: http.StatusServiceUnavailable,
			reason: "stream_recv:Unavailable",
		},
		{
			name: "processing error debug",
			processor: &fakeContentProcessor{enabledValue: true, startErr: &service.ContentProcessingError{
				StatusCode: http.StatusBadRequest,
				Type:       "content_policy_violation",
				Message:    "Request blocked by content processing policy",
				Reason:     "plugin_denied:privacy_policy_blocked",
			}},
			status: http.StatusBadRequest,
			reason: "plugin_denied:privacy_policy_blocked",
		},
		{
			name:      "unexpected error",
			processor: &fakeContentProcessor{enabledValue: true, admitErr: errors.New("private plugin failure")},
			status:    http.StatusServiceUnavailable,
			reason:    "unexpected_error",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })
			router := contentTestRouter(tc.processor, func(*gin.Context) {})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`)))
			require.Equal(t, tc.status, response.Code)
			require.NotContains(t, response.Body.String(), tc.reason)
			require.NotContains(t, response.Body.String(), "private plugin failure")
			entry := findContentFailureLog(t, &logs)
			require.Equal(t, tc.reason, entry["reason"])
		})
	}
}

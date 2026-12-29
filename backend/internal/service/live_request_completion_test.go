package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/liverequest"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// slowHeaderUpstream answers after a delay and marks TTFB as the real upstream
// client does when response headers arrive.
type slowHeaderUpstream struct {
	anthropicHTTPUpstreamRecorder
	delay time.Duration
}

func (u *slowHeaderUpstream) DoWithTLS(req *http.Request, _ string, _ int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	time.Sleep(u.delay)
	liverequest.TrackerFromContext(req.Context()).MarkTTFB()
	return u.resp, nil
}

// A request that waited before being forwarded must still report a TTFB no
// larger than the first-token time of the same usage record.
func TestForwardSharesClockWithTelemetry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const model = "claude-3-7-sonnet-20250219"
	body := []byte(`{"model":"` + model + `","stream":true,"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`)
	sse := `data: {"type":"message_start","message":{"usage":{"input_tokens":9}}}` + "\n\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}` + "\n\n" +
		`data: {"type":"message_delta","usage":{"output_tokens":7}}` + "\n\n" +
		`data: {"type":"message_stop"}` + "\n\n"
	upstream := &slowHeaderUpstream{delay: 30 * time.Millisecond}
	upstream.resp = &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sse)),
	}
	svc := &GatewayService{cfg: &config.Config{}, httpUpstream: upstream, rateLimitService: &RateLimitService{}}
	account := newAnthropicAPIKeyAccountForTest()
	tracker := liverequest.NewTracker(liverequest.NewStore(nil), liverequest.Entry{
		RequestID:   "queued",
		StartedAtMs: time.Now().Add(-10 * time.Second).UnixMilli(),
	})
	ctx := liverequest.WithTracker(context.Background(), tracker)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)

	result, err := svc.Forward(ctx, c, account, &ParsedRequest{Body: NewRequestBodyRef(body), Model: model, Stream: true})
	require.NoError(t, err)
	require.NotNil(t, result.FirstTokenMs)
	log := &UsageLog{}
	ApplyLiveRequestTelemetry(ctx, log)
	require.NotNil(t, log.TTFBMs)
	require.GreaterOrEqual(t, *log.TTFBMs, 30)
	require.LessOrEqual(t, *log.TTFBMs, *result.FirstTokenMs)
	require.Equal(t, account.ID, tracker.Snapshot().AccountID)
	require.Equal(t, account.Name, tracker.Snapshot().AccountName)
}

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

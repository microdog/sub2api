package service

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/antigravity"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAntigravityGeminiStreamTelemetry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := newAntigravityTestService(&config.Config{
		Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize},
	})

	tests := []struct {
		name           string
		lines          []string
		wantThoughts   int
		wantPresent    bool
		wantStopReason string
	}{
		{
			name: "explicit zero thoughts and finish reason",
			lines: []string{
				`data: {"candidates":[{"content":{"parts":[{"text":"Hello"}]}}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":20,"thoughtsTokenCount":0}}`,
				`data: {"candidates":[{"content":{"parts":[{"text":" world"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":30,"thoughtsTokenCount":0}}`,
			},
			wantThoughts:   0,
			wantPresent:    true,
			wantStopReason: "STOP",
		},
		{
			name: "absent thoughts and truncated stream",
			lines: []string{
				`data: {"candidates":[{"content":{"parts":[{"text":"Hello"}]}}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":20}}`,
			},
			wantThoughts:   0,
			wantPresent:    false,
			wantStopReason: "",
		},
		{
			name: "prompt blocked blockReason",
			lines: []string{
				`data: {"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":100}}`,
			},
			wantThoughts:   0,
			wantPresent:    false,
			wantStopReason: "SAFETY",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(strings.Join(tt.lines, "\n\n") + "\n\n")),
			}
			result, err := svc.handleGeminiStreamingResponse(c, resp, time.Now())
			require.NoError(t, err)
			require.NotNil(t, result)
			require.NotNil(t, result.usage)
			require.Equal(t, tt.wantPresent, result.usage.thinkingTokensPresent)
			require.Equal(t, tt.wantThoughts, result.usage.thinkingTokens)
			require.Equal(t, tt.wantStopReason, result.usage.stopReason)
		})
	}
}

func TestAntigravityClaudeStreamTelemetry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := newAntigravityTestService(&config.Config{
		Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize},
	})

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)

	const stream = `data: {"response":{"candidates":[{"content":{"parts":[{"text":"Hi"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10,"thoughtsTokenCount":0}}}` + "\n\n"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(stream)),
	}

	result, err := svc.handleClaudeStreamingResponse(c, resp, time.Now(), "gemini-2.5-pro")
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.usage)
	require.True(t, result.usage.thinkingTokensPresent)
	require.Zero(t, result.usage.thinkingTokens)
	require.Equal(t, "MAX_TOKENS", result.usage.stopReason)
}

func TestAntigravityClaudeNonStreamCollectTelemetry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := newAntigravityTestService(&config.Config{
		Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize},
	})

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)

	const stream = `data: {"response":{"candidates":[{"content":{"parts":[{"text":"Hi"}]}}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10}}}` + "\n\n" +
		`data: {"response":{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10,"thoughtsTokenCount":4}}}` + "\n\n"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(stream)),
	}

	_, result, err := svc.collectClaudeStreamResponse(c, resp, time.Now(), "gemini-2.5-pro")
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.usage)
	require.True(t, result.usage.thinkingTokensPresent)
	require.Equal(t, 4, result.usage.thinkingTokens)
	require.Equal(t, "STOP", result.usage.stopReason)
}

func TestMergeAntigravityCompatUsage_CopiesTelemetry(t *testing.T) {
	dst := &ClaudeUsage{}
	mergeAntigravityCompatUsage(dst, &antigravity.ClaudeUsage{
		InputTokens:           3,
		OutputTokens:          4,
		ThoughtsTokens:        0,
		ThoughtsTokensPresent: true,
		RawStopReason:         "STOP",
	})
	require.True(t, dst.thinkingTokensPresent)
	require.Zero(t, dst.thinkingTokens)
	require.Equal(t, "STOP", dst.stopReason)
	require.Equal(t, 3, dst.InputTokens)

	absent := &ClaudeUsage{}
	mergeAntigravityCompatUsage(absent, &antigravity.ClaudeUsage{InputTokens: 1})
	require.False(t, absent.thinkingTokensPresent)
	require.Empty(t, absent.stopReason)
}

func TestAntigravityUpstreamTelemetry(t *testing.T) {
	svc := &AntigravityGatewayService{}
	usage := &ClaudeUsage{}
	svc.extractSSEUsage(`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"output_tokens_details":{"thinking_tokens":0}}}}`, usage)
	require.True(t, usage.thinkingTokensPresent)
	require.Zero(t, usage.thinkingTokens)

	svc.extractSSEUsage(`data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":8,"output_tokens_details":{"thinking_tokens":6}}}`, usage)
	require.Equal(t, 6, usage.thinkingTokens)
	require.Equal(t, "max_tokens", usage.stopReason)

	nonStream := svc.extractClaudeUsage([]byte(`{"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":9,"output_tokens_details":{"thinking_tokens":0}}}`))
	require.True(t, nonStream.thinkingTokensPresent)
	require.Zero(t, nonStream.thinkingTokens)
	require.Equal(t, "end_turn", nonStream.stopReason)

	absent := svc.extractClaudeUsage([]byte(`{"usage":{"input_tokens":3,"output_tokens":9}}`))
	require.False(t, absent.thinkingTokensPresent)
	require.Empty(t, absent.stopReason)
}

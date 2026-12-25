package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestGeminiUsageTelemetry_ThoughtsPresenceAndFinishReason(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		wantThoughts int
		wantPresent  bool
		wantStop     string
	}{
		{
			name:         "thoughts absent and finishReason present",
			body:         `{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2}}`,
			wantThoughts: 0,
			wantPresent:  false,
			wantStop:     "STOP",
		},
		{
			name:         "thoughts reported as zero",
			body:         `{"candidates":[{"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughtsTokenCount":0}}`,
			wantThoughts: 0,
			wantPresent:  true,
			wantStop:     "MAX_TOKENS",
		},
		{
			name:         "thoughts positive with snake_case aliases",
			body:         `{"candidates":[{"finish_reason":"SAFETY"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughts_token_count":7}}`,
			wantThoughts: 7,
			wantPresent:  true,
			wantStop:     "SAFETY",
		},
		{
			name:         "finishReason missing",
			body:         `{"candidates":[{"content":{"parts":[{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughtsTokenCount":3}}`,
			wantThoughts: 3,
			wantPresent:  true,
			wantStop:     "",
		},
		{
			name:         "prompt blocked blockReason",
			body:         `{"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"},"usageMetadata":{"promptTokenCount":5}}`,
			wantThoughts: 0,
			wantPresent:  false,
			wantStop:     "PROHIBITED_CONTENT",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usage := extractGeminiUsage([]byte(tt.body))
			require.NotNil(t, usage)
			require.Equal(t, tt.wantPresent, usage.thinkingTokensPresent)
			require.Equal(t, tt.wantThoughts, usage.thinkingTokens)
			require.Equal(t, tt.wantStop, usage.stopReason)
		})
	}
}

func TestGeminiNonStreamConversion_TelemetryShapes(t *testing.T) {
	const body = `{"candidates":[{"content":{"parts":[{"text":"hi"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughtsTokenCount":0}}`
	var geminiResp map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &geminiResp))

	_, usage := convertGeminiToClaudeMessage(geminiResp, "gemini-2.5-pro", []byte(body), false)
	require.NotNil(t, usage)
	require.True(t, usage.thinkingTokensPresent)
	require.Zero(t, usage.thinkingTokens)
	require.Equal(t, "MAX_TOKENS", usage.stopReason)

	responsesResp, responsesUsage, err := geminiResponseToResponses(geminiResp, "gemini-2.5-pro", []byte(body), nil)
	require.NoError(t, err)
	require.NotNil(t, responsesResp)
	require.NotNil(t, responsesUsage)
	require.True(t, responsesUsage.thinkingTokensPresent)
	require.Zero(t, responsesUsage.thinkingTokens)
	require.Equal(t, "MAX_TOKENS", responsesUsage.stopReason)
}

func TestGeminiResponseToResponses_PreservesCollectedTelemetry(t *testing.T) {
	// The merged collected response lost finishReason/thoughts; the stream collector's
	// usage override carries telemetry even though it has no billable token counts.
	const body = `{"candidates":[{"content":{"parts":[{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2}}`
	var geminiResp map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &geminiResp))

	override := &ClaudeUsage{thinkingTokens: 0, thinkingTokensPresent: true, stopReason: "STOP"}
	_, usage, err := geminiResponseToResponses(geminiResp, "gemini-2.5-pro", []byte(body), override)
	require.NoError(t, err)
	require.NotNil(t, usage)
	require.Equal(t, 5, usage.InputTokens)
	require.Equal(t, 2, usage.OutputTokens)
	require.True(t, usage.thinkingTokensPresent)
	require.Zero(t, usage.thinkingTokens)
	require.Equal(t, "STOP", usage.stopReason)
}

func TestGeminiStreams_TelemetryAbsentAndTruncated(t *testing.T) {
	tests := []struct {
		name   string
		stream string
		want   ClaudeUsage
	}{
		{
			name:   "absent thoughts and finishReason present",
			stream: `data: {"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2}}` + "\n\n",
			want: ClaudeUsage{
				InputTokens:  5,
				OutputTokens: 2,
				stopReason:   "STOP",
			},
		},
		{
			name:   "explicit zero thoughts",
			stream: `data: {"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughtsTokenCount":0}}` + "\n\n",
			want: ClaudeUsage{
				InputTokens:           5,
				OutputTokens:          2,
				thinkingTokens:        0,
				thinkingTokensPresent: true,
				stopReason:            "MAX_TOKENS",
			},
		},
		{
			name:   "truncated stream without finishReason",
			stream: `data: {"candidates":[{"content":{"parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughtsTokenCount":4}}` + "\n\n",
			want: ClaudeUsage{
				InputTokens:           5,
				OutputTokens:          6,
				thinkingTokens:        4,
				thinkingTokensPresent: true,
			},
		},
		{
			name:   "prompt blocked blockReason",
			stream: `data: {"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"},"usageMetadata":{"promptTokenCount":5}}` + "\n\n",
			want: ClaudeUsage{
				InputTokens: 5,
				stopReason:  "PROHIBITED_CONTENT",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertGeminiStreamUsage(t, tt.stream, tt.want)
		})
	}
}

func TestGeminiCompatAntigravityRenderedStream_Telemetry(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	svc := &GeminiMessagesCompatService{}

	const stream = `data: {"candidates":[{"content":{"parts":[{"text":"hi"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":2,"thoughtsTokenCount":0}}` + "\n\n"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(stream)),
	}

	result, err := svc.handleStreamingResponseWithAntigravity(c, resp, time.Now(), "gemini-2.5-pro")
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.usage)
	require.True(t, result.usage.thinkingTokensPresent)
	require.Zero(t, result.usage.thinkingTokens)
	require.Equal(t, "STOP", result.usage.stopReason)
	require.Equal(t, 2, result.usage.OutputTokens)
}

package service

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAnthropicNativeSSEUsagePatch_ThinkingTokensAndStopReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		events         []string
		wantThinking   int
		wantPresent    bool
		wantStopReason string
	}{
		{
			name: "explicit zero thinking tokens counts as reported",
			events: []string{
				`{"type":"message_start","message":{"usage":{"input_tokens":5,"output_tokens_details":{"thinking_tokens":0}}}}`,
			},
			wantPresent: true,
		},
		{
			name: "message_delta reports thinking tokens and stop reason",
			events: []string{
				`{"type":"message_start","message":{"usage":{"input_tokens":5}}}`,
				`{"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":20,"output_tokens_details":{"thinking_tokens":42}}}`,
			},
			wantThinking:   42,
			wantPresent:    true,
			wantStopReason: "max_tokens",
		},
		{
			name: "missing thinking details stays absent",
			events: []string{
				`{"type":"message_start","message":{"usage":{"input_tokens":5}}}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":20}}`,
			},
			wantStopReason: "end_turn",
		},
		{
			name: "stop reason without usage object is still captured",
			events: []string{
				`{"type":"message_delta","delta":{"stop_reason":"tool_use"}}`,
			},
			wantStopReason: "tool_use",
		},
		{
			name: "empty stop reason is ignored",
			events: []string{
				`{"type":"message_delta","delta":{"stop_reason":""},"usage":{"output_tokens":1}}`,
			},
		},
	}

	svc := &GatewayService{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usage := &ClaudeUsage{}
			for _, event := range tt.events {
				svc.parseSSEUsage(event, usage)
			}
			require.Equal(t, tt.wantPresent, usage.thinkingTokensPresent)
			require.Equal(t, tt.wantThinking, usage.thinkingTokens)
			require.Equal(t, tt.wantStopReason, usage.stopReason)
		})
	}
}

func TestAnthropicPassthroughSSEUsage_ThinkingTokensAndStopReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		events         []string
		wantThinking   int
		wantPresent    bool
		wantStopReason string
	}{
		{
			name: "explicit zero thinking tokens counts as reported",
			events: []string{
				`{"type":"message_start","message":{"usage":{"input_tokens":5,"output_tokens_details":{"thinking_tokens":0}}}}`,
			},
			wantPresent: true,
		},
		{
			name: "message_delta reports thinking tokens and stop reason",
			events: []string{
				`{"type":"message_start","message":{"usage":{"input_tokens":5}}}`,
				`{"type":"message_delta","delta":{"stop_reason":"refusal"},"usage":{"output_tokens":20,"output_tokens_details":{"thinking_tokens":7}}}`,
			},
			wantThinking:   7,
			wantPresent:    true,
			wantStopReason: "refusal",
		},
		{
			name: "missing thinking details stays absent",
			events: []string{
				`{"type":"message_delta","delta":{"stop_reason":"stop_sequence"},"usage":{"output_tokens":20}}`,
			},
			wantStopReason: "stop_sequence",
		},
		{
			name: "stop reason with no usage object is captured",
			events: []string{
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`,
			},
			wantStopReason: "end_turn",
		},
		{
			name: "null stop reason is ignored",
			events: []string{
				`{"type":"message_delta","delta":{"stop_reason":null},"usage":{"output_tokens":1}}`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usage := &ClaudeUsage{}
			for _, event := range tt.events {
				parseSSEUsagePassthrough(event, usage)
			}
			require.Equal(t, tt.wantPresent, usage.thinkingTokensPresent)
			require.Equal(t, tt.wantThinking, usage.thinkingTokens)
			require.Equal(t, tt.wantStopReason, usage.stopReason)
		})
	}
}

func TestParseClaudeUsageFromResponseBody_ThinkingTokensAndStopReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		body           string
		wantThinking   int
		wantPresent    bool
		wantStopReason string
	}{
		{
			name:           "explicit zero thinking tokens counts as reported",
			body:           `{"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":2,"output_tokens_details":{"thinking_tokens":0}}}`,
			wantPresent:    true,
			wantStopReason: "end_turn",
		},
		{
			name:           "reported thinking tokens and stop reason",
			body:           `{"stop_reason":"max_tokens","usage":{"input_tokens":1,"output_tokens":2,"output_tokens_details":{"thinking_tokens":13}}}`,
			wantThinking:   13,
			wantPresent:    true,
			wantStopReason: "max_tokens",
		},
		{
			name: "absent thinking details and stop reason",
			body: `{"stop_reason":null,"usage":{"input_tokens":1,"output_tokens":2}}`,
		},
		{
			name:           "stop reason survives missing usage",
			body:           `{"stop_reason":"tool_use"}`,
			wantStopReason: "tool_use",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usage := parseClaudeUsageFromResponseBody([]byte(tt.body))
			require.Equal(t, tt.wantPresent, usage.thinkingTokensPresent)
			require.Equal(t, tt.wantThinking, usage.thinkingTokens)
			require.Equal(t, tt.wantStopReason, usage.stopReason)
		})
	}
}

func TestHandleNonStreamingResponse_ThinkingTokensAndStopReason(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name           string
		body           string
		wantThinking   int
		wantPresent    bool
		wantStopReason string
	}{
		{
			name:           "explicit zero thinking tokens counts as reported",
			body:           `{"id":"msg_1","type":"message","stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":7,"output_tokens_details":{"thinking_tokens":0}}}`,
			wantPresent:    true,
			wantStopReason: "end_turn",
		},
		{
			name:           "reported thinking tokens and stop reason",
			body:           `{"id":"msg_1","type":"message","stop_reason":"max_tokens","usage":{"input_tokens":12,"output_tokens":7,"output_tokens_details":{"thinking_tokens":9}}}`,
			wantThinking:   9,
			wantPresent:    true,
			wantStopReason: "max_tokens",
		},
		{
			name: "absent thinking details and stop reason",
			body: `{"id":"msg_1","type":"message","usage":{"input_tokens":12,"output_tokens":7}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader([]byte(tt.body))),
			}
			svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}

			usage, err := svc.handleNonStreamingResponse(context.Background(), resp, c, &Account{ID: 1}, "claude-sonnet-4-6", "claude-sonnet-4-6")
			require.NoError(t, err)
			require.NotNil(t, usage)
			require.Equal(t, tt.wantPresent, usage.thinkingTokensPresent)
			require.Equal(t, tt.wantThinking, usage.thinkingTokens)
			require.Equal(t, tt.wantStopReason, usage.stopReason)
		})
	}
}

func TestAnthropicPassthroughStreaming_CarriesStopReasonAndThinkingTokens(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)

	svc := &GatewayService{
		cfg:              &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}},
		rateLimitService: &RateLimitService{},
	}
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body: io.NopCloser(strings.NewReader(strings.Join([]string{
			`data: {"type":"message_start","message":{"usage":{"input_tokens":11,"output_tokens_details":{"thinking_tokens":0}}}}`,
			"",
			`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":5,"output_tokens_details":{"thinking_tokens":3}}}`,
			"",
			`data: {"type":"message_stop"}`,
			"",
		}, "\n"))),
	}

	result, err := svc.handleStreamingResponseAnthropicAPIKeyPassthrough(context.Background(), resp, c, &Account{ID: 1}, time.Now(), "claude-sonnet-4-6")
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.usage)
	require.True(t, result.usage.thinkingTokensPresent)
	require.Equal(t, 3, result.usage.thinkingTokens)
	require.Equal(t, "tool_use", result.usage.stopReason)
}

func TestAnthropicConversionResults_CarryStopReasonAndThinkingTokens(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	sseBody := func(stopReason string, thinking int, withDetails bool) string {
		delta := `{"type":"message_delta","delta":{"stop_reason":` + stopReason + `},"usage":{"output_tokens":120`
		if withDetails {
			delta += `,"output_tokens_details":{"thinking_tokens":` + strconv.Itoa(thinking) + `}`
		}
		delta += `}}`
		return strings.Join([]string{
			`event: message_start`,
			`data: {"type":"message_start","message":{"id":"msg_t","type":"message","role":"assistant","content":[],"model":"claude-sonnet-4.5","stop_reason":null,"usage":{"input_tokens":12,"output_tokens":1}}}`,
			``,
			`event: content_block_start`,
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":"hello"}}`,
			``,
			`event: message_delta`,
			`data: ` + delta,
			``,
			`event: message_stop`,
			`data: {"type":"message_stop"}`,
			``,
		}, "\n")
	}

	type handler func(resp *http.Response, c *gin.Context) (*ForwardResult, error)
	handlers := map[string]handler{
		"responses-buffered": func(resp *http.Response, c *gin.Context) (*ForwardResult, error) {
			return (&GatewayService{}).handleResponsesBufferedStreamingResponse(resp, c, "claude-sonnet-4.5", "claude-sonnet-4.5", nil, time.Now(), apicompat.ResponsesClientToolMapping{})
		},
		"responses-streaming": func(resp *http.Response, c *gin.Context) (*ForwardResult, error) {
			return (&GatewayService{}).handleResponsesStreamingResponse(resp, c, "claude-sonnet-4.5", "claude-sonnet-4.5", nil, time.Now(), apicompat.ResponsesClientToolMapping{})
		},
		"cc-buffered": func(resp *http.Response, c *gin.Context) (*ForwardResult, error) {
			return (&GatewayService{}).handleCCBufferedFromAnthropic(resp, c, "claude-sonnet-4.5", "claude-sonnet-4.5", nil, time.Now())
		},
		"cc-streaming": func(resp *http.Response, c *gin.Context) (*ForwardResult, error) {
			return (&GatewayService{}).handleCCStreamingFromAnthropic(resp, c, "claude-sonnet-4.5", "claude-sonnet-4.5", nil, time.Now())
		},
	}

	for name, run := range handlers {
		t.Run(name+"/reported", func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			resp := &http.Response{
				Header: http.Header{"x-request-id": []string{"rid_telemetry"}},
				Body:   io.NopCloser(strings.NewReader(sseBody(`"end_turn"`, 40, true))),
			}
			result, err := run(resp, c)
			require.NoError(t, err)
			require.NotNil(t, result)
			require.Equal(t, "end_turn", result.StopReason)
			require.True(t, result.Usage.thinkingTokensPresent)
			require.Equal(t, 40, result.Usage.thinkingTokens)
		})

		t.Run(name+"/absent", func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			resp := &http.Response{
				Header: http.Header{"x-request-id": []string{"rid_telemetry_absent"}},
				Body:   io.NopCloser(strings.NewReader(sseBody(`null`, 0, false))),
			}
			result, err := run(resp, c)
			require.NoError(t, err)
			require.NotNil(t, result)
			require.Equal(t, "", result.StopReason)
			require.False(t, result.Usage.thinkingTokensPresent)
		})
	}
}

func TestPartialStreamUsageResult_CarriesStopReason(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	resp := &http.Response{Header: http.Header{}}
	streamResult := &streamingResult{
		usage: &ClaudeUsage{InputTokens: 10, stopReason: "end_turn"},
	}

	result := partialStreamUsageResult(c, resp, streamResult, "claude-sonnet-4.6", "claude-sonnet-4.6", time.Now(), io.ErrUnexpectedEOF)
	require.NotNil(t, result)
	require.Equal(t, "end_turn", result.StopReason)
}

func TestBuildRecordUsageLog_TelemetryFields(t *testing.T) {
	t.Parallel()

	intPtr := func(v int) *int { return &v }
	strPtr := func(v string) *string { return &v }
	tests := []struct {
		name         string
		usage        ClaudeUsage
		stopReason   string
		cyberBlocked bool
		wantReason   *int
		wantStop     *string
	}{
		{
			name:       "reported zero thinking tokens and stop reason",
			usage:      ClaudeUsage{thinkingTokens: 0, thinkingTokensPresent: true},
			stopReason: "end_turn",
			wantReason: intPtr(0),
			wantStop:   strPtr("end_turn"),
		},
		{
			name:       "reported nonzero thinking tokens and stop reason",
			usage:      ClaudeUsage{thinkingTokens: 42, thinkingTokensPresent: true},
			stopReason: "max_tokens",
			wantReason: intPtr(42),
			wantStop:   strPtr("max_tokens"),
		},
		{
			name:  "absent thinking tokens and stop reason are NULL",
			usage: ClaudeUsage{},
		},
		{
			name:         "cyber rows stay NULL",
			usage:        ClaudeUsage{thinkingTokens: 5, thinkingTokensPresent: true},
			stopReason:   "end_turn",
			cyberBlocked: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &GatewayService{}
			result := &ForwardResult{
				RequestID:  "rid_telemetry",
				Model:      "claude-sonnet-4-6",
				Usage:      tt.usage,
				StopReason: tt.stopReason,
			}
			usageLog := svc.buildRecordUsageLog(
				context.Background(),
				&recordUsageCoreInput{CyberBlocked: tt.cyberBlocked},
				result,
				&APIKey{ID: 1},
				&User{ID: 2},
				&Account{ID: 3},
				nil,
				"claude-sonnet-4-6",
				1, 1, 1,
				0,
				false,
				nil,
			)
			if tt.wantReason == nil {
				require.Nil(t, usageLog.ReasoningTokens)
			} else {
				require.NotNil(t, usageLog.ReasoningTokens)
				require.Equal(t, *tt.wantReason, *usageLog.ReasoningTokens)
			}
			if tt.wantStop == nil {
				require.Nil(t, usageLog.StopReason)
			} else {
				require.NotNil(t, usageLog.StopReason)
				require.Equal(t, *tt.wantStop, *usageLog.StopReason)
			}
		})
	}
}

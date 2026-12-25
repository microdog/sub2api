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
	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestOpenAIUsageReasoningTokensPresence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		usage       string
		wantPresent bool
		want        int
	}{
		{"absent", `{"input_tokens":10,"output_tokens":5}`, false, 0},
		{"completion details zero", `{"input_tokens":10,"output_tokens":5,"completion_tokens_details":{"reasoning_tokens":0}}`, true, 0},
		{"output details zero", `{"input_tokens":10,"output_tokens":5,"output_tokens_details":{"reasoning_tokens":0}}`, true, 0},
		{"completion details positive", `{"input_tokens":10,"output_tokens":5,"completion_tokens_details":{"reasoning_tokens":7}}`, true, 7},
		{"output details positive", `{"input_tokens":10,"output_tokens":5,"output_tokens_details":{"reasoning_tokens":9}}`, true, 9},
		{"first reported wins", `{"completion_tokens_details":{"reasoning_tokens":4},"output_tokens_details":{"reasoning_tokens":9}}`, true, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usage, ok := openAIUsageFromGJSON(gjson.Parse(tc.usage))
			require.True(t, ok)
			assert.Equal(t, tc.wantPresent, usage.HasReasoningTokens)
			assert.Equal(t, tc.want, usage.ReasoningTokens)
		})
	}

	t.Run("responses usage copy carries presence", func(t *testing.T) {
		reported := copyOpenAIUsageFromResponsesUsage(&apicompat.ResponsesUsage{
			OutputTokensDetails: &apicompat.ResponsesOutputTokensDetails{ReasoningTokens: 0},
		})
		require.True(t, reported.HasReasoningTokens)
		assert.Zero(t, reported.ReasoningTokens)

		absent := copyOpenAIUsageFromResponsesUsage(&apicompat.ResponsesUsage{})
		require.False(t, absent.HasReasoningTokens)
	})

	t.Run("progressive merge keeps presence", func(t *testing.T) {
		dst := OpenAIUsage{}
		mergeOpenAIUsageNonZero(&dst, OpenAIUsage{HasReasoningTokens: true, ReasoningTokens: 0})
		require.True(t, dst.HasReasoningTokens)
		assert.Zero(t, dst.ReasoningTokens)
	})

	t.Run("explicit zero does not disable xAI reasoning fold", func(t *testing.T) {
		usage, ok := openAIUsageFromGJSON(gjson.Parse(`{"input_tokens":100,"output_tokens":20,"total_tokens":130,"completion_tokens_details":{"reasoning_tokens":0},"output_tokens_details":{"reasoning_tokens":10}}`))
		require.True(t, ok)
		require.True(t, usage.HasReasoningTokens)
		assert.Equal(t, 10, usage.ReasoningTokens)
		assert.Equal(t, 30, usage.OutputTokens)
	})
}

func TestOpenAIResponsesStopReasonCapture(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &OpenAIGatewayService{cfg: &config.Config{}}
	account := &Account{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	for _, tc := range []struct {
		name       string
		body       string
		wantReason string
		wantRT     bool
		wantRTV    int
	}{
		{
			name:       "completed",
			body:       `{"id":"resp_1","object":"response","status":"completed","output":[],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15,"output_tokens_details":{"reasoning_tokens":0}}}`,
			wantReason: "completed",
			wantRT:     true,
			wantRTV:    0,
		},
		{
			name:       "incomplete reason",
			body:       `{"id":"resp_2","object":"response","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`,
			wantReason: "max_output_tokens",
		},
	} {
		t.Run("json/"+tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			result, err := svc.handleNonStreamingResponse(context.Background(), resp, c, account, "gpt-5.4", "gpt-5.4")
			require.NoError(t, err)
			assert.Equal(t, tc.wantReason, result.stopReason)
			assert.Equal(t, tc.wantRT, result.usage.HasReasoningTokens)
			assert.Equal(t, tc.wantRTV, result.usage.ReasoningTokens)
		})
		t.Run("sse/"+tc.name, func(t *testing.T) {
			eventType := "response.completed"
			if tc.name == "incomplete reason" {
				eventType = "response.incomplete"
			}
			stream := "data: {\"type\":\"" + eventType + "\",\"response\":" + tc.body + "}\n\n"
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(stream)),
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			result, err := svc.handleStreamingResponse(context.Background(), resp, c, account, time.Now(), "gpt-5.4", "gpt-5.4")
			require.NoError(t, err)
			assert.Equal(t, tc.wantReason, result.stopReason)
			assert.Equal(t, tc.wantRT, result.usage.HasReasoningTokens)
			assert.Equal(t, tc.wantRTV, result.usage.ReasoningTokens)
		})
	}
}

func TestOpenAIPassthroughStopReasonCapture(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &OpenAIGatewayService{cfg: &config.Config{}}
	account := &Account{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
	const body = `{"id":"resp_p","object":"response","status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[],"usage":{"input_tokens":8,"output_tokens":4,"total_tokens":12,"output_tokens_details":{"reasoning_tokens":3}}}`

	t.Run("json", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		result, err := svc.handleNonStreamingResponsePassthrough(context.Background(), resp, c, account, "gpt-5.4", "gpt-5.4")
		require.NoError(t, err)
		assert.Equal(t, "content_filter", result.stopReason)
		require.True(t, result.usage.HasReasoningTokens)
		assert.Equal(t, 3, result.usage.ReasoningTokens)
	})

	t.Run("sse", func(t *testing.T) {
		stream := "data: {\"type\":\"response.incomplete\",\"response\":" + body + "}\n\n"
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(stream)),
		}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		result, err := svc.handleStreamingResponsePassthrough(context.Background(), resp, c, account, time.Now(), "gpt-5.4", "gpt-5.4")
		require.NoError(t, err)
		assert.Equal(t, "content_filter", result.stopReason)
		require.True(t, result.usage.HasReasoningTokens)
		assert.Equal(t, 3, result.usage.ReasoningTokens)
	})
}

func TestOpenAIChatCompletionsStopReasonCapture(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &OpenAIGatewayService{cfg: &config.Config{}}
	account := &Account{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	for _, tc := range []struct {
		name       string
		eventType  string
		response   string
		wantReason string
		wantRT     bool
		wantRTV    int
	}{
		{
			name:       "completed",
			eventType:  "response.completed",
			response:   `{"id":"resp_cc","object":"response","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15,"output_tokens_details":{"reasoning_tokens":0}}}`,
			wantReason: "completed",
			wantRT:     true,
			wantRTV:    0,
		},
		{
			name:       "incomplete reason",
			eventType:  "response.incomplete",
			response:   `{"id":"resp_cc2","object":"response","model":"gpt-5.4","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15,"output_tokens_details":{"reasoning_tokens":6}}}`,
			wantReason: "max_output_tokens",
			wantRT:     true,
			wantRTV:    6,
		},
	} {
		stream := "data: {\"type\":\"" + tc.eventType + "\",\"response\":" + tc.response + "}\n\n"

		t.Run("buffered/"+tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(stream)),
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
			result, err := svc.handleChatBufferedStreamingResponse(resp, c, account, "gpt-5.4", "gpt-5.4", "gpt-5.4", time.Now())
			require.NoError(t, err)
			assert.Equal(t, tc.wantReason, result.StopReason)
			assert.Equal(t, tc.wantRT, result.Usage.HasReasoningTokens)
			assert.Equal(t, tc.wantRTV, result.Usage.ReasoningTokens)
		})

		t.Run("streaming/"+tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(stream)),
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
			result, err := svc.handleChatStreamingResponse(resp, c, account, "gpt-5.4", "gpt-5.4", "gpt-5.4", time.Now(), 0)
			require.NoError(t, err)
			assert.Equal(t, tc.wantReason, result.StopReason)
			assert.Equal(t, tc.wantRT, result.Usage.HasReasoningTokens)
			assert.Equal(t, tc.wantRTV, result.Usage.ReasoningTokens)
		})
	}
}

func TestOpenAIRawChatCompletionsStopReasonCapture(t *testing.T) {
	t.Run("terminal state keeps first non-empty finish_reason", func(t *testing.T) {
		var state openAIRawStreamTerminalState
		state.ObserveDataLine(`{"choices":[{"index":0,"finish_reason":null}]}`)
		assert.Empty(t, state.FinishReason())
		state.ObserveDataLine(`{"choices":[{"index":0,"finish_reason":"length"}]}`)
		state.ObserveDataLine(`{"choices":[{"index":0,"finish_reason":"stop"}]}`)
		assert.Equal(t, "length", state.FinishReason())
		assert.True(t, state.Terminated())
	})

	t.Run("buffered response", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		svc := &OpenAIGatewayService{cfg: telemetryRawChatConfig()}
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-5.4","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6,"completion_tokens_details":{"reasoning_tokens":0}}}`,
			)),
		}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		result, err := svc.bufferRawChatCompletions(c, resp, telemetryRawChatAccount(), "gpt-5.4", "gpt-5.4", "gpt-5.4", nil, nil, time.Now())
		require.NoError(t, err)
		assert.Equal(t, "tool_calls", result.StopReason)
		require.True(t, result.Usage.HasReasoningTokens)
		assert.Zero(t, result.Usage.ReasoningTokens)
	})

	t.Run("streaming response", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		svc := &OpenAIGatewayService{cfg: telemetryRawChatConfig()}
		stream := strings.Join([]string{
			`data: {"id":"chatcmpl_2","object":"chat.completion.chunk","model":"gpt-5.4","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}`,
			"",
			`data: {"id":"chatcmpl_2","object":"chat.completion.chunk","model":"gpt-5.4","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			"",
			`data: {"id":"chatcmpl_2","object":"chat.completion.chunk","model":"gpt-5.4","choices":[],"usage":{"prompt_tokens":6,"completion_tokens":3,"total_tokens":9,"completion_tokens_details":{"reasoning_tokens":2}}}`,
			"",
			"data: [DONE]",
			"",
		}, "\n")
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(stream)),
		}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		result, err := svc.streamRawChatCompletions(c, resp, telemetryRawChatAccount(), "gpt-5.4", "gpt-5.4", "gpt-5.4", nil, nil, time.Now(), 0)
		require.NoError(t, err)
		assert.Equal(t, "stop", result.StopReason)
		require.True(t, result.Usage.HasReasoningTokens)
		assert.Equal(t, 2, result.Usage.ReasoningTokens)
	})
}

func TestOpenAIRecordUsageSetsReasoningTokensAndStopReason(t *testing.T) {
	usageRepo := &openAIRecordUsageLogRepoStub{inserted: true}
	svc := newOpenAIRecordUsageServiceForTest(usageRepo, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
	swapInOpenAILadderCatalog(t, svc)
	apiKey := openAIRecordUsageAPIKeyWithGroup(svc, 11, false)
	user := &User{ID: 20}
	account := &Account{ID: 30, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	record := func(t *testing.T, result *OpenAIForwardResult, cyberBlocked bool) *UsageLog {
		t.Helper()
		require.NoError(t, svc.RecordUsage(context.Background(), &OpenAIRecordUsageInput{
			Result:       result,
			APIKey:       apiKey,
			User:         user,
			Account:      account,
			CyberBlocked: cyberBlocked,
		}))
		require.NotNil(t, usageRepo.lastLog)
		return usageRepo.lastLog
	}

	t.Run("reported zero and stop reason", func(t *testing.T) {
		log := record(t, &OpenAIForwardResult{
			RequestID:  "resp_rt_0",
			Model:      "gpt-5.4",
			Usage:      OpenAIUsage{InputTokens: 10, OutputTokens: 5, HasReasoningTokens: true, ReasoningTokens: 0},
			StopReason: "completed",
		}, false)
		require.NotNil(t, log.ReasoningTokens)
		assert.Zero(t, *log.ReasoningTokens)
		require.NotNil(t, log.StopReason)
		assert.Equal(t, "completed", *log.StopReason)
	})

	t.Run("absent reasoning and stop reason stay null", func(t *testing.T) {
		log := record(t, &OpenAIForwardResult{
			RequestID: "resp_rt_absent",
			Model:     "gpt-5.4",
			Usage:     OpenAIUsage{InputTokens: 10, OutputTokens: 5},
		}, false)
		assert.Nil(t, log.ReasoningTokens)
		assert.Nil(t, log.StopReason)
	})

	t.Run("cyber rows stay null", func(t *testing.T) {
		log := record(t, &OpenAIForwardResult{
			RequestID:  "resp_rt_cyber",
			Model:      "gpt-5.4",
			Usage:      OpenAIUsage{InputTokens: 10, OutputTokens: 5, HasReasoningTokens: true, ReasoningTokens: 4},
			StopReason: "completed",
		}, true)
		assert.Nil(t, log.ReasoningTokens)
		assert.Nil(t, log.StopReason)
	})

	t.Run("multi-turn sums reported turns", func(t *testing.T) {
		log := record(t, &OpenAIForwardResult{
			RequestID: "resp_rt_turns",
			Model:     "gpt-5.4",
			Usage:     OpenAIUsage{InputTokens: 30, OutputTokens: 15},
			TurnUsages: []OpenAIUsage{
				{InputTokens: 10, OutputTokens: 5, HasReasoningTokens: true, ReasoningTokens: 3},
				{InputTokens: 10, OutputTokens: 5},
				{InputTokens: 10, OutputTokens: 5, HasReasoningTokens: true, ReasoningTokens: 0},
			},
			StopReason: "end_turn",
		}, false)
		require.NotNil(t, log.ReasoningTokens)
		assert.Equal(t, 3, *log.ReasoningTokens)
		require.NotNil(t, log.StopReason)
		assert.Equal(t, "end_turn", *log.StopReason)
	})

	t.Run("multi-turn with no reported reasoning stays null", func(t *testing.T) {
		log := record(t, &OpenAIForwardResult{
			RequestID: "resp_rt_turns_absent",
			Model:     "gpt-5.4",
			Usage:     OpenAIUsage{InputTokens: 20, OutputTokens: 10},
			TurnUsages: []OpenAIUsage{
				{InputTokens: 10, OutputTokens: 5},
				{InputTokens: 10, OutputTokens: 5},
			},
		}, false)
		assert.Nil(t, log.ReasoningTokens)
	})
}

func TestOpenAIRecordUsageSkipsLiveTelemetryForCyberRows(t *testing.T) {
	usageRepo := &openAIRecordUsageLogRepoStub{inserted: true}
	svc := newOpenAIRecordUsageServiceForTest(usageRepo, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
	swapInOpenAILadderCatalog(t, svc)
	apiKey := openAIRecordUsageAPIKeyWithGroup(svc, 11, false)
	user := &User{ID: 20}
	account := &Account{ID: 30, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	tracker := liverequest.NewTracker(liverequest.NewStore(nil), liverequest.Entry{RequestID: "resp_rt_telemetry"})
	tracker.SetRequestBytes(12)
	tracker.SetUpstreamBytes(34)
	ctx := liverequest.WithTracker(context.Background(), tracker)

	for _, tc := range []struct {
		name    string
		cyber   bool
		wantSet bool
	}{
		{"normal row records telemetry", false, true},
		{"cyber row skips telemetry", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, svc.RecordUsage(ctx, &OpenAIRecordUsageInput{
				Result:       &OpenAIForwardResult{RequestID: "resp_rt_telemetry", Model: "gpt-5.4", Usage: OpenAIUsage{InputTokens: 10, OutputTokens: 5}},
				APIKey:       apiKey,
				User:         user,
				Account:      account,
				CyberBlocked: tc.cyber,
			}))
			log := usageRepo.lastLog
			require.NotNil(t, log)
			if tc.wantSet {
				require.NotNil(t, log.RequestBytes)
				require.Equal(t, int64(12), *log.RequestBytes)
				require.NotNil(t, log.UpstreamBytes)
				require.Equal(t, int64(34), *log.UpstreamBytes)
			} else {
				require.Nil(t, log.RequestBytes)
				require.Nil(t, log.UpstreamBytes)
			}
		})
	}
}

func telemetryRawChatConfig() *config.Config {
	return &config.Config{}
}

func telemetryRawChatAccount() *Account {
	return &Account{
		ID:       101,
		Name:     "raw-openai-apikey",
		Platform: PlatformOpenAI,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "sk-test",
			"base_url": "http://upstream.example",
		},
	}
}

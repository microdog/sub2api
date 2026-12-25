package antigravity

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGeminiUsageMetadataThoughtsPresence(t *testing.T) {
	tests := []struct {
		name      string
		usage     string
		wantValue int
		wantOK    bool
	}{
		{name: "absent", usage: `{"promptTokenCount":10}`, wantValue: 0, wantOK: false},
		{name: "explicit zero", usage: `{"promptTokenCount":10,"thoughtsTokenCount":0}`, wantValue: 0, wantOK: true},
		{name: "positive", usage: `{"promptTokenCount":10,"thoughtsTokenCount":7}`, wantValue: 7, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var meta GeminiUsageMetadata
			require.NoError(t, json.Unmarshal([]byte(tt.usage), &meta))
			value, ok := meta.ReportedThoughtsTokens()
			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.wantValue, value)
		})
	}
}

func TestTransformGeminiToClaudeTelemetry(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		wantThoughts int
		wantPresent  bool
		wantRawStop  string
		wantStop     string
	}{
		{
			name:         "explicit zero thoughts and finish reason",
			body:         `{"candidates":[{"content":{"parts":[{"text":"hi"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":2,"thoughtsTokenCount":0}}`,
			wantThoughts: 0,
			wantPresent:  true,
			wantRawStop:  "MAX_TOKENS",
			wantStop:     "max_tokens",
		},
		{
			name:        "absent thoughts and finish reason",
			body:        `{"candidates":[{"content":{"parts":[{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":2}}`,
			wantPresent: false,
			wantRawStop: "",
			wantStop:    "end_turn",
		},
		{
			name:        "prompt blocked records block reason",
			body:        `{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":10}}`,
			wantPresent: false,
			wantRawStop: "SAFETY",
			wantStop:    "refusal",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			respBytes, usage, err := TransformGeminiToClaude([]byte(tt.body), "gemini-2.5-pro")
			require.NoError(t, err)
			require.NotNil(t, usage)
			require.Equal(t, tt.wantPresent, usage.ThoughtsTokensPresent)
			require.Equal(t, tt.wantThoughts, usage.ThoughtsTokens)
			require.Equal(t, tt.wantRawStop, usage.RawStopReason)

			var resp ClaudeResponse
			require.NoError(t, json.Unmarshal(respBytes, &resp))
			require.Equal(t, tt.wantStop, resp.StopReason)
		})
	}
}

func TestStreamingProcessorTelemetry(t *testing.T) {
	t.Run("thoughts presence retained and finish reason captured", func(t *testing.T) {
		p := NewStreamingProcessor("gemini-2.5-pro")
		_ = p.ProcessLine(`data: {"candidates":[{"content":{"parts":[{"text":"plan","thought":true}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":2,"thoughtsTokenCount":0}}`)
		_ = p.ProcessLine(`data: {"candidates":[{"content":{"parts":[{"text":"hi"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":3}}`)

		_, usage := p.Finish()
		require.NotNil(t, usage)
		require.True(t, usage.ThoughtsTokensPresent)
		require.Zero(t, usage.ThoughtsTokens)
		require.Equal(t, "STOP", usage.RawStopReason)
	})

	t.Run("absent thoughts and truncated stream stay empty", func(t *testing.T) {
		p := NewStreamingProcessor("gemini-2.5-pro")
		_ = p.ProcessLine(`data: {"candidates":[{"content":{"parts":[{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":3}}`)

		_, usage := p.Finish()
		require.NotNil(t, usage)
		require.False(t, usage.ThoughtsTokensPresent)
		require.Empty(t, usage.RawStopReason)
	})

	t.Run("prompt blocked records block reason", func(t *testing.T) {
		p := NewStreamingProcessor("gemini-2.5-pro")
		_ = p.ProcessLine(`data: {"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":10}}`)

		_, usage := p.Finish()
		require.NotNil(t, usage)
		require.Equal(t, "SAFETY", usage.RawStopReason)
	})
}

package liverequest

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHeuristicTokens(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int
	}{
		{"empty", "", 0},
		{"one ascii", "a", 1},
		{"four ascii", "abcd", 1},
		{"five ascii", "abcde", 2},
		{"eight ascii", "abcdefgh", 2},
		{"cjk", "你好", 2},
		{"mixed", "héllo", 2},
		{"emoji", "😀", 1},
		{"ascii plus cjk", "abc你", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, heuristicTokens(tc.in))
		})
	}
}

func TestParseSSEEventTextAndReasoningSplit(t *testing.T) {
	cases := []struct {
		name           string
		event          string
		wantText       int64
		wantReasoning  int64
		wantTotalBytes int64
	}{
		{
			name:           "anthropic text delta",
			event:          `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}`,
			wantText:       5,
			wantTotalBytes: 5,
		},
		{
			name:           "anthropic thinking delta",
			event:          `data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"abc"}}`,
			wantReasoning:  3,
			wantTotalBytes: 3,
		},
		{
			name:           "anthropic partial json is tool only",
			event:          `data: {"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{\"a\":1}"}}`,
			wantTotalBytes: 7,
		},
		{
			name:           "anthropic content block start text",
			event:          `data: {"type":"content_block_start","content_block":{"type":"text","text":"Hi"}}`,
			wantText:       2,
			wantTotalBytes: 2,
		},
		{
			name:           "openai responses output text",
			event:          `data: {"type":"response.output_text.delta","delta":"abcd"}`,
			wantText:       4,
			wantTotalBytes: 4,
		},
		{
			name:           "openai responses reasoning summary",
			event:          `data: {"type":"response.reasoning_summary_text.delta","delta":"efghi"}`,
			wantReasoning:  5,
			wantTotalBytes: 5,
		},
		{
			name:           "openai responses reasoning text",
			event:          `data: {"type":"response.reasoning_text.delta","delta":"x"}`,
			wantReasoning:  1,
			wantTotalBytes: 1,
		},
		{
			name:           "openai responses function args",
			event:          `data: {"type":"response.function_call_arguments.delta","delta":"{\"q\":1}"}`,
			wantTotalBytes: 7,
		},
		{
			name:           "openai chat content and reasoning",
			event:          `data: {"choices":[{"delta":{"content":"ab","reasoning_content":"cde","reasoning":"f","tool_calls":[{"function":{"name":"fn","arguments":"{}"}}]}}]}`,
			wantText:       2,
			wantReasoning:  4,
			wantTotalBytes: 10,
		},
		{
			name:           "gemini text",
			event:          `data: {"candidates":[{"content":{"parts":[{"text":"你好"}]}}]}`,
			wantText:       6,
			wantTotalBytes: 6,
		},
		{
			name:           "gemini thought text is reasoning",
			event:          `data: {"candidates":[{"content":{"parts":[{"text":"think","thought":true}]}}]}`,
			wantReasoning:  5,
			wantTotalBytes: 5,
		},
		{
			name:           "gemini function call is tool only",
			event:          `data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"go","args":{"b":2}}}]}}]}`,
			wantTotalBytes: 9,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eff, hasData := parseSSEEvent([]byte(tc.event))
			require.True(t, hasData)
			require.Equal(t, tc.wantText, eff.textBytes)
			require.Equal(t, tc.wantReasoning, eff.reasoningBytes)
			require.Equal(t, tc.wantTotalBytes, eff.contentBytes)
			require.Equal(t, tc.wantText+tc.wantReasoning <= tc.wantTotalBytes, true)
		})
	}
}

func TestParseSSEEventProtocols(t *testing.T) {
	cases := []struct {
		name       string
		event      string
		wantData   bool
		wantBytes  int64
		wantTokens int
		wantInput  int
		wantHasIn  bool
	}{
		{
			name:       "anthropic text delta",
			event:      `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}`,
			wantData:   true,
			wantBytes:  5,
			wantTokens: 2,
		},
		{
			name:       "anthropic thinking and partial json",
			event:      `data: {"type":"content_block_delta","delta":{"type":"input_json_delta","thinking":"abc","partial_json":"{\"a\":1}"}}`,
			wantData:   true,
			wantBytes:  10,
			wantTokens: 3,
		},
		{
			name:       "anthropic content block start text",
			event:      `data: {"type":"content_block_start","content_block":{"type":"text","text":"Hi"}}`,
			wantData:   true,
			wantBytes:  2,
			wantTokens: 1,
		},
		{
			name:       "anthropic content block start empty text",
			event:      `data: {"type":"content_block_start","content_block":{"type":"text","text":""}}`,
			wantData:   true,
			wantBytes:  0,
			wantTokens: 0,
		},
		{
			name:      "anthropic message start usage",
			event:     `data: {"type":"message_start","message":{"usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":2}}}`,
			wantData:  true,
			wantInput: 17,
			wantHasIn: true,
		},
		{
			name:      "anthropic message start without usage",
			event:     `data: {"type":"message_start","message":{"id":"msg"}}`,
			wantData:  true,
			wantHasIn: false,
		},
		{
			name:       "openai chat deltas and tools",
			event:      `data: {"choices":[{"delta":{"content":"ab","reasoning_content":"cde","reasoning":"f","tool_calls":[{"function":{"name":"fn","arguments":"{\"x\":1}"}}]}}]}`,
			wantData:   true,
			wantBytes:  15,
			wantTokens: 6,
		},
		{
			name:       "openai responses output text",
			event:      `data: {"type":"response.output_text.delta","delta":"abcd"}`,
			wantData:   true,
			wantBytes:  4,
			wantTokens: 1,
		},
		{
			name:       "openai responses reasoning summary",
			event:      `data: {"type":"response.reasoning_summary_text.delta","delta":"efghi"}`,
			wantData:   true,
			wantBytes:  5,
			wantTokens: 2,
		},
		{
			name:       "openai responses reasoning text",
			event:      `data: {"type":"response.reasoning_text.delta","delta":"x"}`,
			wantData:   true,
			wantBytes:  1,
			wantTokens: 1,
		},
		{
			name:       "openai responses function args",
			event:      `data: {"type":"response.function_call_arguments.delta","delta":"{\"q\":1}"}`,
			wantData:   true,
			wantBytes:  7,
			wantTokens: 2,
		},
		{
			name:       "gemini text",
			event:      `data: {"candidates":[{"content":{"parts":[{"text":"你好"}]}}]}`,
			wantData:   true,
			wantBytes:  6,
			wantTokens: 2,
		},
		{
			name:       "gemini mixed text",
			event:      `data: {"candidates":[{"content":{"parts":[{"text":"hé"}]}}]}`,
			wantData:   true,
			wantBytes:  3,
			wantTokens: 2,
		},
		{
			name:       "gemini function call",
			event:      `data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"go","args":{"b":2}}}]}}]}`,
			wantData:   true,
			wantBytes:  9,
			wantTokens: 3,
		},
		{
			name:     "done marker",
			event:    `data: [DONE]`,
			wantData: false,
		},
		{
			name:     "comment only",
			event:    `: keepalive`,
			wantData: false,
		},
		{
			name:     "empty data",
			event:    `data: `,
			wantData: false,
		},
		{
			name:       "non json data still counts as data",
			event:      `data: not-json`,
			wantData:   true,
			wantBytes:  0,
			wantTokens: 0,
		},
		{
			name:       "multiline data json",
			event:      "data: {\"type\":\"response.output_text.delta\",\ndata: \"delta\":\"abcd\"}",
			wantData:   true,
			wantBytes:  4,
			wantTokens: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eff, hasData := parseSSEEvent([]byte(tc.event))
			require.Equal(t, tc.wantData, hasData)
			require.Equal(t, tc.wantBytes, eff.contentBytes)
			require.Equal(t, tc.wantTokens, eff.tokens)
			require.Equal(t, tc.wantHasIn, eff.hasInputTokens)
			require.Equal(t, tc.wantInput, eff.inputTokens)
		})
	}
}

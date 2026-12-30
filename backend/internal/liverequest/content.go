package liverequest

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

type sseEffects struct {
	contentBytes   int64
	textBytes      int64
	reasoningBytes int64
	tokens         int
	inputTokens    int
	hasInputTokens bool
	ping           bool
	output         bool // carries model output, see StartsOutput
}

// StartsOutput reports whether an SSE data payload carries model output: text,
// reasoning, a tool call or media. Stream metadata such as message_start,
// role-only chunks and empty blocks does not, so the first payload it accepts
// marks the first token.
func StartsOutput(data []byte) bool {
	return extractFromJSON(data).output
}

// SSEStartsOutput is StartsOutput for a run of complete SSE events.
func SSEStartsOutput(events []byte) bool {
	for {
		idx, sepLen := findSSEEventEnd(events)
		if idx < 0 {
			return false
		}
		if eff, _ := parseSSEEvent(events[:idx]); eff.output {
			return true
		}
		events = events[idx+sepLen:]
	}
}

// chatOutputFields are the Chat Completions delta fields that carry output.
var chatOutputFields = [...]string{
	"content", "refusal", "reasoning_content", "reasoning", "reasoning_details",
	"tool_calls", "function_call", "audio",
}

func nonEmptyJSON(v any) bool {
	switch v := v.(type) {
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return false
	}
}

// findSSEEventEnd returns the index of the next event separator (\n\n or
// \r\n\r\n) and its length, or -1 if no complete event is present.
func findSSEEventEnd(buf []byte) (int, int) {
	i1 := bytes.Index(buf, []byte("\n\n"))
	i2 := bytes.Index(buf, []byte("\r\n\r\n"))
	switch {
	case i1 < 0 && i2 < 0:
		return -1, 0
	case i1 < 0:
		return i2, 4
	case i2 < 0:
		return i1, 2
	case i1 <= i2:
		return i1, 2
	default:
		return i2, 4
	}
}

// parseSSEEvent parses one complete SSE event (without the trailing blank
// line). It reports whether the event carried a non-empty data payload that is
// neither [DONE] nor a keepalive ping, which the gateway also sends while a
// request is still queued.
func parseSSEEvent(event []byte) (sseEffects, bool) {
	var dataLines []string
	for _, raw := range bytes.Split(event, []byte("\n")) {
		line := bytes.TrimSuffix(raw, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		if line[0] == ':' {
			continue
		}
		if bytes.HasPrefix(line, []byte("data:")) {
			v := line[len("data:"):]
			if len(v) > 0 && v[0] == ' ' {
				v = v[1:]
			}
			dataLines = append(dataLines, string(v))
		}
	}
	if len(dataLines) == 0 {
		return sseEffects{}, false
	}
	data := strings.Join(dataLines, "\n")
	trimmed := strings.TrimSpace(data)
	if trimmed == "" || trimmed == "[DONE]" {
		return sseEffects{}, false
	}
	eff := extractFromJSON([]byte(data))
	return eff, !eff.ping
}

// heuristicTokens estimates tokens for s: ceil(ascii bytes / 4) plus one token
// per non-ASCII rune.
func heuristicTokens(s string) int {
	if s == "" {
		return 0
	}
	ascii := 0
	nonASCII := 0
	for _, r := range s {
		if r < utf8.RuneSelf {
			ascii++
		} else {
			nonASCII++
		}
	}
	return (ascii+3)/4 + nonASCII
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case float32:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}

// extractFromJSON extracts content and usage from one SSE JSON payload across
// the Anthropic, OpenAI chat completions, OpenAI responses, and Gemini shapes.
func extractFromJSON(data []byte) sseEffects {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return sseEffects{}
	}
	var eff sseEffects
	addString := func(s string) {
		if s == "" {
			return
		}
		eff.contentBytes += int64(len(s))
		eff.tokens += heuristicTokens(s)
	}
	addText := func(s string) {
		if s == "" {
			return
		}
		addString(s)
		eff.textBytes += int64(len(s))
	}
	addReasoning := func(s string) {
		if s == "" {
			return
		}
		addString(s)
		eff.reasoningBytes += int64(len(s))
	}

	if typ, _ := root["type"].(string); typ != "" {
		switch typ {
		case "ping":
			eff.ping = true
		case "content_block_delta":
			if delta, ok := root["delta"].(map[string]any); ok {
				addText(stringField(delta, "text"))
				addReasoning(stringField(delta, "thinking"))
				addString(stringField(delta, "partial_json"))
			}
		case "content_block_start":
			if cb, ok := root["content_block"].(map[string]any); ok {
				addText(stringField(cb, "text"))
				eff.output = stringField(cb, "type") == "tool_use" ||
					stringField(cb, "thinking") != "" ||
					nonEmptyJSON(cb["source"])
			}
		case "message_start":
			if msg, ok := root["message"].(map[string]any); ok {
				if usage, ok := msg["usage"].(map[string]any); ok {
					eff.inputTokens = intFromAny(usage["input_tokens"]) +
						intFromAny(usage["cache_creation_input_tokens"]) +
						intFromAny(usage["cache_read_input_tokens"])
					eff.hasInputTokens = true
				}
			}
		case "response.output_text.delta":
			addText(stringField(root, "delta"))
		case "response.reasoning_summary_text.delta",
			"response.reasoning_text.delta":
			addReasoning(stringField(root, "delta"))
		case "response.function_call_arguments.delta":
			addString(stringField(root, "delta"))
		}
		if strings.HasSuffix(typ, ".delta") && stringField(root, "delta") != "" ||
			strings.HasSuffix(typ, ".partial_image") {
			eff.output = true
		}
	}
	// Gemini Interactions events name their type event_type.
	if strings.HasSuffix(stringField(root, "event_type"), ".delta") {
		eff.output = true
	}

	if choices, ok := root["choices"].([]any); ok {
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			delta, ok := cm["delta"].(map[string]any)
			if !ok {
				continue
			}
			addText(stringField(delta, "content"))
			addReasoning(stringField(delta, "reasoning_content"))
			addReasoning(stringField(delta, "reasoning"))
			for _, field := range chatOutputFields {
				if nonEmptyJSON(delta[field]) {
					eff.output = true
					break
				}
			}
			if tcs, ok := delta["tool_calls"].([]any); ok {
				for _, tc := range tcs {
					tcm, ok := tc.(map[string]any)
					if !ok {
						continue
					}
					if fn, ok := tcm["function"].(map[string]any); ok {
						addString(stringField(fn, "name"))
						addString(stringField(fn, "arguments"))
					}
				}
			}
		}
	}

	if cands, ok := root["candidates"].([]any); ok {
		for _, c := range cands {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			content, ok := cm["content"].(map[string]any)
			if !ok {
				continue
			}
			parts, ok := content["parts"].([]any)
			if !ok {
				continue
			}
			for _, p := range parts {
				pm, ok := p.(map[string]any)
				if !ok {
					continue
				}
				if thought, _ := pm["thought"].(bool); thought {
					addReasoning(stringField(pm, "text"))
				} else {
					addText(stringField(pm, "text"))
				}
				if fc, ok := pm["functionCall"].(map[string]any); ok {
					addString(stringField(fc, "name"))
					if args, ok := fc["args"]; ok && args != nil {
						if b, err := json.Marshal(args); err == nil {
							addString(string(b))
						}
					}
				}
				if nonEmptyJSON(pm["inlineData"]) {
					eff.output = true
				}
			}
		}
	}

	if eff.contentBytes > 0 {
		eff.output = true
	}
	return eff
}

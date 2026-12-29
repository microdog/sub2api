package masking

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type memoryTurns map[string][]byte

func (m memoryTurns) LoadTurns(ids []string) map[string][]byte {
	out := make(map[string][]byte)
	for _, id := range ids {
		if record, ok := m[id]; ok {
			out[id] = record
		}
	}
	return out
}

func (m memoryTurns) SaveTurn(id string, record []byte) { m[id] = record }

const (
	turnSecret = "customer@example.com"
	turnWord   = "pi-coding"
)

// turnEngine has a rule that finds turnSecret and a detector that finds
// turnWord, and records what the detector was asked to read.
func turnEngine(t *testing.T, turns TurnStore, read *[]string) *Engine {
	t.Helper()
	e := engineFor(t, 7, nil)
	e.SetTurnStore(turns)
	e.SetDetector(func(texts []string) ([][]Detection, error) {
		out := make([][]Detection, len(texts))
		for i, text := range texts {
			if read != nil {
				*read = append(*read, text)
			}
			if at := strings.Index(text, turnWord); at >= 0 {
				out[i] = []Detection{{Start: at, End: at + len(turnWord), Kind: "person"}}
			}
		}
		return out, nil
	})
	return e
}

func user(content any) map[string]any { return map[string]any{"role": "user", "content": content} }

func messagesBody(messages ...any) map[string]any { return map[string]any{"messages": messages} }

// startTurn masks a request holding turnSecret and returns its placeholder.
func startTurn(t *testing.T, e *Engine) string {
	t.Helper()
	requestFor(t, e, "anthropic", messagesBody(user("write to "+turnSecret)), Policy{Personal: true})
	for placeholder := range e.Mappings() {
		return placeholder
	}
	t.Fatal("request was not masked")
	return ""
}

func assistantContent(t *testing.T, body []byte, message int) []any {
	t.Helper()
	var request struct {
		Messages []struct {
			Content any `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Fatal(err)
	}
	return testJSONValue[[]any](t, request.Messages[message].Content)
}

func plain(t *testing.T, value any) any {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// streamTurn is an Anthropic stream of blocks, its strings cut in pieces of n.
func streamTurn(t *testing.T, blocks []any, n int) string {
	t.Helper()
	var b strings.Builder
	event := func(value any) { _, _ = b.WriteString(streamEvent(value)) }
	for i, item := range blocks {
		block := testJSONValue[map[string]any](t, item)
		field, kind, text := "text", "text_delta", ""
		start := map[string]any{"type": block["type"]}
		switch block["type"] {
		case "thinking":
			field, kind = "thinking", "thinking_delta"
			text = testJSONValue[string](t, block["thinking"])
		case "text":
			text = testJSONValue[string](t, block["text"])
		case "tool_use":
			field, kind = "partial_json", "input_json_delta"
			start["id"], start["name"], start["input"] = block["id"], block["name"], map[string]any{}
			encoded, err := json.Marshal(block["input"])
			if err != nil {
				t.Fatal(err)
			}
			text = string(encoded)
		}
		event(map[string]any{"type": "content_block_start", "index": i, "content_block": start})
		for len(text) != 0 {
			cut := min(n, len(text))
			event(map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": kind, field: text[:cut]}})
			text = text[cut:]
		}
		if signature, ok := block["signature"]; ok {
			event(map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "signature_delta", "signature": signature}})
		}
		event(map[string]any{"type": "content_block_stop", "index": i})
	}
	event(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "tool_use"}})
	event(map[string]any{"type": "message_stop"})
	return b.String()
}

// clientTurn puts the blocks of a stream together as a client does.
func clientTurn(t *testing.T, stream string) []any {
	t.Helper()
	var blocks []any
	partial := make(map[int]string)
	for _, line := range strings.Split(stream, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var event struct {
			Type  string            `json:"type"`
			Index int               `json:"index"`
			Block map[string]any    `json:"content_block"`
			Delta map[string]string `json:"delta"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			t.Fatal(err)
		}
		switch event.Type {
		case "content_block_start":
			blocks = append(blocks, event.Block)
		case "content_block_delta":
			block := testJSONValue[map[string]any](t, blocks[event.Index])
			for key, text := range event.Delta {
				switch key {
				case "type":
				case "partial_json":
					partial[event.Index] += text
				default:
					before, _ := block[key].(string)
					block[key] = before + text
				}
			}
		}
	}
	for i, text := range partial {
		var input any
		if err := json.Unmarshal([]byte(text), &input); err != nil {
			t.Fatal(err)
		}
		testJSONValue[map[string]any](t, blocks[i])["input"] = input
	}
	return blocks
}

func TestSignedTurnReturnsAsTheModelWroteIt(t *testing.T) {
	for _, mode := range []string{"stream", "body"} {
		t.Run(mode, func(t *testing.T) {
			turns := memoryTurns{}
			first := turnEngine(t, turns, nil)
			placeholder := startTurn(t, first)
			written := []any{
				map[string]any{"type": "thinking", "thinking": "plan", "signature": "sealed"},
				map[string]any{"type": "text", "text": "é " + placeholder + " and other@example.org, " + turnWord},
				map[string]any{"type": "tool_use", "id": "t1", "name": "bash", "input": map[string]any{
					"command": "grep " + turnWord + " " + placeholder + " " + placeholder,
					"nested":  `{ "z": "` + placeholder + `",  "a": 1 }`,
					"list":    []any{placeholder, turnWord, 3},
				}},
			}
			var echoed []any
			if mode == "stream" {
				out, _ := reply(t, first, "text/event-stream", streamTurn(t, written, 5))
				echoed = clientTurn(t, out.Body.String())
			} else {
				encoded, err := json.Marshal(map[string]any{"type": "message", "role": "assistant", "content": written})
				if err != nil {
					t.Fatal(err)
				}
				out, _ := reply(t, first, "application/json", string(encoded))
				var message struct {
					Content []any `json:"content"`
				}
				if err := json.Unmarshal(out.Body.Bytes(), &message); err != nil {
					t.Fatal(err)
				}
				echoed = message.Content
			}
			if seen, _ := json.Marshal(echoed); strings.Contains(string(seen), placeholder) || !strings.Contains(string(seen), turnSecret) {
				t.Fatalf("client did not get the restored turn: %s", seen)
			}

			// The same values in a tool result are masked, and do not reach
			// back into the signed turn.
			var read []string
			second := turnEngine(t, turns, &read)
			next := requestFor(t, second, "anthropic", messagesBody(
				user("go on"),
				map[string]any{"role": "assistant", "content": echoed},
				user([]any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": turnWord + " " + turnSecret}}),
			), Policy{Personal: true})
			if got := assistantContent(t, next.Body, 1); !reflect.DeepEqual(got, plain(t, written)) {
				t.Fatalf("signed turn changed:\n got %v\nwant %v", got, plain(t, written))
			}
			result, _ := json.Marshal(assistantContent(t, next.Body, 2))
			if strings.Contains(string(result), turnWord) || strings.Contains(string(result), turnSecret) {
				t.Fatalf("tool result was not masked: %s", result)
			}
			for _, text := range read {
				if strings.Contains(text, "grep") || strings.Contains(text, "other@example.org") {
					t.Fatalf("detector read the signed turn: %q", text)
				}
			}
			if second.Mappings()[placeholder] != turnSecret {
				t.Fatal("replayed placeholder cannot be restored in the next response")
			}
		})
	}
}

func TestSignedTurnWithoutMatchingRecordIsMasked(t *testing.T) {
	turns := memoryTurns{}
	first := turnEngine(t, turns, nil)
	startTurn(t, first)
	const text = "mail other@example.org about " + turnWord
	written := []any{
		map[string]any{"type": "thinking", "thinking": "plan", "signature": "sealed"},
		map[string]any{"type": "text", "text": text},
	}
	reply(t, first, "text/event-stream", streamTurn(t, written, 9))
	if len(turns) != 1 {
		t.Fatalf("saved %d records, want one", len(turns))
	}
	for _, test := range []struct {
		name, role, signature, text string
		turns                       memoryTurns
		masked                      bool
	}{
		{"recorded", "assistant", "sealed", text, turns, false},
		{"record missing", "assistant", "sealed", text, memoryTurns{}, true},
		{"record unreadable", "assistant", "sealed", text, memoryTurns{first.turnID("sealed"): []byte("{")}, true},
		{"another signature", "assistant", "forged", text, turns, true},
		{"edited text", "assistant", "sealed", text + "!", turns, true},
		{"user role", "user", "sealed", text, turns, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := requestFor(t, turnEngine(t, test.turns, nil), "anthropic", messagesBody(map[string]any{"role": test.role, "content": []any{
				map[string]any{"type": "thinking", "thinking": "plan", "signature": test.signature},
				map[string]any{"type": "text", "text": test.text},
			}}), Policy{Personal: true})
			body := string(got.Body)
			if masked := !strings.Contains(body, "other@example.org") && !strings.Contains(body, turnWord); masked != test.masked {
				t.Fatalf("masked = %v, want %v: %s", masked, test.masked, body)
			}
		})
	}
}

func TestTurnRecordSkipsUnsignedAndAmbiguousText(t *testing.T) {
	turns := memoryTurns{}
	e := turnEngine(t, turns, nil)
	startTurn(t, e)
	reply(t, e, "text/event-stream", streamTurn(t, []any{map[string]any{"type": "text", "text": turnWord}}, 4))
	if len(turns) != 0 {
		t.Fatal("recorded a turn with no signature")
	}

	// One block has the value and the other its placeholder: the client's
	// copies are equal, so neither is sent back on a guess.
	e = turnEngine(t, turns, nil)
	placeholder := startTurn(t, e)
	reply(t, e, "text/event-stream", streamTurn(t, []any{
		map[string]any{"type": "thinking", "thinking": "plan", "signature": "sealed"},
		map[string]any{"type": "text", "text": placeholder},
		map[string]any{"type": "text", "text": turnSecret},
	}, 6))
	next := requestFor(t, turnEngine(t, turns, nil), "anthropic", messagesBody(map[string]any{"role": "assistant", "content": []any{
		map[string]any{"type": "thinking", "thinking": "plan", "signature": "sealed"},
		map[string]any{"type": "text", "text": turnSecret},
		map[string]any{"type": "text", "text": turnSecret},
	}}), Policy{Personal: true})
	if strings.Contains(string(next.Body), turnSecret) {
		t.Fatalf("ambiguous text went out unmasked: %s", next.Body)
	}
}

func TestTurnRecorderToleratesMalformedEvents(t *testing.T) {
	e := turnEngine(t, memoryTurns{}, nil)
	startTurn(t, e)
	stream := streamEvent(map[string]any{"type": "content_block_start", "index": map[string]any{}, "content_block": "x"}) +
		streamEvent(map[string]any{"type": "content_block_delta", "index": []any{1}, "delta": nil}) +
		streamEvent(map[string]any{"type": "content_block_delta", "index": 9, "delta": map[string]any{"type": "text_delta", "text": 4}}) +
		streamEvent([]any{1}) + streamEvent(map[string]any{"type": "message_stop"})
	reply(t, e, "text/event-stream", stream)
}

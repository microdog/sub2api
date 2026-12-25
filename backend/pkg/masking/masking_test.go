package masking

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const marker = "__" + DefaultPlaceholderTag + "."

func testJSONValue[T any](t *testing.T, value any) T {
	t.Helper()
	typed, ok := value.(T)
	if !ok {
		t.Fatalf("expected %T, got %T", typed, value)
	}
	return typed
}

func engineFor(t *testing.T, key byte, mappings map[string]string) *Engine {
	t.Helper()
	e, err := NewEngine(bytes.Repeat([]byte{key}, 32), mappings)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func requestFor(t *testing.T, e *Engine, protocol string, value any, policy Policy) Result {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.MaskJSON(body, protocol, policy)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func placeholderFor(t *testing.T, e *Engine, original string) string {
	t.Helper()
	r := requestFor(t, e, "text", original, Policy{Words: []string{original}})
	var placeholder string
	if err := json.Unmarshal(r.Body, &placeholder); err != nil || placeholder == original {
		t.Fatalf("no reversible mask: %s (%v)", r.Body, err)
	}
	return placeholder
}

func reply(t *testing.T, e *Engine, media string, body string) (*httptest.ResponseRecorder, *Writer) {
	t.Helper()
	dst := httptest.NewRecorder()
	dst.Header().Set("Content-Type", media)
	dst.Header().Set("Content-Length", "9")
	dst.Header().Set("ETag", `"before"`)
	w := e.NewResponseWriter(dst)
	for i := range len(body) {
		if _, err := io.WriteString(w, body[i:i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if dst.Header().Get("Content-Length") != "" || dst.Header().Get("ETag") != "" {
		t.Fatal("transformed response retained stale entity metadata")
	}
	return dst, w
}

func TestScopeIsolationAndContinuation(t *testing.T) {
	a := engineFor(t, 1, nil)
	b := engineFor(t, 2, nil)
	original := "I said \"hi\"\n雪"
	key := placeholderFor(t, a, original)
	if placeholderFor(t, b, original) == key {
		t.Fatal("scope shares a placeholder")
	}
	request := `{"output":[{"content":[{"type":"output_text","text":"` + key + `"}]}]}`
	isolated, w := reply(t, b, "application/json", request)
	if isolated.Body.String() != request || w.Unresolved() != 1 {
		t.Fatal("foreign reference restored or not reported")
	}
	if _, err := NewEngine(bytes.Repeat([]byte{2}, 32), a.Mappings()); err == nil {
		t.Fatal("foreign seed was accepted")
	}
	seeded := engineFor(t, 1, a.Mappings())
	if placeholderFor(t, seeded, original) != key {
		t.Fatal("seed changed a placeholder")
	}
	fresh := engineFor(t, 1, nil)
	lookups := 0
	fresh.SetResolver(func(got string) (string, error) { lookups++; return a.Mappings()[got], nil })
	out, _ := reply(t, fresh, "application/json", request)
	if !strings.Contains(out.Body.String(), `I said \"hi\"\n雪`) || lookups != 1 {
		t.Fatalf("resolver restoration or escaping failed: %s", out.Body)
	}
	_, _ = reply(t, fresh, "application/json", request)
	if lookups != 1 {
		t.Fatal("resolved mapping was not pinned")
	}
}

func TestDetectorsAndActions(t *testing.T) {
	e := engineFor(t, 1, nil)
	policy := Policy{Secrets: true, Personal: true, Words: []string{"sensitive"}, WordsAnyCase: true, Rules: []Rule{{Kind: "ticket", Pattern: `TKT-[0-9]{3}`}, {Kind: "internal", Prefix: "label="}}, Allow: []string{"ok@example.net"}, Actions: map[string]string{"email": "warn", "ticket": "block"}}
	input := `ok@example.net hello@example.org twice@example.org SENSITIVE label=hidden PASSWORD="a long value" pg://me:my-db-password@host/x card 4111-1111-1111-1111, phone 212-234-5678, SSN 123-45-6789, ID 11010519491231002X sk-proj-abcdefghijklmnopqrstuvwxyz eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.example -----BEGIN PRIVATE KEY-----
fixture
-----END PRIVATE KEY-----`
	res := requestFor(t, e, "text", input, policy)
	for _, want := range []string{"ok@example.net", "hello@example.org", "twice@example.org", "pg://me:"} {
		if !bytes.Contains(res.Body, []byte(want)) {
			t.Fatalf("unchanged content missing: %q", want)
		}
	}
	for _, private := range []string{"SENSITIVE", "label=hidden", "a long value", "my-db-password", "4111-1111-1111-1111", "212-234-5678", "123-45-6789", "11010519491231002X", "sk-proj-abcdefghijklmnopqrstuvwxyz", "eyJhbGci", "fixture"} {
		if bytes.Contains(res.Body, []byte(private)) {
			t.Fatalf("unmasked test value %q", private)
		}
	}
	counts := make(map[string]int)
	for _, hit := range res.Hits {
		counts[hit.Kind] = hit.Count
	}
	if counts["email"] != 2 || counts["bank_card"] != 1 || counts["cn_id"] != 1 || counts["private_key"] != 1 {
		t.Fatalf("detector counts: %+v", res.Hits)
	}
	blockedEngine := engineFor(t, 1, nil)
	blocked := requestFor(t, blockedEngine, "text", "sensitive TKT-123", policy)
	if !blocked.Blocked || blocked.Body != nil || len(blockedEngine.Mappings()) != 0 {
		t.Fatal("blocked request retained body or values")
	}
	for _, invalid := range []Policy{{Rules: []Rule{{Kind: "x", Pattern: "(bad"}}}, {Rules: []Rule{{Kind: "x", Pattern: "x*"}}}, {Rules: []Rule{{Kind: "x", Pattern: "a", Prefix: "x"}}}, {Actions: map[string]string{"word": "ignore"}}} {
		if ValidatePolicy(invalid) == nil {
			t.Fatalf("invalid policy accepted: %+v", invalid)
		}
	}
}

func TestProtocolStructureAndReplay(t *testing.T) {
	e := engineFor(t, 1, nil)
	secret := "private@example.org"
	input := map[string]any{
		"model":  secret,
		"system": "Ask " + secret,
		"tools":  []any{map[string]any{"name": secret, "description": "Tool " + secret, "input_schema": map[string]any{"properties": map[string]any{"contact": map[string]any{"description": secret, "enum": []string{secret}}}}}},
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "tool_use", "id": secret, "name": secret, "input": map[string]any{"password": "not-a-format", "details": `{"contact":"private@example.org"}`}},
			map[string]any{"type": "thinking", "thinking": secret, "signature": "vendor-signature"},
			map[string]any{"type": "tool_result", "tool_use_id": secret, "content": map[string]any{"arbitrary": secret}},
		}}},
	}
	r := requestFor(t, e, "anthropic", input, Policy{Secrets: true, Personal: true})
	var masked map[string]any
	if err := json.Unmarshal(r.Body, &masked); err != nil {
		t.Fatal(err)
	}
	tools := testJSONValue[[]any](t, masked["tools"])
	tool := testJSONValue[map[string]any](t, tools[0])
	schema := testJSONValue[map[string]any](t, tool["input_schema"])
	properties := testJSONValue[map[string]any](t, schema["properties"])
	contact := testJSONValue[map[string]any](t, properties["contact"])
	enum := testJSONValue[[]any](t, contact["enum"])
	messages := testJSONValue[[]any](t, masked["messages"])
	message := testJSONValue[map[string]any](t, messages[0])
	blocks := testJSONValue[[]any](t, message["content"])
	call := testJSONValue[map[string]any](t, blocks[0])
	thought := testJSONValue[map[string]any](t, blocks[1])
	result := testJSONValue[map[string]any](t, blocks[2])
	resultContent := testJSONValue[map[string]any](t, result["content"])
	if masked["model"] != secret || tool["name"] != secret || call["id"] != secret || call["name"] != secret || thought["thinking"] != secret || thought["signature"] != "vendor-signature" || enum[0] != secret || result["tool_use_id"] != secret {
		t.Fatal("protocol structure changed")
	}
	if masked["system"] == "Ask "+secret || tool["description"] == "Tool "+secret || contact["description"] == secret || strings.Contains(fmt.Sprint(call["input"]), secret) || strings.Contains(fmt.Sprint(call["input"]), "not-a-format") || resultContent["arbitrary"] == secret {
		t.Fatal("eligible nested content not masked")
	}
	key := placeholderFor(t, e, secret)
	protected := `{"output":[{"type":"reasoning","encrypted_content":"` + key + `","summary":[{"text":"` + key + `"}]},{"type":"message","content":[{"type":"output_text","text":"` + key + `"}]}]}`
	out, _ := reply(t, e, "application/json", protected)
	if strings.Count(out.Body.String(), key) != 2 || !strings.Contains(out.Body.String(), secret) {
		t.Fatalf("sealed content changed or text not restored: %s", out.Body)
	}
	replayed := requestFor(t, e, "responses", map[string]any{"previous_response_id": "resp_a", "input": masked["messages"]}, Policy{Secrets: true, Personal: true})
	if !bytes.Contains(replayed.Body, []byte("vendor-signature")) || !bytes.Contains(replayed.Body, []byte(key)) {
		t.Fatal("history lost signed content or stable placeholder")
	}
}

func TestToolResultMediaAndStructuredOutputDescriptions(t *testing.T) {
	e := engineFor(t, 1, nil)
	media := `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}]}]}]}`
	if prepared, err := e.MaskJSON([]byte(media), "anthropic", Policy{}); err != nil || !bytes.Equal(prepared.Body, []byte(media)) {
		t.Fatalf("tool-result media did not pass unchanged: %v", err)
	}
	if _, err := e.MaskJSON([]byte(media), "anthropic", Policy{Attachments: "reject"}); !errors.Is(err, errUnsupportedInput) {
		t.Fatalf("tool-result media was not rejected by policy: %v", err)
	}
	tool := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"render","input":{"type":"image","source":"personal@example.org"}}]}]}`
	prepared, err := e.MaskJSON([]byte(tool), "anthropic", Policy{Personal: true})
	if err != nil || bytes.Contains(prepared.Body, []byte("personal@example.org")) || !bytes.Contains(prepared.Body, []byte(`"type":"image"`)) {
		t.Fatalf("ordinary tool data was rejected or not masked: %v", err)
	}
	format := `{"response_format":{"type":"json_schema","json_schema":{"name":"personal@example.org","description":"personal@example.org","schema":{"type":"string","description":"personal@example.org","enum":["personal@example.org"]}}}}`
	prepared, err = e.MaskJSON([]byte(format), "chat", Policy{Personal: true})
	if err != nil || bytes.Count(prepared.Body, []byte("personal@example.org")) != 2 || bytes.Count(prepared.Body, []byte(marker)) != 2 {
		t.Fatalf("response_format descriptions were not isolated from the schema: %s (%v)", prepared.Body, err)
	}
	blocked, err := e.MaskJSON([]byte(format), "chat", Policy{Personal: true, Actions: map[string]string{"email": "block"}})
	if err != nil || !blocked.Blocked || blocked.Body != nil {
		t.Fatalf("response_format description bypassed policy: %v", err)
	}
}

func TestAttachmentPolicyPassesBlocksByDefaultAndRejectsOnRequest(t *testing.T) {
	e := engineFor(t, 1, nil)
	secret := "sk-proj-abcdefghijklmnopqrstuvwxyz"
	cases := []struct {
		protocol string
		body     string
		keep     string
	}{
		{"anthropic", `{"messages":[{"role":"user","content":[{"type":"text","text":"key ` + secret + `"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}]}]}`, `"data":"AA=="`},
		{"responses", `{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"key ` + secret + `"},{"type":"input_image","image_url":"data:image/png;base64,AA=="}]}]}`, `"image_url":"data:image/png;base64,AA=="`},
		{"chat", `{"messages":[{"role":"user","content":[{"type":"text","text":"key ` + secret + `"},{"type":"image_url","image_url":{"url":"https://example.test/a.png"}}]}]}`, `"url":"https://example.test/a.png"`},
		{"gemini", `{"contents":[{"parts":[{"text":"key ` + secret + `"},{"inline_data":{"mime_type":"image/png","data":"AA=="}}]}]}`, `"data":"AA=="`},
		{"responses", `{"input":[{"type":"function_call_output","call_id":"c1","output":[{"type":"input_text","text":"key ` + secret + `"},{"type":"input_image","image_url":"data:image/png;base64,AA=="}]}]}`, `"image_url":"data:image/png;base64,AA=="`},
		{"anthropic", `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"key ` + secret + `"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}]}]}]}`, `"data":"AA=="`},
	}
	for _, tc := range cases {
		prepared, err := e.MaskJSON([]byte(tc.body), tc.protocol, Policy{Secrets: true})
		if err != nil {
			t.Fatalf("%s: attachment request failed with the default policy: %v", tc.protocol, err)
		}
		if bytes.Contains(prepared.Body, []byte(secret)) || !bytes.Contains(prepared.Body, []byte(marker)) {
			t.Fatalf("%s: text was not masked: %s", tc.protocol, prepared.Body)
		}
		if !bytes.Contains(prepared.Body, []byte(tc.keep)) {
			t.Fatalf("%s: attachment block changed: %s", tc.protocol, prepared.Body)
		}
		if _, err := e.MaskJSON([]byte(tc.body), tc.protocol, Policy{Secrets: true, Attachments: "reject"}); !errors.Is(err, errUnsupportedInput) {
			t.Fatalf("%s: reject policy accepted an attachment: %v", tc.protocol, err)
		}
	}
	if _, err := e.MaskJSON([]byte(`{"messages":[]}`), "chat", Policy{Attachments: "drop"}); !errors.Is(err, errPolicy) {
		t.Fatalf("invalid attachment policy accepted: %v", err)
	}
}

func TestRequestLimitAllowsAttachmentSizedBodies(t *testing.T) {
	e := engineFor(t, 1, nil)
	image := strings.Repeat("A", 9<<20)
	body := []byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"key sk-proj-abcdefghijklmnopqrstuvwxyz"},{"type":"image_url","image_url":{"url":"data:image/png;base64,` + image + `"}}]}]}`)
	prepared, err := e.MaskJSON(body, "chat", Policy{Secrets: true})
	if err != nil {
		t.Fatalf("attachment-sized request failed: %v", err)
	}
	if bytes.Contains(prepared.Body, []byte("sk-proj-abcdefghijklmnopqrstuvwxyz")) || !bytes.Contains(prepared.Body, []byte(image)) {
		t.Fatal("attachment-sized request was not masked correctly")
	}
}

func streamEvent(value any) string {
	data, _ := json.Marshal(value)
	return "data: " + string(data) + "\r\n\r\n"
}

func TestSSEEveryPlaceholderSplit(t *testing.T) {
	e := engineFor(t, 1, nil)
	original := "hi \"there\"\n\\雪"
	key := placeholderFor(t, e, original)
	for i := 1; i < len(key); i++ {
		left := map[string]any{"type": "response.output_text.delta", "item_id": "one", "output_index": 0, "delta": "prefix " + key[:i]}
		right := map[string]any{"type": "response.output_text.delta", "item_id": "one", "output_index": 0, "delta": key[i:] + " suffix"}
		out, _ := reply(t, e, "text/event-stream", streamEvent(left)+streamEvent(right)+"data: [DONE]\r\n\r\n")
		text := ""
		for _, line := range strings.Split(out.Body.String(), "\r\n") {
			body, ok := strings.CutPrefix(line, "data: ")
			if !ok || body == "[DONE]" {
				continue
			}
			var event struct{ Delta string }
			if err := json.Unmarshal([]byte(body), &event); err != nil {
				t.Fatal(err)
			}
			text += event.Delta
		}
		if text != "prefix "+original+" suffix" {
			t.Fatalf("split at byte %d: %q", i, text)
		}
	}
}

func TestInterleavedToolDeltasAndSnapshots(t *testing.T) {
	e := engineFor(t, 1, nil)
	a, b := "quoted \"value\"\n雪", "backslash \\ value"
	ka, kb := placeholderFor(t, e, a), placeholderFor(t, e, b)
	splitA, splitB := len(ka)/2, 2*len(kb)/3
	call := func(index int, id, name, arg string) string {
		f := map[string]any{"arguments": arg}
		tc := map[string]any{"index": index, "function": f}
		if id != "" {
			tc["type"] = "function"
			tc["id"] = id
			f["name"] = name
		}
		return streamEvent(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{tc}}}}})
	}
	dst := httptest.NewRecorder()
	dst.Header().Set("Content-Type", "text/event-stream")
	w := e.NewResponseWriter(dst)
	w.WriteHeader(http.StatusAccepted)
	first := call(0, ka, ka, `{"v":"`+ka[:splitA])
	if _, err := io.WriteString(w, first); err != nil {
		t.Fatal(err)
	}
	if dst.Body.Len() != 0 {
		t.Fatal("partial placeholder emitted")
	}
	if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
		t.Fatal(err)
	}
	if dst.Body.String() != ": keepalive\n\n" || !dst.Flushed || dst.Code != http.StatusAccepted {
		t.Fatal("keepalive did not pass the pending tool fragment")
	}
	snapshot := streamEvent(map[string]any{"type": "response.function_call_arguments.done", "arguments": `{"v":"` + kb + `"}`})
	for _, part := range []string{call(1, "b", "test", `{"v":"`+kb[:splitB]), call(0, "", "", ka[splitA:]+`"}`), call(1, "", "", kb[splitB:]+`"}`), snapshot} {
		if _, err := io.WriteString(w, part); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(dst.Body.String(), "response.function_call_arguments.done") {
		t.Fatal("complete events were withheld until Finish")
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	var args [2]string
	for _, line := range strings.Split(strings.ReplaceAll(dst.Body.String(), "\r\n", "\n"), "\n") {
		body, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var event struct {
			Arguments string
			Choices   []struct {
				Delta struct {
					ToolCalls []struct {
						Index    int
						ID       string
						Function struct{ Name, Arguments string }
					} `json:"tool_calls"`
				}
			}
		}
		if err := json.Unmarshal([]byte(body), &event); err != nil {
			t.Fatal(err)
		}
		if event.Arguments != "" {
			checkArg(t, event.Arguments, b)
			continue
		}
		tc := event.Choices[0].Delta.ToolCalls[0]
		if tc.Index == 0 && tc.ID != "" && (tc.ID != ka || tc.Function.Name != ka) {
			t.Fatal("tool identifiers were restored")
		}
		args[tc.Index] += tc.Function.Arguments
	}
	checkArg(t, args[0], a)
	checkArg(t, args[1], b)
}

func TestNestedArgumentSnapshotAndGeminiSignature(t *testing.T) {
	e := engineFor(t, 1, nil)
	original := `quoted "argument" and \ path`
	key := placeholderFor(t, e, original)
	inner := `{"value":"\u005f` + key[1:] + `"}`
	encoded, err := json.Marshal(map[string]any{"arrays": []string{inner}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := reply(t, e, "text/event-stream", streamEvent(map[string]any{"type": "response.function_call_arguments.done", "arguments": string(encoded)}))
	var event struct{ Arguments string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(out.Body.String(), "data: "))), &event); err != nil {
		t.Fatal(err)
	}
	var decoded struct{ Arrays []string }
	if err := json.Unmarshal([]byte(event.Arguments), &decoded); err != nil || len(decoded.Arrays) != 1 {
		t.Fatalf("invalid outer arguments: %v", err)
	}
	var nested struct{ Value string }
	if err := json.Unmarshal([]byte(decoded.Arrays[0]), &nested); err != nil || nested.Value != original {
		t.Fatalf("invalid nested argument restoration: %+v, %v", nested, err)
	}
	protected := `{"candidates":[{"content":{"parts":[{"text":"` + key + `","thoughtSignature":"` + key + `"},{"text":"` + key + `"}]}}]}`
	out, _ = reply(t, e, "application/json", protected)
	if strings.Count(out.Body.String(), key) != 2 || !strings.Contains(out.Body.String(), `quoted \"argument\" and \\ path`) {
		t.Fatalf("opaque thought signature or visible text changed incorrectly: %s", out.Body)
	}
}

func TestNestedArgumentDeltasMatchSnapshotsAtEverySplit(t *testing.T) {
	e := engineFor(t, 1, nil)
	originals := [2]string{"quoted \"secret\"\n\\雪", "different \\ secret\n\""}
	var inputs [2][]byte
	for i, original := range originals {
		key := placeholderFor(t, e, original)
		encoded, err := json.Marshal(map[string]string{"nested": `{"value":"\u005f` + key[1:] + `"}`})
		if err != nil {
			t.Fatal(err)
		}
		inputs[i] = []byte(" \n" + string(encoded) + "\t ")
	}
	makeDelta := func(index int, fragment string) string {
		return streamEvent(map[string]any{"type": "response.function_call_arguments.delta", "item_id": fmt.Sprintf("item_%d", index), "output_index": index, "delta": fragment})
	}
	makeDone := func(index int) string {
		return streamEvent(map[string]any{"type": "response.function_call_arguments.done", "output_index": index, "arguments": string(inputs[index])})
	}
	for boundary := 1; boundary < len(inputs[0]); boundary++ {
		secondBoundary := len(inputs[1]) - boundary
		out, _ := reply(t, e, "text/event-stream", makeDelta(0, string(inputs[0][:boundary]))+makeDelta(1, string(inputs[1][:secondBoundary]))+makeDelta(0, string(inputs[0][boundary:]))+makeDone(0)+makeDelta(1, string(inputs[1][secondBoundary:]))+makeDone(1))
		var deltas, snapshots [2]string
		for _, line := range strings.Split(out.Body.String(), "\r\n") {
			body, ok := strings.CutPrefix(line, "data: ")
			if !ok {
				continue
			}
			var event struct {
				Index                  int `json:"output_index"`
				Type, Delta, Arguments string
			}
			if err := json.Unmarshal([]byte(body), &event); err != nil {
				t.Fatal(err)
			}
			if event.Type == "response.function_call_arguments.done" {
				snapshots[event.Index] = event.Arguments
			} else {
				deltas[event.Index] += event.Delta
			}
		}
		for i, value := range deltas {
			if value != snapshots[i] {
				t.Fatalf("tool %d split %d: delta and final argument differ: %q != %q", i, boundary, value, snapshots[i])
			}
			var outer struct{ Nested string }
			var inner struct{ Value string }
			if err := json.Unmarshal([]byte(value), &outer); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(outer.Nested), &inner); err != nil || inner.Value != originals[i] {
				t.Fatalf("tool %d split %d: bad nested value %q: %v", i, boundary, inner.Value, err)
			}
		}
	}
}

func TestLegacyCompletionTextRestoresByChoiceIndex(t *testing.T) {
	e := engineFor(t, 1, nil)
	keys := [2]string{placeholderFor(t, e, "first answer"), placeholderFor(t, e, "second answer")}
	splitA, splitB := len(keys[0])/2, 2*len(keys[1])/3
	chunk := func(index int, text string) map[string]any { return map[string]any{"index": index, "text": text} }
	event := func(choices ...map[string]any) string {
		return streamEvent(map[string]any{"object": "text_completion", "choices": choices})
	}
	out, w := reply(t, e, "text/event-stream", event(chunk(0, keys[0][:splitA]), chunk(1, keys[1][:splitB]))+event(chunk(1, keys[1][splitB:]), chunk(0, keys[0][splitA:])))
	var text [2]string
	for _, line := range strings.Split(out.Body.String(), "\r\n") {
		body, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var value struct {
			Choices []struct {
				Index int
				Text  string
			}
		}
		if err := json.Unmarshal([]byte(body), &value); err != nil {
			t.Fatal(err)
		}
		for _, choice := range value.Choices {
			text[choice.Index] += choice.Text
		}
	}
	if text != [2]string{"first answer", "second answer"} || w.Unresolved() != 0 {
		t.Fatalf("legacy completion choice restoration failed: %q", text)
	}
}

func TestQueuedExpansionAndUnfinishedArgumentsRelay(t *testing.T) {
	e := engineFor(t, 1, nil)
	large := strings.Repeat("x", 192<<10)
	prepared := requestFor(t, e, "text", map[string]string{"password": large}, Policy{Secrets: true})
	var mapping map[string]string
	if err := json.Unmarshal(prepared.Body, &mapping); err != nil {
		t.Fatal(err)
	}
	dst := httptest.NewRecorder()
	dst.Header().Set("Content-Type", "text/event-stream")
	w := e.NewResponseWriter(dst)
	pending := streamEvent(map[string]any{"type": "response.function_call_arguments.delta", "output_index": 0, "delta": `{"incomplete":`})
	if _, err := io.WriteString(w, pending); err != nil {
		t.Fatal(err)
	}
	largeFrame := streamEvent(map[string]any{"type": "response.output_text.delta", "content_index": 0, "delta": mapping["password"]})
	frames := 0
	for w.Degraded() == 0 && frames <= maxPendingBytes/len(large)+2 {
		if _, err := io.WriteString(w, largeFrame); err != nil {
			t.Fatalf("queue budget failed the response: %v", err)
		}
		frames++
	}
	if w.Degraded() == 0 {
		t.Fatal("queue budget never degraded")
	}
	if err := w.Finish(); err != nil {
		t.Fatalf("queued expansion failed the response: %v", err)
	}
	body := dst.Body.String()
	if !strings.Contains(body, "incomplete") {
		t.Fatal("unfinished argument was dropped instead of relayed")
	}
	// Nothing was lost: every frame written reached the client exactly once.
	if got := strings.Count(body, "response.output_text.delta"); got != frames {
		t.Fatalf("relayed %d of %d frames", got, frames)
	}

	dst = httptest.NewRecorder()
	dst.Header().Set("Content-Type", "text/event-stream")
	w = e.NewResponseWriter(dst)
	if _, err := io.WriteString(w, pending); err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(); err != nil {
		t.Fatalf("unfinished argument failed the response: %v", err)
	}
	if dst.Body.String() != pending || w.Degraded() != 1 {
		t.Fatalf("unfinished argument was not relayed as written: %q", dst.Body.String())
	}
}

func TestSSEProviderPrefixesDoNotHoldUnrelatedDeltas(t *testing.T) {
	e := engineFor(t, 72, nil)
	key := aliasFor(t, e, shapeFixture)
	dst := httptest.NewRecorder()
	dst.Header().Set("Content-Type", "text/event-stream")
	w := e.NewResponseWriter(dst)
	write := func(index int, text string) {
		t.Helper()
		if _, err := io.WriteString(w, streamEvent(map[string]any{"index": index, "delta": text})); err != nil {
			t.Fatal(err)
		}
	}
	write(0, "Checking this")
	write(1, "working")
	if got := shapeDeltas(t, dst.Body.String()); got != "Checking thisworking" {
		t.Fatalf("ordinary prose blocked independent streams: %q", got)
	}
	// Preserve lookbehind across other paths, even when one delta ends
	// with an incidental 's' just before a byte-by-byte provider prefix.
	for i := range len(key) {
		write(0, key[i:i+1])
	}
	if got := shapeDeltas(t, dst.Body.String()); got != "Checking thisworking"+shapeFixture {
		t.Fatalf("split alias changed, was duplicated, or stayed buffered: %q", got)
	}
	write(1, "hp_z0")
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if got := shapeDeltas(t, dst.Body.String()); got != "Checking thisworking"+shapeFixture+"hp_z0" {
		t.Fatalf("unfinished key prefix at EOF: %q", got)
	}
}

func TestLiteralIncompleteSuffixAtEnd(t *testing.T) {
	e := engineFor(t, 1, nil)
	body := streamEvent(map[string]any{"type": "response.output_text.delta", "content_index": 0, "delta": "ends with __S2API_"})
	out, w := reply(t, e, "text/event-stream", body)
	if out.Body.String() != body || w.Unresolved() != 0 {
		t.Fatalf("partial literal content changed: %s", out.Body)
	}
}

func TestLargeEventAndArgumentRestore(t *testing.T) {
	e := engineFor(t, 1, nil)
	original := `huge "secret" value`
	key := placeholderFor(t, e, original)

	// One event above the previous 256 KiB guard.
	text := strings.Repeat("x", 300<<10) + key
	out, w := reply(t, e, "text/event-stream", streamEvent(map[string]any{"type": "response.output_text.delta", "content_index": 0, "delta": text}))
	if w.Degraded() != 0 {
		t.Fatalf("large event was relayed: degraded=%d", w.Degraded())
	}
	var delta struct{ Delta string }
	for _, line := range strings.Split(out.Body.String(), "\r\n") {
		body, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		if err := json.Unmarshal([]byte(body), &delta); err != nil {
			t.Fatal(err)
		}
	}
	if want := strings.Repeat("x", 300<<10) + original; delta.Delta != want {
		t.Fatal("large event was not restored")
	}

	// One tool argument above the previous ~1 MiB buffering cap.
	argument := `{"prompt":"` + strings.Repeat("d", 1200<<10) + key + `"}`
	var stream strings.Builder
	for off := 0; off < len(argument); off += 400 << 10 {
		end := min(off+(400<<10), len(argument))
		_, _ = stream.WriteString(streamEvent(map[string]any{"type": "response.function_call_arguments.delta", "output_index": 0, "delta": argument[off:end]}))
	}
	out, w = reply(t, e, "text/event-stream", stream.String())
	if w.Degraded() != 0 {
		t.Fatalf("large argument was relayed: degraded=%d", w.Degraded())
	}
	var restored strings.Builder
	for _, line := range strings.Split(out.Body.String(), "\r\n") {
		body, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var event struct{ Delta string }
		if err := json.Unmarshal([]byte(body), &event); err != nil {
			t.Fatal(err)
		}
		_, _ = restored.WriteString(event.Delta)
	}
	want, err := json.Marshal(map[string]string{"prompt": strings.Repeat("d", 1200<<10) + original})
	if err != nil {
		t.Fatal(err)
	}
	if restored.String() != string(want) {
		t.Fatal("large argument deltas did not match the restored argument")
	}
}

func TestPendingSlotOverflowKeepsHeldTails(t *testing.T) {
	e := engineFor(t, 1, nil)
	key := placeholderFor(t, e, "slot overflow secret")
	head := key[:len(key)/2]
	delta := func(index int, text string) string {
		return streamEvent(map[string]any{"type": "response.output_text.delta", "content_index": index, "delta": text})
	}
	var stream strings.Builder
	for index := range maxPendingStreams {
		_, _ = stream.WriteString(delta(index, "p"+head))
	}
	_, _ = stream.WriteString(delta(maxPendingStreams, key+"end"))
	out, w := reply(t, e, "text/event-stream", stream.String())
	if w.Degraded() == 0 {
		t.Fatal("slot overflow did not degrade")
	}
	texts := make(map[int]string)
	for _, line := range strings.Split(out.Body.String(), "\r\n") {
		body, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var event struct {
			ContentIndex int `json:"content_index"`
			Delta        string
		}
		if err := json.Unmarshal([]byte(body), &event); err != nil {
			continue
		}
		texts[event.ContentIndex] += event.Delta
	}
	for index := range maxPendingStreams {
		if want := "p" + head; texts[index] != want {
			t.Fatalf("held tail of path %d was lost: %q", index, texts[index])
		}
	}
}

func TestOversizedEventRelaysAndParsingResumes(t *testing.T) {
	e := engineFor(t, 1, nil)
	original := "resume secret"
	key := placeholderFor(t, e, original)
	big := streamEvent(map[string]any{"type": "response.output_text.delta", "content_index": 0, "delta": strings.Repeat("y", maxEventBytes)})
	small := streamEvent(map[string]any{"type": "response.output_text.delta", "content_index": 1, "delta": key})
	out, w := reply(t, e, "text/event-stream", big+small)
	if w.Degraded() != 1 {
		t.Fatalf("oversized event degraded %d parts, want 1", w.Degraded())
	}
	if !strings.HasPrefix(out.Body.String(), big) {
		t.Fatal("oversized event was not relayed as it came")
	}
	if !strings.Contains(out.Body.String(), original) {
		t.Fatal("parsing did not resume after the oversized event")
	}

	// The same after an event whose blank line is CR-only, which SSE allows.
	crBig := strings.ReplaceAll(big, "\r\n\r\n", "\r\r")
	out, w = reply(t, e, "text/event-stream", crBig+small)
	if w.Degraded() != 1 || !strings.Contains(out.Body.String(), original) {
		t.Fatal("CR-only event boundary did not resume parsing")
	}
}

func checkArg(t *testing.T, args, want string) {
	t.Helper()
	var value struct{ V string }
	if err := json.Unmarshal([]byte(args), &value); err != nil || value.V != want {
		t.Fatalf("invalid restored arguments %q: %v", args, err)
	}
}

type failingSink struct {
	*httptest.ResponseRecorder
	err error
}

func (s failingSink) Write([]byte) (int, error) { return 0, s.err }

func TestInputLimitsAndWriterErrors(t *testing.T) {
	e := engineFor(t, 1, nil)
	for _, body := range []string{`null`, `{"input":"x"} null`, `{"input":"hidden","input":"visible"}`, `{"background":true}`, `{"input":{`, strings.Repeat(" ", maxRequestBytes+1)} {
		if _, err := e.MaskJSON([]byte(body), "responses", Policy{}); err == nil {
			t.Fatalf("accepted invalid request (%d bytes)", len(body))
		}
	}
	for _, headers := range []map[string]string{{"Content-Type": "multipart/form-data"}, {"Content-Type": "application/json", "Content-Encoding": "gzip"}} {
		dst := httptest.NewRecorder()
		for k, v := range headers {
			dst.Header().Set(k, v)
		}
		w := e.NewResponseWriter(dst)
		if _, err := io.WriteString(w, `{"text":"x"}`); err == nil || w.Finish() == nil || dst.Body.Len() != 0 {
			t.Fatal("unsupported response passed through")
		}
	}
	dst := httptest.NewRecorder()
	dst.Header().Set("Content-Type", "text/event-stream")
	w := e.NewResponseWriter(dst)
	frame := ": " + strings.Repeat("x", maxEventBytes) + "\r\n\r\n"
	if _, err := io.WriteString(w, frame); err != nil || w.Finish() != nil {
		t.Fatalf("oversized frame failed the response: %v", err)
	}
	if dst.Body.String() != frame || w.Degraded() != 1 {
		t.Fatal("oversized frame was not relayed as it came")
	}
	if _, err := e.MaskJSON([]byte(`{"password":"`+strings.Repeat("a", maxMappingValueBytes+1)+`"}`), "text", Policy{Secrets: true}); err == nil {
		t.Fatal("oversized mapping accepted")
	}
	body := strings.Repeat("a", maxResponseBytes+1)
	dst = httptest.NewRecorder()
	w = e.NewResponseWriter(dst)
	if _, err := io.WriteString(w, body); err != nil || w.Finish() != nil {
		t.Fatalf("oversized body failed the response: %v", err)
	}
	if dst.Body.String() != body || w.Degraded() != 1 {
		t.Fatal("oversized body was not relayed as it came")
	}
	oops := errors.New("sink failed")
	w = e.NewResponseWriter(failingSink{httptest.NewRecorder(), oops})
	if _, err := io.WriteString(w, `{"text":"x"}`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !errors.Is(w.Finish(), oops) {
			t.Fatal("destination error not propagated")
		}
	}
	key := placeholderFor(t, e, "some word")
	fresh := engineFor(t, 1, nil)
	fresh.SetResolver(func(string) (string, error) { return "", oops })
	w = fresh.NewResponseWriter(httptest.NewRecorder())
	if _, err := io.WriteString(w, `{"text":"`+key+`"}`); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(w.Finish(), oops) {
		t.Fatal("resolver error not propagated")
	}
}

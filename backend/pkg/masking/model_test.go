package masking

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestModelRulesConcealmentOverlapAndRestoration(t *testing.T) {
	e := engineFor(t, 1, nil)
	original := "雪 Alice private@example.org Smith"
	calls := 0
	e.SetDetector(func(inputs []string) ([][]Detection, error) {
		calls++
		want := "雪 Alice " + strings.Repeat(" ", len("private@example.org")) + " Smith"
		if !reflect.DeepEqual(inputs, []string{want}) || len(inputs[0]) != len(original) {
			t.Fatalf("rule protection or byte offsets changed: %q", inputs)
		}
		return [][]Detection{{{Start: len("雪 "), End: len(original), Kind: "person"}}}, nil
	})
	result := requestFor(t, e, "text", original, Policy{Personal: true})
	var masked string
	if err := json.Unmarshal(result.Body, &masked); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || masked != "雪 "+e.token("Alice private@example.org Smith", 0) || len(e.Mappings()) != 1 {
		t.Fatal("overlap failed to form one reversible mask")
	}
	if !reflect.DeepEqual(result.Hits, []Hit{{Kind: "email", Action: "mask", Count: 1}, {Kind: "person", Action: "mask", Count: 1}}) {
		t.Fatalf("rule/model hit counts differ: %+v", result.Hits)
	}
	body, _ := json.Marshal(map[string]any{"content": masked})
	out, _ := reply(t, e, "application/json", string(body))
	var restored map[string]string
	if err := json.Unmarshal(out.Body.Bytes(), &restored); err != nil || restored["content"] != original {
		t.Fatal("union did not restore original text")
	}
}

func TestModelMultibyteRuleConcealment(t *testing.T) {
	e := engineFor(t, 1, nil)
	input := "Meet 张三 and Alice"
	e.SetDetector(func(inputs []string) ([][]Detection, error) {
		want := "Meet " + strings.Repeat(" ", len("张三")) + " and Alice"
		if !reflect.DeepEqual(inputs, []string{want}) || len(inputs[0]) != len(input) {
			t.Fatal("multibyte rule concealment changed byte offsets")
		}
		start := strings.Index(inputs[0], "Alice")
		return [][]Detection{{{Start: start, End: start + len("Alice"), Kind: "person"}}}, nil
	})
	result := requestFor(t, e, "text", input, Policy{Words: []string{"张三"}})
	if bytes.Contains(result.Body, []byte("张三")) || bytes.Contains(result.Body, []byte("Alice")) || len(e.Mappings()) != 2 {
		t.Fatal("multibyte rule or model span was left unmasked")
	}
}

func TestModelRuleBlockPreventsEveryInference(t *testing.T) {
	for iteration := range 20 {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			e := engineFor(t, 1, nil)
			prior := placeholderFor(t, e, "prior")
			before := e.Mappings()
			e.SetDetector(func([]string) ([][]Detection, error) {
				t.Fatal("inference received a rule-blocked request")
				return nil, nil
			})
			result := requestFor(t, e, "chat", map[string]any{"system": "mask me", "input": "block me", "content": prior}, Policy{
				Words: []string{"mask me"}, Rules: []Rule{{Kind: "stop", Pattern: "block me"}}, Actions: map[string]string{"stop": "block"},
			})
			if !result.Blocked || result.Body != nil || !reflect.DeepEqual(before, e.Mappings()) {
				t.Fatal("blocked request retained new mappings or a body")
			}
		})
	}
}

func TestModelStructuralExclusionsAndNestedArguments(t *testing.T) {
	e := engineFor(t, 1, nil)
	const exempt = "EXEMPT"
	const argument = `{"contact":"Alice argument","nested":"{\"value\":\"Alice nested\"}"}`
	input := map[string]any{
		"model":  exempt,
		"system": "Alice system",
		"tools": []any{map[string]any{"name": exempt, "description": "Alice tool", "input_schema": map[string]any{
			"properties": map[string]any{"field": map[string]any{"description": "Alice schema", "enum": []string{exempt}}},
		}}},
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "allow-field"},
			map[string]any{"type": "text", "text": "covered"},
			map[string]any{"type": "thinking", "thinking": exempt, "signature": exempt},
			map[string]any{"thoughtSignature": exempt, "text": exempt},
			map[string]any{"type": "tool_use", "id": exempt, "name": exempt, "input": map[string]any{"password": exempt, "details": argument}},
		}}},
	}
	seen := map[string]int{}
	e.SetDetector(func(inputs []string) ([][]Detection, error) {
		out := make([][]Detection, len(inputs))
		for i, text := range inputs {
			if strings.Contains(text, exempt) || !strings.HasPrefix(text, "Alice ") {
				t.Fatalf("excluded or protected field reached inference: %q", text)
			}
			seen[text]++
			out[i] = []Detection{{Start: 0, End: len("Alice"), Kind: "person"}}
		}
		return out, nil
	})
	result := requestFor(t, e, "anthropic", input, Policy{Secrets: true, Words: []string{"covered"}, Allow: []string{"allow-field"}})
	want := map[string]int{"Alice system": 1, "Alice tool": 1, "Alice schema": 1, "Alice argument": 1, "Alice nested": 1}
	if !reflect.DeepEqual(seen, want) || bytes.Contains(result.Body, []byte("Alice")) || !bytes.Contains(result.Body, []byte("allow-field")) {
		t.Fatalf("eligible field coverage failed: %v", seen)
	}
	var masked map[string]any
	if err := json.Unmarshal(result.Body, &masked); err != nil {
		t.Fatal(err)
	}
	messages := testJSONValue[[]any](t, masked["messages"])
	message := testJSONValue[map[string]any](t, messages[0])
	blocks := testJSONValue[[]any](t, message["content"])
	tool := testJSONValue[map[string]any](t, blocks[4])
	toolInput := testJSONValue[map[string]any](t, tool["input"])
	maskedArgument := testJSONValue[string](t, toolInput["details"])
	response, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{
		"tool_calls": []any{map[string]any{"function": map[string]any{"arguments": maskedArgument}}},
	}}}})
	out, _ := reply(t, e, "application/json", string(response))
	var restored map[string]any
	if err := json.Unmarshal(out.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	choices := testJSONValue[[]any](t, restored["choices"])
	choice := testJSONValue[map[string]any](t, choices[0])
	restoredMessage := testJSONValue[map[string]any](t, choice["message"])
	calls := testJSONValue[[]any](t, restoredMessage["tool_calls"])
	call := testJSONValue[map[string]any](t, calls[0])
	function := testJSONValue[map[string]any](t, call["function"])
	args := testJSONValue[string](t, function["arguments"])
	var got, expected any
	if json.Unmarshal([]byte(args), &got) != nil || json.Unmarshal([]byte(argument), &expected) != nil || !reflect.DeepEqual(got, expected) {
		t.Fatal("nested arguments did not restore")
	}
}

func TestModelBatchLocationsAndDistinctRuleKinds(t *testing.T) {
	for range 20 {
		e := engineFor(t, 1, nil)
		calls := 0
		e.SetDetector(func(inputs []string) ([][]Detection, error) {
			calls++
			out := make([][]Detection, len(inputs))
			for i, text := range inputs {
				start := strings.Index(text, "Alice")
				if start < 0 {
					t.Fatalf("wholly protected field reached inference: %q", text)
				}
				out[i] = []Detection{{Start: start, End: start + 5, Kind: "person"}}
			}
			return out, nil
		})
		input := map[string]any{"system": "prefix Alice", "prompt": "Alice suffix", "messages": []any{map[string]any{
			"content": "Alice", "tool_calls": []any{map[string]any{"function": map[string]any{"arguments": `{"password":"Alice","contact":"Alice","api_key":"Alice"}`}}},
		}}}
		result := requestFor(t, e, "chat", input, Policy{Secrets: true, Actions: map[string]string{"password": "warn"}})
		var masked map[string]any
		if err := json.Unmarshal(result.Body, &masked); err != nil {
			t.Fatal(err)
		}
		key := e.token("Alice", 0)
		if calls != 1 || masked["system"] != "prefix "+key || masked["prompt"] != key+" suffix" {
			t.Fatal("batch results changed JSON locations")
		}
		counts := map[string]int{}
		for _, hit := range result.Hits {
			counts[hit.Kind] = hit.Count
		}
		if !reflect.DeepEqual(counts, map[string]int{"person": 5, "password": 1, "named_secret": 1}) {
			t.Fatalf("identical fields lost occurrence-local kinds: %v", counts)
		}
	}
}

func TestModelActionsAllowlistAndDuplicateSpans(t *testing.T) {
	e := engineFor(t, 1, nil)
	e.SetDetector(func(inputs []string) ([][]Detection, error) {
		return [][]Detection{{
			{Start: 0, End: 5, Kind: "person"}, {Start: 0, End: 5, Kind: "person"},
			{Start: 6, End: 9, Kind: "address"}, {Start: 6, End: 9, Kind: "address"},
			{Start: 10, End: 15, Kind: "person"},
		}}, nil
	})
	result := requestFor(t, e, "text", "Alice NYC allow", Policy{Allow: []string{"allow"}, Actions: map[string]string{"person": "warn"}})
	var masked string
	_ = json.Unmarshal(result.Body, &masked)
	if masked != "Alice "+e.token("NYC", 0)+" allow" || !reflect.DeepEqual(result.Hits, []Hit{{Kind: "address", Action: "mask", Count: 1}, {Kind: "person", Action: "warn", Count: 1}}) {
		t.Fatalf("model action, allowlist, or deduplication failed: %+v", result.Hits)
	}
	blocked := engineFor(t, 1, nil)
	blocked.SetDetector(func([]string) ([][]Detection, error) {
		return [][]Detection{{{Start: 0, End: 5, Kind: "person"}}}, nil
	})
	result = requestFor(t, blocked, "text", "Alice covered", Policy{Words: []string{"covered"}, Actions: map[string]string{"person": "block"}})
	if !result.Blocked || result.Body != nil || len(blocked.Mappings()) != 0 {
		t.Fatal("model block retained a new mapping or body")
	}
}

func TestModelProtectsExistingPlaceholdersWithoutNesting(t *testing.T) {
	e := engineFor(t, 1, nil)
	key := placeholderFor(t, e, "prior")
	input := "left " + key + " right"
	e.SetDetector(func(inputs []string) ([][]Detection, error) {
		if !reflect.DeepEqual(inputs, []string{"left " + strings.Repeat(" ", len(key)) + " right"}) {
			t.Fatal("existing placeholder reached inference")
		}
		return [][]Detection{{{Start: 0, End: len(input), Kind: "person"}}}, nil
	})
	result := requestFor(t, e, "text", input, Policy{})
	var masked string
	if err := json.Unmarshal(result.Body, &masked); err != nil {
		t.Fatal(err)
	}
	if strings.Count(masked, marker) != 3 || !strings.Contains(masked, key) {
		t.Fatal("crossing model span changed an existing placeholder")
	}
	for _, value := range e.Mappings() {
		if strings.Contains(value, marker) {
			t.Fatal("mapping contains a nested placeholder")
		}
	}
	restored, err := e.restoreTextWithLimit(masked, false, maxResponseBytes)
	if err != nil || restored != "left prior right" {
		t.Fatal("crossing placeholder restoration failed")
	}
	e.SetDetector(func([]string) ([][]Detection, error) {
		t.Fatal("wholly protected placeholder reached inference")
		return nil, nil
	})
	result = requestFor(t, e, "text", key, Policy{})
	if string(result.Body) != `"`+key+`"` {
		t.Fatal("unchanged placeholder changed on replay")
	}
}

func TestModelInvalidOutputAndFailureAreAtomic(t *testing.T) {
	cases := map[string]Detector{
		"error":   func([]string) ([][]Detection, error) { return nil, errors.New("provider plaintext secret") },
		"missing": func([]string) ([][]Detection, error) { return nil, nil },
		"extra":   func([]string) ([][]Detection, error) { return make([][]Detection, 3), nil },
		"negative": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: -1, End: 1, Kind: "person"}}, nil}, nil
		},
		"empty": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: 0, End: 0, Kind: "person"}}, nil}, nil
		},
		"past_end": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: 0, End: 100, Kind: "person"}}, nil}, nil
		},
		"unicode_start": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: 1, End: 3, Kind: "person"}}, nil}, nil
		},
		"unicode_end": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: 0, End: 2, Kind: "person"}}, nil}, nil
		},
		"kind": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: 0, End: 3, Kind: "Person!"}}, nil}, nil
		},
		"late_invalid": func([]string) ([][]Detection, error) {
			return [][]Detection{{{Start: 0, End: 3, Kind: "person"}}, {{Start: 0, End: 999, Kind: "person"}}}, nil
		},
		"too_many": func([]string) ([][]Detection, error) { return [][]Detection{make([]Detection, maxMatches+1), nil}, nil },
	}
	for name, detector := range cases {
		t.Run(name, func(t *testing.T) {
			e := engineFor(t, 1, nil)
			_ = placeholderFor(t, e, "prior")
			before := e.Mappings()
			e.SetDetector(detector)
			result, err := e.MaskJSON([]byte(`{"messages":[{"content":"雪 Alice covered"},{"content":"雪 Bob"}]}`), "chat", Policy{Words: []string{"covered"}})
			if !errors.Is(err, ErrDetection) || strings.Contains(err.Error(), "plaintext") || result.Body != nil || !reflect.DeepEqual(e.Mappings(), before) {
				t.Fatalf("invalid model output did not fail closed atomically: %v", err)
			}
		})
	}
}

func TestModelLimitsAndUnchangedBody(t *testing.T) {
	t.Run("unchanged", func(t *testing.T) {
		e := engineFor(t, 1, nil)
		e.SetDetector(func(inputs []string) ([][]Detection, error) { return make([][]Detection, len(inputs)), nil })
		body := []byte(" { \"messages\": [ { \"content\": \"Alice\" } ] } ")
		result, err := e.MaskJSON(body, "chat", Policy{})
		if err != nil || !bytes.Equal(result.Body, body) || len(e.Mappings()) != 0 {
			t.Fatal("empty detections changed request bytes or mappings")
		}
	})
	t.Run("mapping", func(t *testing.T) {
		e := engineFor(t, 1, nil)
		e.SetDetector(func(inputs []string) ([][]Detection, error) {
			return [][]Detection{{{Start: 0, End: len(inputs[0]), Kind: "person"}}}, nil
		})
		body, _ := json.Marshal(strings.Repeat("a", maxMappingValueBytes+1))
		result, err := e.MaskJSON(body, "text", Policy{})
		if !errors.Is(err, errMappings) || result.Body != nil || len(e.Mappings()) != 0 {
			t.Fatal("oversized model mapping did not fail closed")
		}
	})
	t.Run("deferred_work", func(t *testing.T) {
		e := engineFor(t, 1, nil)
		e.SetDetector(func([]string) ([][]Detection, error) {
			t.Fatal("oversized request reached inference")
			return nil, nil
		})
		for _, field := range []string{
			strings.Repeat(`"a",`, maxDeferredFields) + `"a"`,
			`"` + strings.Repeat("x", maxMatches/2+1) + `","` + strings.Repeat("x", maxMatches/2+1) + `"`,
		} {
			body := []byte(`{"messages":[{"content":[` + field + `]}]}`)
			result, err := e.MaskJSON(body, "chat", Policy{Words: []string{"x"}})
			if !errors.Is(err, errBodyTooLarge) || result.Body != nil || len(e.Mappings()) != 0 {
				t.Fatal("cumulative field or candidate limit did not fail closed")
			}
		}
	})
	t.Run("structural_failure", func(t *testing.T) {
		e := engineFor(t, 1, nil)
		e.SetDetector(func([]string) ([][]Detection, error) {
			t.Fatal("inference ran before structural validation")
			return nil, nil
		})
		_, err := e.MaskJSON([]byte(`{"messages":[{"content":"Alice"},{"content":[{"type":"image"}]}]}`), "chat", Policy{Attachments: "reject"})
		if !errors.Is(err, errUnsupportedInput) || len(e.Mappings()) != 0 {
			t.Fatal("structural failure retained mappings")
		}
	})
}

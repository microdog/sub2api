package masking

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPlaceholderNoteUsesProtocolInstructionFields(t *testing.T) {
	const note = "Preserve privacy placeholders exactly."
	cases := []struct {
		name     string
		protocol string
		body     string
	}{
		{"anthropic", "anthropic", `{"system":"Existing instructions","messages":[{"role":"user","content":"redact-me"}]}`},
		{"responses", "responses", `{"instructions":"Existing instructions","input":"redact-me"}`},
		{"chat", "chat", `{"messages":[{"role":"system","content":"Existing instructions"},{"role":"user","content":"redact-me"}]}`},
		{"gemini", "gemini", `{"systemInstruction":{"parts":[{"text":"Existing instructions"}]},"contents":[{"parts":[{"text":"redact-me"}]}]}`},
		{"text", "text", `"redact-me"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := engineFor(t, 1, nil)
			if err := e.SetPlaceholderNote(note); err != nil {
				t.Fatal(err)
			}
			result, err := e.MaskJSON([]byte(tc.body), tc.protocol, Policy{Words: []string{"redact-me"}})
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(result.Body, []byte("redact-me")) || bytes.Count(result.Body, []byte(note)) != 1 || !bytes.Contains(result.Body, []byte(marker)) {
				t.Fatalf("note or masking missing in prepared body: %s", result.Body)
			}
			if tc.protocol != "text" && !bytes.Contains(result.Body, []byte("Existing instructions")) {
				t.Fatalf("existing system instruction was lost: %s", result.Body)
			}
		})
	}
}

func TestPlaceholderNoteRequiresAnActualReplacement(t *testing.T) {
	const note = "Preserve privacy placeholders exactly."
	masked := engineFor(t, 1, nil)
	if err := masked.SetPlaceholderNote(note); err != nil {
		t.Fatal(err)
	}
	unchanged := requestFor(t, masked, "text", "ordinary text", Policy{Words: []string{"redact-me"}})
	if bytes.Contains(unchanged.Body, []byte(note)) {
		t.Fatal("note was injected without a replacement")
	}
	warned := requestFor(t, masked, "text", "redact-me", Policy{Words: []string{"redact-me"}, Actions: map[string]string{"word": "warn"}})
	if bytes.Contains(warned.Body, []byte(note)) || !bytes.Contains(warned.Body, []byte("redact-me")) {
		t.Fatal("warn-only match injected a note or changed the value")
	}
	blocked := requestFor(t, masked, "text", "redact-me", Policy{Words: []string{"redact-me"}, Actions: map[string]string{"word": "block"}})
	if !blocked.Blocked || blocked.Body != nil {
		t.Fatal("blocked request was not held back")
	}
	disabled := engineFor(t, 1, nil)
	if err := disabled.SetPlaceholderNote(""); err != nil {
		t.Fatal(err)
	}
	withoutNote := requestFor(t, disabled, "text", "redact-me", Policy{Words: []string{"redact-me"}})
	if bytes.Contains(withoutNote.Body, []byte(note)) || bytes.Contains(withoutNote.Body, []byte("redact-me")) {
		t.Fatal("disabled note was injected or content remained unmasked")
	}
}

func TestCustomPlaceholderTagRestoresLegacyAndStreams(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	legacy, err := NewEngine(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacyToken := placeholderFor(t, legacy, "old-secret")
	current, err := NewEngineWithPlaceholderTag(key, legacy.Mappings(), "TEAM_MASK-PII")
	if err != nil {
		t.Fatal(err)
	}
	customToken := placeholderFor(t, current, "new-secret")
	if !strings.HasPrefix(customToken, "__TEAM_MASK-PII_") {
		t.Fatalf("custom token has unexpected prefix: %s", customToken)
	}
	response := `{"text":"` + legacyToken + " and " + customToken + `"}`
	restored, _ := reply(t, current, "application/json", response)
	if !strings.Contains(restored.Body.String(), "old-secret and new-secret") {
		t.Fatalf("legacy or configured token was not restored: %s", restored.Body)
	}

	// A closing delimiter must not be held back as the next opening, even
	// when a delta contains multiple complete tokens or adjacent tokens.
	sequence := legacyToken + " and " + customToken + legacyToken
	for split := 1; split < len(sequence); split++ {
		left := streamEvent(map[string]any{"type": "response.output_text.delta", "delta": "prefix " + sequence[:split]})
		right := streamEvent(map[string]any{"type": "response.output_text.delta", "delta": sequence[split:]})
		out, _ := reply(t, current, "text/event-stream", left+right+"data: [DONE]\r\n\r\n")
		var text strings.Builder
		for _, line := range strings.Split(out.Body.String(), "\r\n") {
			data, ok := strings.CutPrefix(line, "data: ")
			if !ok || data == "[DONE]" {
				continue
			}
			var event struct {
				Delta string `json:"delta"`
			}
			if err := json.Unmarshal([]byte(data), &event); err != nil {
				t.Fatal(err)
			}
			_, _ = text.WriteString(event.Delta)
		}
		if text.String() != "prefix old-secret and new-secretold-secret" {
			t.Fatalf("mixed tokens split at %d were not restored: %s", split, out.Body)
		}
	}
}

func TestPlaceholderTagRejectsUnsafeFormats(t *testing.T) {
	for _, tag := range []string{"", "bad tag", "x/y", strings.Repeat("A", 33)} {
		if err := ValidatePlaceholderTag(tag); err == nil {
			t.Errorf("unsafe tag accepted: %q", tag)
		}
	}
	for _, tag := range []string{"S2API_MASK", "tenant-1", "redact_v2"} {
		if err := ValidatePlaceholderTag(tag); err != nil {
			t.Errorf("valid tag rejected: %q: %v", tag, err)
		}
	}
	if err := ValidatePlaceholderNote(strings.Repeat("x", 4097)); err == nil {
		t.Fatal("oversized note accepted")
	}
	if err := ValidatePlaceholderNote("bad\x00note"); err == nil {
		t.Fatal("NUL note accepted")
	}
}

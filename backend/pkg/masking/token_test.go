package masking

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Fixed v1 vector: HMAC-SHA256 under 32 bytes of 0x01 over
// "sub2api-mask-v1\x000\x00old-secret". The v1 writer did not MAC the tag.
const (
	legacyValueFixture = "old-secret"
	legacyTokenFixture = "__S2API_MASK_84a26ec1d1166af9139402c54017ae7ce503bd9f15b66eb4de13b5a28538fafe__"
)

func TestPlaceholderGrammar(t *testing.T) {
	valid := []string{
		"__D.v7A2Xa4pKb9qJ3dH__",
		"__CUSTOM.0123456789-_abCD__",
		"_____._---------------__",
		"__" + strings.Repeat("_", 32) + "." + strings.Repeat("_", 16) + "__",
		legacyTokenFixture,
		"__tenant_with__underscores_" + strings.Repeat("a", 64) + "__",
	}
	for _, token := range valid {
		if !IsPlaceholder(token) {
			t.Errorf("valid ordinary placeholder rejected: %q", token)
		}
	}
	invalid := []string{
		"", "_", "__", "__.0123456789abcdef__", "__D.ab12cd34…__",
		"__D." + strings.Repeat("a", 15) + "__",
		"__D." + strings.Repeat("a", 17) + "__",
		"__D.0123456789abcde=__", "__D.0123456789abcde+__",
		"__bad tag.0123456789abcdef__", "__D.01234567\x0089abcde__",
		"__" + strings.Repeat("x", 33) + ".0123456789abcdef__",
		"__D_" + strings.Repeat("A", 64) + "__",
		"__D_" + strings.Repeat("a", 63) + "__",
		"__D_" + strings.Repeat("a", 65) + "__",
		"prefix" + valid[0], valid[0] + "suffix", valid[0] + valid[0],
	}
	for _, token := range invalid {
		if IsPlaceholder(token) {
			t.Errorf("malformed ordinary placeholder accepted: %q", token)
		}
	}
	e := engineFor(t, 1, nil)
	if IsPlaceholder(aliasFor(t, e, shapeFixture)) {
		t.Fatal("ordinary grammar accepted a key alias")
	}
}

func TestTokenCompactLengthTagsAndScope(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	ids := make(map[string]bool)
	for _, tag := range []string{DefaultPlaceholderTag, "CUSTOM", "TEAM_MASK-PII", "_", "__", "trailing_", strings.Repeat("_", 32)} {
		e, err := NewEngineWithPlaceholderTag(key, nil, tag)
		if err != nil {
			t.Fatal(err)
		}
		token := placeholderFor(t, e, "private value")
		prefix := "__" + tag + "."
		if !strings.HasPrefix(token, prefix) || len(token) != len(tag)+21 || !IsPlaceholder(token) {
			t.Fatalf("unexpected compact placeholder for %q: %q", tag, token)
		}
		id := token[len(prefix) : len(token)-2]
		decoded, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil || len(decoded) != 12 || ids[id] {
			t.Fatalf("compact ID length or tag domain separation failed: %q (%v)", id, err)
		}
		ids[id] = true
		seeded, err := NewEngineWithPlaceholderTag(key, e.Mappings(), tag)
		if err != nil || placeholderFor(t, seeded, "private value") != token {
			t.Fatalf("compact continuation failed: %v", err)
		}
		other := engineFor(t, 2, nil)
		if other.token("private value", 0) == token {
			t.Fatal("different scopes emitted the same token")
		}
	}
	if DefaultPlaceholderTag != "D" {
		t.Fatal("default compact tag changed")
	}
}

func TestMappingAuthenticatesCompactAndFixedLegacy(t *testing.T) {
	e := engineFor(t, 1, map[string]string{legacyTokenFixture: legacyValueFixture})
	compact := placeholderFor(t, e, "current-secret")
	custom, err := NewEngineWithPlaceholderTag(bytes.Repeat([]byte{1}, 32), nil, "TEAM_MASK_")
	if err != nil {
		t.Fatal(err)
	}
	customToken := placeholderFor(t, custom, "custom-secret")
	mappings := e.Mappings()
	mappings[customToken] = "custom-secret"
	// An older custom tag used exactly the same authenticated v1 digest.
	legacyCustom := strings.Replace(legacyTokenFixture, "S2API_MASK", "OLD__TAG_", 1)
	mappings[legacyCustom] = legacyValueFixture
	for token, value := range mappings {
		if _, err := NewEngine(bytes.Repeat([]byte{1}, 32), map[string]string{token: value}); err != nil {
			t.Fatalf("valid mapping import failed: %v", err)
		}
		if _, err := NewEngine(bytes.Repeat([]byte{2}, 32), map[string]string{token: value}); !errors.Is(err, errInvalidMapping) {
			t.Fatalf("foreign mapping accepted: %v", err)
		}
		if _, err := NewEngine(bytes.Repeat([]byte{1}, 32), map[string]string{token: value + "!"}); !errors.Is(err, errInvalidMapping) {
			t.Fatalf("tampered mapping value accepted: %v", err)
		}
		last := byte('a')
		if token[len(token)-3] == last {
			last = 'b'
		}
		tampered := token[:len(token)-3] + string(last) + "__"
		if _, err := NewEngine(bytes.Repeat([]byte{1}, 32), map[string]string{tampered: value}); !errors.Is(err, errInvalidMapping) {
			t.Fatalf("tampered token accepted: %v", err)
		}
		fresh := engineFor(t, 1, nil)
		lookups := 0
		fresh.SetResolver(func(got string) (string, error) {
			lookups++
			return mappings[got], nil
		})
		out, err := fresh.restoreTextWithLimit(token+token, false, maxResponseBytes)
		if err != nil || out != value+value || lookups != 1 {
			t.Fatalf("mapping resolver restore failed: %q (%v, %d lookups)", out, err, lookups)
		}
		wrongScope := engineFor(t, 2, nil)
		wrongScope.SetResolver(func(string) (string, error) { return value, nil })
		if _, err := wrongScope.restoreTextWithLimit(token, false, maxResponseBytes); !errors.Is(err, errInvalidMapping) {
			t.Fatalf("resolver bypassed scope authentication: %v", err)
		}
	}
	retagged := strings.Replace(compact, "__D.", "__E.", 1)
	if _, err := NewEngine(bytes.Repeat([]byte{1}, 32), map[string]string{retagged: "current-secret"}); !errors.Is(err, errInvalidMapping) {
		t.Fatalf("compact tag bypassed authentication: %v", err)
	}
}

func TestPlaceholderCompactInputRequiresAuthentication(t *testing.T) {
	source := engineFor(t, 1, nil)
	known := placeholderFor(t, source, "prior-private-value")
	const fake = "__D.0123456789abcdef__"
	e := engineFor(t, 1, nil)
	lookups := 0
	e.SetResolver(func(key string) (string, error) {
		lookups++
		return source.Mappings()[key], nil
	})
	e.SetDetector(func(inputs []string) ([][]Detection, error) {
		if len(inputs) != 1 || inputs[0] != strings.Repeat(" ", len(known))+" "+fake {
			t.Fatalf("inference concealed an unauthenticated lookalike: %q", inputs)
		}
		return make([][]Detection, len(inputs)), nil
	})
	requestFor(t, e, "text", known+" "+fake, Policy{})
	e.SetDetector(nil)
	result := requestFor(t, e, "text", known+" "+fake, Policy{Words: []string{known, fake}})
	var got string
	if err := json.Unmarshal(result.Body, &got); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, known+" ") || strings.Contains(got, fake) || lookups != 2 || e.unresolvedCount() != 0 {
		t.Fatalf("lookalike escaped masking or verified history was changed: %q (%d lookups)", got, lookups)
	}
	withoutResolver := engineFor(t, 1, nil)
	result = requestFor(t, withoutResolver, "text", fake, Policy{Words: []string{fake}})
	if bytes.Contains(result.Body, []byte(fake)) {
		t.Fatal("unverified compact input was protected without a resolver")
	}
	forged := engineFor(t, 1, nil)
	forged.SetResolver(func(string) (string, error) { return "unrelated-value", nil })
	body, err := json.Marshal(fake)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forged.MaskJSON(body, "text", Policy{}); !errors.Is(err, errInvalidMapping) {
		t.Fatalf("untrusted compact resolver result was accepted: %v", err)
	}
}

func TestPlaceholderNestedCompactLookalikesAndLeadingUnderscores(t *testing.T) {
	e := engineFor(t, 1, nil)
	compact := placeholderFor(t, e, "private value")
	alias := aliasFor(t, e, "sk-01234567890123456789")
	if len(alias) > maxPlaceholderTagLen {
		t.Fatal("nested alias fixture exceeds a tag")
	}
	const fakeID = "0123456789abcdef"
	for _, tc := range []struct {
		text, want string
	}{
		{"prefix_" + compact, "prefix_private value"},
		{"prefix__" + compact, "prefix__private value"},
		{compact + compact, "private valueprivate value"},
		{"__" + alias + "." + fakeID + "__", "__sk-01234567890123456789." + fakeID + "__"},
	} {
		fresh := engineFor(t, 1, nil)
		mappings := e.Mappings()
		fresh.SetResolver(func(token string) (string, error) { return mappings[token], nil })
		out, err := fresh.restoreTextWithLimit(tc.text, false, maxResponseBytes)
		if err != nil || out != tc.want {
			t.Fatalf("unverified enclosing compact token hid an authenticated token: %q (%v)", out, err)
		}
		body, err := json.Marshal(map[string]string{"text": tc.text})
		if err != nil {
			t.Fatal(err)
		}
		restored, _ := reply(t, fresh, "application/json", string(body))
		var decoded struct{ Text string }
		if err := json.Unmarshal(restored.Body.Bytes(), &decoded); err != nil || decoded.Text != tc.want {
			t.Fatalf("JSON adjacency changed: %q (%v)", decoded.Text, err)
		}
		for split := 0; split <= len(tc.text); split++ {
			stream := streamEvent(map[string]string{"delta": tc.text[:split]}) + streamEvent(map[string]string{"delta": tc.text[split:]})
			restored, _ := reply(t, fresh, "text/event-stream", stream)
			if got := shapeDeltas(t, restored.Body.String()); got != tc.want {
				t.Fatalf("nested compact SSE split at %d: %q", split, got)
			}
		}
		masked := requestFor(t, fresh, "text", tc.text, Policy{Words: []string{tc.text}})
		var protected string
		if err := json.Unmarshal(masked.Body, &protected); err != nil {
			t.Fatal(err)
		}
		out, err = fresh.restoreTextWithLimit(protected, false, maxResponseBytes)
		if err != nil || out != tc.want {
			t.Fatalf("input protection obscured or nested authenticated tokens: %q (%v)", out, err)
		}
		for _, value := range fresh.Mappings() {
			if value != "private value" && value != "sk-01234567890123456789" && (strings.Contains(value, compact) || strings.Contains(value, alias)) {
				t.Fatal("an enclosing unverified compact token nested an authenticated token")
			}
		}
	}
}

func TestPlaceholderMalformedLookalikesAndExampleStayLiteral(t *testing.T) {
	e := engineFor(t, 1, nil)
	e.SetResolver(func(token string) (string, error) {
		t.Fatalf("queried malformed placeholder %q", token)
		return "", nil
	})
	for _, text := range []string{
		"__D.ab12cd34…__", "__D.ab12cd34...__", "__D.0123456789abcde__",
		"__D.0123456789abcdefg__", "__D.0123456789abcde+__",
		"__TAG_" + strings.Repeat("a", 63) + "__",
		"__TAG_" + strings.Repeat("a", 65) + "__",
	} {
		out, err := e.restoreTextWithLimit(text, false, maxResponseBytes)
		if err != nil || out != text {
			t.Fatalf("malformed placeholder changed: %q (%v)", out, err)
		}
		masked := requestFor(t, e, "text", text, Policy{Words: []string{text}})
		if bytes.Contains(masked.Body, []byte(text)) {
			t.Fatalf("malformed input lookalike escaped masking: %q", text)
		}
	}
}

func TestRestoreMixedTokensEveryStreamSplitAndEOF(t *testing.T) {
	e := engineFor(t, 1, map[string]string{legacyTokenFixture: legacyValueFixture})
	compact := placeholderFor(t, e, "current value")
	custom, err := NewEngineWithPlaceholderTag(bytes.Repeat([]byte{1}, 32), nil, "TEAM__MASK_")
	if err != nil {
		t.Fatal(err)
	}
	customToken := placeholderFor(t, custom, "custom value")
	if err := e.importMapping(customToken, "custom value"); err != nil {
		t.Fatal(err)
	}
	alias := aliasFor(t, e, shapeFixture)
	const example = "__D.ab12cd34…__"
	const unfinished = " __D.abcdef_"
	sequence := legacyTokenFixture + compact + customToken + alias + legacyTokenFixture + unfinished
	want := legacyValueFixture + "current valuecustom value" + shapeFixture + legacyValueFixture + unfinished + example
	delta := func(index int, text string) string {
		return streamEvent(map[string]any{"type": "response.output_text.delta", "index": index, "delta": text})
	}
	for split := 0; split <= len(sequence); split++ {
		otherSplit := split % (len(legacyTokenFixture) + 1)
		stream := delta(0, sequence[:split]) + delta(1, legacyTokenFixture[:otherSplit]) + delta(0, sequence[split:]) + delta(1, legacyTokenFixture[otherSplit:]) + delta(0, example)
		if split%2 == 0 {
			stream += "data: [DONE]\r\n\r\n"
		}
		out, w := reply(t, e, "text/event-stream", stream)
		got := tokenDeltasByIndex(t, out.Body.String())
		if got[0] != want || got[1] != legacyValueFixture || w.Unresolved() != 0 {
			t.Fatalf("mixed stream split at %d changed bytes: %#v", split, got)
		}
	}
	for _, token := range []string{legacyTokenFixture, compact, customToken, alias} {
		for split := 1; split < len(token); split++ {
			out, _ := reply(t, e, "text/event-stream", delta(0, compact+token[:split]))
			if got := tokenDeltasByIndex(t, out.Body.String())[0]; got != "current value"+token[:split] {
				t.Fatalf("partial token was eaten at EOF at %d: %q", split, got)
			}
		}
	}
}

func tokenDeltasByIndex(t *testing.T, stream string) map[int]string {
	t.Helper()
	texts := make(map[int]string)
	for _, line := range strings.Split(stream, "\r\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var event struct {
			Index int    `json:"index"`
			Delta string `json:"delta"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			t.Fatal(err)
		}
		texts[event.Index] += event.Delta
	}
	return texts
}

func TestRestoreTokensSinglePassInToolArguments(t *testing.T) {
	e := engineFor(t, 1, map[string]string{legacyTokenFixture: legacyValueFixture})
	compact := placeholderFor(t, e, "new \"value\"\n雪")
	alias := aliasFor(t, e, shapeFixture)
	original := legacyTokenFixture + compact + alias
	outer := e.token(original, 0)
	if err := e.importMapping(outer, original); err != nil {
		t.Fatal(err)
	}
	argument, err := json.Marshal(map[string]string{"v": outer + legacyTokenFixture + compact + alias})
	if err != nil {
		t.Fatal(err)
	}
	want := original + legacyValueFixture + "new \"value\"\n雪" + shapeFixture
	for split := 0; split <= len(argument); split++ {
		delta := func(part []byte) string {
			return streamEvent(map[string]string{"type": "response.function_call_arguments.delta", "delta": string(part)})
		}
		out, _ := reply(t, e, "text/event-stream", delta(argument[:split])+delta(argument[split:]))
		checkArg(t, shapeDeltas(t, out.Body.String()), want)
	}
	response, err := json.Marshal(map[string]string{"arguments": string(argument)})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := reply(t, e, "application/json", string(response))
	var restored struct{ Arguments string }
	if err := json.Unmarshal(out.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	checkArg(t, restored.Arguments, want)
}

func TestTokenLimitsAuthenticateBeforeRetainingMappings(t *testing.T) {
	e := engineFor(t, 1, nil)
	compact := e.token("private value", 0)
	for _, token := range []string{compact, legacyTokenFixture} {
		for _, value := range []string{"", "\xff", strings.Repeat("x", maxMappingValueBytes+1)} {
			if err := e.importMapping(token, value); !errors.Is(err, errInvalidMapping) || len(e.Mappings()) != 0 {
				t.Fatalf("invalid mapping value was retained: %v", err)
			}
		}
	}
	lookups := 0
	e.SetResolver(func(string) (string, error) { lookups++; return "", nil })
	var input strings.Builder
	for i := 0; i <= maxUnresolved; i++ {
		_, _ = fmt.Fprintf(&input, "__D.%016d__ ", i)
	}
	body, err := json.Marshal(input.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.MaskJSON(body, "text", Policy{}); !errors.Is(err, errMappings) || lookups != maxUnresolved || len(e.Mappings()) != 0 {
		t.Fatalf("compact lookup budget was not enforced: %d (%v)", lookups, err)
	}
}

func TestTokenCollisionAttemptsRemainImportable(t *testing.T) {
	const original = "private value"
	for collisions := 0; collisions <= placeholderAttempts; collisions++ {
		e := engineFor(t, 1, nil)
		for attempt := range collisions {
			// Occupy the candidate as a real 96-bit collision would.
			e.mappings[e.token(original, attempt)] = "different value " + strconv.Itoa(attempt)
		}
		body, err := json.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		result, err := e.MaskJSON(body, "text", Policy{Words: []string{original}})
		if collisions == placeholderAttempts {
			if !errors.Is(err, errInvalidMapping) || result.Body != nil || len(e.Mappings()) != collisions {
				t.Fatalf("exhausted collision attempts did not fail closed: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var token string
		if err := json.Unmarshal(result.Body, &token); err != nil {
			t.Fatal(err)
		}
		if token != e.token(original, collisions) {
			t.Fatal("collision fallback did not advance the attempt")
		}
		continued := engineFor(t, 1, map[string]string{token: original})
		out, err := continued.restoreTextWithLimit(token, false, maxResponseBytes)
		if err != nil || out != original {
			t.Fatalf("collision retry token was not importable: %v", err)
		}
	}
}

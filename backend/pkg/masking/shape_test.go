package masking

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const shapeFixture = "sk-proj-" + "0123456789aBcD-Fg_HijkLMNoPqrSTUVwxYz"
const gitLabFixtureBody = "0123456789abcd-_EFgh"

func aliasFor(t *testing.T, e *Engine, original string) string {
	t.Helper()
	r := requestFor(t, e, "text", original, Policy{Secrets: true, KeepKeyForm: true})
	var alias string
	if err := json.Unmarshal(r.Body, &alias); err != nil {
		t.Fatal(err)
	}
	if !IsKeyAlias(alias) || alias == original || len(alias) != len(original) {
		t.Fatalf("expected a distinct alias of length %d, got %q", len(original), alias)
	}
	return alias
}

func TestShapeKnownFormatsAndScope(t *testing.T) {
	for _, tc := range []struct{ prefix, body string }{
		{"sk-", "0123456789aBcDeFgHiJ"},
		{"sk-", "0123456789aBcD-_FgHiJ"},
		{"sk-admin-", "0123456789aBcD-_FgHiJ"},
		{"sk-ant-oat01-", strings.Repeat("AbC9_-", 15) + "123AA"},
		{"sk-proj-", strings.TrimPrefix(shapeFixture, "sk-proj-")},
		{"sk-ant-api03-", strings.Repeat("AbC9_-", 15) + "123AA"},
		{"ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"},
		{"github_pat_", strings.Repeat("A", 22) + "_" + strings.Repeat("b", 59)},
		{"glpat-", gitLabFixtureBody},
		{"sk-or-v1-", strings.Repeat("0123456789abcdef", 4)},
		{"SG.", strings.Repeat("A", 22) + "." + strings.Repeat("b", 43)},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			original := tc.prefix + tc.body
			alias := aliasFor(t, engineFor(t, 1, nil), original)
			if !strings.HasPrefix(alias, tc.prefix) {
				t.Fatal("provider prefix changed")
			}
			if alias != aliasFor(t, engineFor(t, 1, nil), original) || alias == aliasFor(t, engineFor(t, 2, nil), original) {
				t.Fatal("alias isn't deterministic within, and distinct across, scopes")
			}
			if tc.prefix == "github_pat_" && alias[len(tc.prefix)+22] != '_' || tc.prefix == "SG." && alias[len(tc.prefix)+22] != '.' {
				t.Fatal("provider's internal separator changed")
			}
			if tc.prefix == "sk-ant-api03-" && !strings.HasSuffix(alias, "AA") {
				t.Fatal("Anthropic key padding changed")
			}
			e := engineFor(t, 1, map[string]string{alias: original})
			r, _ := reply(t, e, "application/json", fmt.Sprintf("%q", alias))
			if r.Body.String() != fmt.Sprintf("%q", original) {
				t.Fatal("authenticated alias snapshot did not restore")
			}
		})
	}
}

func TestShapeFallbackAndNotes(t *testing.T) {
	policy := Policy{Secrets: true, KeepKeyForm: true}
	const note = "Keep generic placeholders unchanged."
	for _, tc := range []struct {
		original            string
		policy              Policy
		wantShape, wantNote bool
	}{
		{shapeFixture, policy, true, false},
		{shapeFixture, Policy{Secrets: true}, false, true},
		{"AKIA" + strings.Repeat("A", 16), policy, false, true},
		{"glpat-short", policy, false, true},
		{"sk-ant-api99-" + strings.Repeat("A", 30), policy, false, true},
		{"sk-proj-" + strings.Repeat("A", maxKeyAliasLen), policy, false, true},
		{shapeFixture, Policy{Secrets: true, KeepKeyForm: true, Words: []string{"aBcD"}}, false, true},
	} {
		e := engineFor(t, 3, nil)
		if err := e.SetPlaceholderNote(note); err != nil {
			t.Fatal(err)
		}
		result := requestFor(t, e, "chat", map[string]any{"messages": []any{map[string]string{"api_key": tc.original}}}, tc.policy)
		for token, original := range e.Mappings() {
			if original != tc.original || IsKeyAlias(token) != tc.wantShape || !tc.wantShape && !IsPlaceholder(token) {
				t.Fatalf("unexpected mapping for %q", tc.original)
			}
		}
		if bytes.Contains(result.Body, []byte(tc.original)) || bytes.Contains(result.Body, []byte(note)) != tc.wantNote {
			t.Fatalf("missing mask or incorrect note behavior for %q: %s", tc.original, result.Body)
		}
	}
	e := engineFor(t, 3, nil)
	if err := e.SetPlaceholderNote(note); err != nil {
		t.Fatal(err)
	}
	r := requestFor(t, e, "chat", map[string][]map[string]string{"messages": {{"role": "user", "content": shapeFixture + " password=not-a-key"}}}, policy)
	if !bytes.Contains(r.Body, []byte(note)) || !bytes.Contains(r.Body, []byte(marker)) || !bytes.Contains(r.Body, []byte("sk-proj-z")) {
		t.Fatalf("mixed request lost its normal note or one of its masks: %s", r.Body)
	}
}

func TestShapeAuthenticatesAndProtectsOnlyKnownAliases(t *testing.T) {
	origin := engineFor(t, 4, nil)
	alias := aliasFor(t, origin, shapeFixture)
	last := byte('a')
	if alias[len(alias)-1] == last {
		last = 'b'
	}
	fake := alias[:len(alias)-1] + string(last)
	if !IsKeyAlias(fake) {
		t.Fatal("test did not construct a plausible alias")
	}
	for _, tc := range []struct {
		seed       byte
		key, value string
	}{
		{4, fake, shapeFixture},
		{4, alias, shapeFixture + "A"},
		{5, alias, shapeFixture},
	} {
		if _, err := NewEngine(bytes.Repeat([]byte{tc.seed}, 32), map[string]string{tc.key: tc.value}); !errors.Is(err, errInvalidMapping) {
			t.Fatalf("accepted forged or foreign alias mapping: %v", err)
		}
	}
	fresh := engineFor(t, 4, nil)
	lookups := 0
	fresh.SetResolver(func(key string) (string, error) {
		lookups++
		switch key {
		case alias:
			return shapeFixture, nil
		case fake:
			return "", nil
		default:
			t.Fatalf("queried an ordinary key %q", key)
			return "", nil
		}
	})
	fresh.SetDetector(func(texts []string) ([][]Detection, error) {
		if len(texts) != 1 || strings.Contains(texts[0], alias) || !strings.Contains(texts[0], fake) {
			t.Fatalf("wrong inputs concealed from inference: %q", texts)
		}
		return make([][]Detection, len(texts)), nil
	})
	in := alias + " " + fake + " " + shapeFixture
	_ = requestFor(t, fresh, "text", in, Policy{})
	fresh.SetDetector(nil)
	r := requestFor(t, fresh, "text", in, Policy{Secrets: true}) // KeepKeyForm is now off.
	if !bytes.Contains(r.Body, []byte(alias)) || bytes.Contains(r.Body, []byte(fake)) || bytes.Contains(r.Body, []byte(shapeFixture)) || lookups != 2 {
		t.Fatalf("unverified candidate escaped masking or history alias was re-masked: %s (%d lookups)", r.Body, lookups)
	}
	if fresh.unresolvedCount() != 0 {
		t.Fatal("input miss was reported as unresolved output")
	}
	out, w := reply(t, fresh, "application/json", fmt.Sprintf("%q", fake+alias))
	if out.Body.String() != fmt.Sprintf("%q", fake+shapeFixture) || lookups != 2 || w.Unresolved() != 1 {
		t.Fatalf("unexpected restored output: %s (%d lookups)", out.Body, lookups)
	}

	fresh = engineFor(t, 4, nil)
	fresh.SetResolver(func(string) (string, error) { return shapeFixture, nil })
	if _, err := fresh.MaskJSON([]byte(fmt.Sprintf("%q", fake)), "text", Policy{}); !errors.Is(err, errInvalidMapping) {
		t.Fatalf("untrusted resolver result was accepted: %v", err)
	}
}

func TestShapeBoundsUnverifiedLookups(t *testing.T) {
	e := engineFor(t, 8, nil)
	lookups := 0
	e.SetResolver(func(string) (string, error) { lookups++; return "", nil })
	var input strings.Builder
	for i := 0; i <= maxUnresolved; i++ {
		fmt.Fprintf(&input, "ghp_z0U%027d ", i) // A 30-byte body, recorded in base 62.
	}
	body, err := json.Marshal(input.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.MaskJSON(body, "text", Policy{}); !errors.Is(err, errMappings) || lookups != maxUnresolved {
		t.Fatalf("lookup budget was not enforced: %d lookups, %v", lookups, err)
	}
}

func TestShapeMixedStreamEverySplitAndDrain(t *testing.T) {
	e := engineFor(t, 6, nil)
	const other = "glpat-" + gitLabFixtureBody
	a, b := aliasFor(t, e, shapeFixture), aliasFor(t, e, other)
	const original = "private \"value\"\n雪"
	standard := placeholderFor(t, e, original)
	prefix := "prefix "
	const tail = " and sk-pro"
	text := prefix + a + b + standard + a + tail
	want := prefix + shapeFixture + other + original + shapeFixture + tail
	for split := 1; split < len(text); split++ {
		chunks := streamEvent(map[string]string{"delta": text[:split]}) + streamEvent(map[string]string{"delta": text[split:]})
		if split%2 == 0 {
			chunks += "data: [DONE]\r\n\r\n"
		}
		dst, _ := reply(t, e, "text/event-stream", chunks)
		if got := shapeDeltas(t, dst.Body.String()); got != want {
			t.Fatalf("split at %d: %q, want %q", split, got, want)
		}
	}
	// A shorter shaped key may fit inside the unresolved opening of an
	// ordinary token. The completed key is still restored during drain.
	dst, _ := reply(t, e, "text/event-stream", streamEvent(map[string]string{"delta": "__" + b}))
	if got := shapeDeltas(t, dst.Body.String()); got != "__"+other {
		t.Fatalf("drain lost nested complete alias: %q", got)
	}
}

func shapeDeltas(t *testing.T, stream string) string {
	t.Helper()
	var text strings.Builder
	for _, line := range strings.Split(stream, "\r\n") {
		payload, ok := strings.CutPrefix(line, "data: ")
		if !ok || payload == "[DONE]" {
			continue
		}
		var event struct{ Delta string }
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			t.Fatal(err)
		}
		_, _ = text.WriteString(event.Delta)
	}
	return text.String()
}

func TestShapeNestedStreamAndNoCascading(t *testing.T) {
	e := engineFor(t, 7, nil)
	masked := requestFor(t, e, "chat", map[string]string{
		"arguments": fmt.Sprintf(`{"nested":%q}`, fmt.Sprintf(`{"api_key":%q}`, shapeFixture)),
	}, Policy{Secrets: true, KeepKeyForm: true})
	var prepared struct{ Arguments string }
	if err := json.Unmarshal(masked.Body, &prepared); err != nil {
		t.Fatal(err)
	}
	var alias string
	for key := range e.Mappings() {
		alias = key
	}
	if !IsKeyAlias(alias) || !strings.Contains(prepared.Arguments, alias) {
		t.Fatal("nested argument did not receive shaped alias")
	}
	for split := 1; split < len(prepared.Arguments); split++ {
		delta := func(fragment string) string {
			return streamEvent(map[string]string{"type": "response.function_call_arguments.delta", "delta": fragment})
		}
		dst, _ := reply(t, e, "text/event-stream", delta(prepared.Arguments[:split])+delta(prepared.Arguments[split:]))
		var args struct{ Nested string }
		if err := json.Unmarshal([]byte(shapeDeltas(t, dst.Body.String())), &args); err != nil {
			t.Fatal(err)
		}
		checkArg := struct {
			Key string `json:"api_key"`
		}{}
		if err := json.Unmarshal([]byte(args.Nested), &checkArg); err != nil || checkArg.Key != shapeFixture {
			t.Fatalf("split at %d: %s (%v)", split, args.Nested, err)
		}
	}
	outer := e.keyAlias(alias)
	if err := e.importMapping(outer, alias); err != nil {
		t.Fatal(err)
	}
	out, _ := reply(t, e, "application/json", fmt.Sprintf("%q", outer+alias))
	if out.Body.String() != fmt.Sprintf("%q", alias+shapeFixture) {
		t.Fatal("restoration cascaded into an emitted original")
	}
}

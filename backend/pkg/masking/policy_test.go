package masking

import (
	"strings"
	"testing"
)

func TestWholeWordsRespectUnicodeAndNumericBoundaries(t *testing.T) {
	engine := engineFor(t, 83, nil)
	policy := Policy{Words: []string{"secret", "5"}, WordsWhole: true}
	result := requestFor(t, engine, "text", "secret secretive 秘密secret秘密 1.5 5.1 1,234.5", policy)
	if !strings.Contains(string(result.Body), "secretive") || !strings.Contains(string(result.Body), "1.5 5.1 1,234.5") {
		t.Fatalf("whole-word boundaries were not respected: %s", result.Body)
	}
	if strings.Contains(string(result.Body), "秘密secret秘密") {
		t.Fatalf("Latin term adjacent to CJK was not detected: %s", result.Body)
	}
}

func TestRejectedWordFragmentDoesNotSkipOverlappingWord(t *testing.T) {
	for _, tc := range []struct {
		word, text, prefix string
		fold               bool
	}{
		{"ab-ab", "xab-ab-ab", "xab-", false},
		{"ab-ab", "xaB-Ab-aB", "xaB-", true},
		{"k-k", "xK-K-k", "xK-", true},
	} {
		e := engineFor(t, 36, nil)
		p := Policy{Words: []string{tc.word}, WordsWhole: true, WordsAnyCase: tc.fold}
		result := requestFor(t, e, "text", tc.text, p)
		if len(result.Hits) != 1 || !strings.HasPrefix(string(result.Body), `"`+tc.prefix+marker) {
			t.Fatalf("missed the complete word after a fragment: %s", result.Body)
		}
		p.Actions = map[string]string{"word": "block"}
		if result := requestFor(t, engineFor(t, 36, nil), "text", tc.text, p); !result.Blocked {
			t.Fatal("an overlapping fragment bypassed Block")
		}
	}
}

func TestWholeWordsAndExceptionsOnMemoizedText(t *testing.T) {
	cache := NewRuleCache()
	const terms = "OPS ops.team OPS_id aOPS OPS\u0301 서울OPS 東京OPS名 x東京y"
	text := strings.Repeat(". ", ruleCacheMinBytes) + terms
	policy := Policy{Words: []string{"ops", "東京"}, WordsAnyCase: true, WordsWhole: true}
	for i := range 3 {
		e := engineFor(t, 67, nil)
		e.SetRuleCache(cache)
		result := requestFor(t, e, "text", text, policy)
		got := string(result.Body)
		if !strings.Contains(got, "OPS_id aOPS OPS\u0301 서울OPS") {
			t.Fatalf("pass %d changed a word fragment", i)
		}
		switch i {
		case 0:
			if len(result.Hits) != 1 || result.Hits[0].Count != 5 || strings.Contains(got, "東京") {
				t.Fatalf("expected five complete UTF-8 words, got %v", result.Hits)
			}
			policy.Exceptions = []Exception{{Kind: "word", Value: "oPs", AnyCase: true}}
		case 1:
			if len(result.Hits) != 1 || result.Hits[0].Count != 2 || !strings.Contains(got, "OPS ops.team") {
				t.Fatalf("memoized spans did not apply the current exception: %v", result.Hits)
			}
			policy.Allow = []string{"東京"}
		case 2:
			if len(result.Hits) != 0 || !strings.Contains(got, terms) {
				t.Fatalf("memoized spans did not apply the current allowlist: %v", result.Hits)
			}
		}
	}
}

func TestAllowAnyCaseAndScopedExceptions(t *testing.T) {
	engine := engineFor(t, 84, nil)
	policy := Policy{
		Secrets: true,
		Rules:   []Rule{{Kind: "ticket", Pattern: `(?i)TKT-[0-9]{3}`}},
		Allow:   []string{"TKT-123"}, AllowAnyCase: true,
		Exceptions: []Exception{{Kind: "ticket", Pattern: `TKT-456`, AnyCase: true}},
	}
	result := requestFor(t, engine, "text", "tkt-123 TKT-456 TKT-789", policy)
	out := string(result.Body)
	if !strings.Contains(out, "tkt-123 TKT-456") || strings.Contains(out, "TKT-789") {
		t.Fatalf("allow and exception scope was not applied: %s", out)
	}
	policy.Exceptions = []Exception{{Pattern: `prefix.*`}}
	result = requestFor(t, engine, "text", "prefix filler password=hunter2", policy)
	if !strings.Contains(string(result.Body), "prefix filler password=") || strings.Contains(string(result.Body), "hunter2") {
		t.Fatalf("exception suppressed an unrelated secret: %s", result.Body)
	}
}

func TestDisabledPolicyKindsAndCustomMaster(t *testing.T) {
	engine := engineFor(t, 85, nil)
	customOff := false
	policy := Policy{
		Personal: true,
		Kinds:    map[string]bool{"email": false, "word": true},
		Words:    []string{"private"},
		Rules:    []Rule{{Kind: "ticket", Prefix: "TKT-"}},
		Custom:   &customOff,
	}
	result := requestFor(t, engine, "text", "a@example.com private TKT-123", policy)
	if !strings.Contains(string(result.Body), "a@example.com private TKT-123") {
		t.Fatalf("disabled category or custom master was ignored: %s", result.Body)
	}
}

func TestPolicyKindReferences(t *testing.T) {
	customOff := false
	for _, test := range []struct {
		name   string
		policy Policy
		valid  bool
	}{
		{"unknown enabled kind", Policy{Kinds: map[string]bool{"emial": true}}, false},
		{"unknown disabled kind", Policy{Kinds: map[string]bool{"emial": false}}, false},
		{"unknown mask action", Policy{Actions: map[string]string{"emial": "mask"}}, false},
		{"unknown block action", Policy{Actions: map[string]string{"emial": "block"}}, false},
		{"unknown exception", Policy{Exceptions: []Exception{{Kind: "emial", Value: "sample"}}}, false},
		{"kind switches remain lowercase", Policy{Kinds: map[string]bool{"EMAIL": false}}, false},
		{"disabled and model-only builtins", Policy{
			Kinds:      map[string]bool{"wallet_key": false, "person": false},
			Actions:    map[string]string{"PERSON": "block"},
			Exceptions: []Exception{{Kind: "EMAIL", Value: "sample"}},
		}, true},
		{"disabled custom references", Policy{
			Custom:     &customOff,
			Rules:      []Rule{{Kind: "Ticket", Prefix: "TKT-"}},
			Kinds:      map[string]bool{"ticket": false},
			Actions:    map[string]string{"TICKET": "block"},
			Exceptions: []Exception{{Kind: "Ticket", Value: "TKT-123"}, {Value: "global"}},
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidatePolicy(test.policy); (err == nil) != test.valid {
				t.Fatalf("policy valid = %t, want %t: %v", err == nil, test.valid, err)
			}
		})
	}
}

func TestDeclaredCustomKindActionsAndExceptions(t *testing.T) {
	policy := Policy{
		Rules:      []Rule{{Kind: "Ticket", Prefix: "TKT-"}},
		Kinds:      map[string]bool{"ticket": true},
		Actions:    map[string]string{"TICKET": "block"},
		Exceptions: []Exception{{Kind: "Ticket", Value: "TKT-123"}},
	}
	e := engineFor(t, 94, nil)
	allowed := requestFor(t, e, "text", "TKT-123", policy)
	if allowed.Blocked || len(allowed.Hits) != 0 || string(allowed.Body) != `"TKT-123"` {
		t.Fatalf("declared custom exception was ignored: %+v", allowed.Hits)
	}
	blocked := requestFor(t, e, "text", "TKT-456", policy)
	if !blocked.Blocked || blocked.Body != nil || len(e.Mappings()) != 0 {
		t.Fatal("declared custom action did not block the request")
	}
}

func TestInvalidDisabledPolicyRuleStillFailsValidation(t *testing.T) {
	customOff := false
	if err := ValidatePolicy(Policy{Custom: &customOff, Rules: []Rule{{Kind: "ticket", Pattern: "("}}}); err == nil {
		t.Fatal("disabled malformed custom rule passed validation")
	}
}

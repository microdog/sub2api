package masking

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
)

func TestRuleCacheWarmRestorationMatchesCold(t *testing.T) {
	seed := engineFor(t, 42, nil)
	existing := placeholderFor(t, seed, "previously masked")
	text := strings.Repeat("雪 ", 70) + "hide this, keep this, TKT-321 " + existing
	policy := Policy{
		Words:   []string{"hide this", "keep this", DefaultPlaceholderTag},
		Allow:   []string{"keep this"},
		Rules:   []Rule{{Kind: "ticket", Pattern: `TKT-[0-9]{3}`}},
		Actions: map[string]string{"ticket": "warn"},
	}
	cache := NewRuleCache()
	preload := engineFor(t, 42, nil)
	preload.SetRuleCache(cache)
	requestFor(t, preload, "text", text, policy)

	body := map[string]any{"messages": []map[string]string{{"content": text}, {"content": text}}}
	cold := engineFor(t, 42, seed.Mappings())
	warm := engineFor(t, 42, seed.Mappings())
	warm.SetRuleCache(cache)
	want := requestFor(t, cold, "chat", body, policy)
	got := requestFor(t, warm, "chat", body, policy)
	wantHits := []Hit{{Kind: "ticket", Action: "warn", Count: 2}, {Kind: "word", Action: "mask", Count: 2}}
	if !reflect.DeepEqual(want, got) || !reflect.DeepEqual(got.Hits, wantHits) || !reflect.DeepEqual(cold.Mappings(), warm.Mappings()) {
		t.Fatalf("cold and warm rule application differed: cold hits %v, warm hits %v", want.Hits, got.Hits)
	}
	var masked struct{ Messages []map[string]string }
	if err := json.Unmarshal(got.Body, &masked); err != nil {
		t.Fatal(err)
	}
	for _, message := range masked.Messages {
		out := message["content"]
		if strings.Contains(out, "hide this") || !strings.Contains(out, "keep this, TKT-321 "+existing) {
			t.Fatal("warm masking changed an allowed, warn-only, or already protected value")
		}
		response, err := json.Marshal(map[string]string{"text": out})
		if err != nil {
			t.Fatal(err)
		}
		restored, _ := reply(t, warm, "application/json", string(response))
		var restoredBody map[string]string
		if err := json.Unmarshal(restored.Body.Bytes(), &restoredBody); err != nil || restoredBody["text"] != strings.ReplaceAll(text, existing, "previously masked") {
			t.Fatalf("warm response did not restore the original value: %v", err)
		}
	}
}

func newMemoTestRequest(t *testing.T, e *Engine, policy Policy, year int) *requestMasker {
	t.Helper()
	p, err := compilePolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	return &requestMasker{engine: e, policy: p, year: year, hits: make(map[Hit]int), added: make(map[string]string), growth: maxRequestBytes}
}

func TestRuleCacheReplaysUnderCurrentPolicyAndIsolatesScopes(t *testing.T) {
	text := strings.Repeat("filler ", 40) + "TKT-123 TKT-234"
	cache := NewRuleCache()
	policy := Policy{Rules: []Rule{{Kind: "ticket", Pattern: `TKT-[0-9]{3}`}}}
	scans := 0
	request := func(scope byte, policy Policy) (*requestMasker, string) {
		t.Helper()
		e := engineFor(t, scope, nil)
		e.SetRuleCache(cache)
		r := newMemoTestRequest(t, e, policy, 0)
		// Observe rule scanning without changing the candidate set.
		r.policy.detectors[0].check = func(string, int) bool {
			scans++
			return true
		}
		out, err := r.maskText(text, noRuleKind, "")
		if err != nil {
			t.Fatal(err)
		}
		return r, out
	}
	if _, out := request(1, policy); strings.Contains(out, "TKT-") || scans != 2 {
		t.Fatalf("cold request did not mask both matches; validator calls: %d", scans)
	}
	policy.Allow = []string{"TKT-123"}
	policy.Actions = map[string]string{"ticket": "warn"}
	if r, out := request(1, policy); out != text || scans != 2 || r.hits[Hit{Kind: "ticket", Action: "warn"}] != 1 {
		t.Fatalf("warm request did not apply the new allow/action without rescanning: %d, %v", scans, r.hits)
	}
	policy.Actions["ticket"] = "block"
	if r, _ := request(1, policy); !r.blocked || scans != 2 || len(r.added) != 0 {
		t.Fatalf("warm request did not block without allocating mappings or rescanning: %d", scans)
	}
	if r, _ := request(2, policy); !r.blocked || scans != 4 {
		t.Fatalf("second scope reused the first scope's scan or missed a block: %d", scans)
	}
	policy.Rules = []Rule{{Kind: "ticket", Pattern: `TKT-123`}}
	policy.Allow = nil
	policy.Actions = nil
	if r, out := request(1, policy); scans != 5 || r.hits[Hit{Kind: "ticket", Action: "mask"}] != 1 || strings.Contains(out, "TKT-123") || !strings.Contains(out, "TKT-234") {
		t.Fatalf("changed pattern reused stale matches: %d, %v", scans, r.hits)
	}
	policy.Rules[0].Kind = "case"
	if r, _ := request(1, policy); scans != 6 || r.hits[Hit{Kind: "case", Action: "mask"}] != 1 {
		t.Fatalf("changed kind reused stale policy: %d, %v", scans, r.hits)
	}
}

func TestRuleCacheNegativeHitsRespectCutoffExpiryAndDisabling(t *testing.T) {
	cache := NewRuleCache()
	e := engineFor(t, 7, nil)
	e.SetRuleCache(cache)
	policy := Policy{Rules: []Rule{{Kind: "test", Pattern: `NOPE`}}}
	scans := 0
	check := func(text string) {
		t.Helper()
		r := newMemoTestRequest(t, e, policy, 0)
		r.policy.detectors[0].check = func(string, int) bool {
			scans++
			return false
		}
		if out, err := r.maskText(text, noRuleKind, ""); err != nil || out != text || len(r.hits) != 0 {
			t.Fatalf("rejected candidate was not inert: %v, %v", err, r.hits)
		}
	}
	short := "NOPE" + strings.Repeat(" ", ruleCacheMinBytes-5)
	check(short)
	check(short)
	if scans != 2 {
		t.Fatalf("short fields unexpectedly shared a negative entry: %d", scans)
	}
	long := short + " "
	check(long)
	check(long)
	if scans != 3 {
		t.Fatalf("long negative result was not reused: %d", scans)
	}
	cache.entries = detectioncache.New[[]ruleMatch](ruleCacheMaxBytes, 0)
	check(long)
	check(long)
	if scans != 5 {
		t.Fatalf("expired negative result was reused: %d", scans)
	}
	e.SetRuleCache(nil)
	check(long)
	if scans != 6 {
		t.Fatalf("disabling the cache did not restore fresh rule scans: %d", scans)
	}
}

func TestRuleCacheEvictsWhenRetainedPayloadExhaustsBudget(t *testing.T) {
	cache := NewRuleCache()
	// Every half-full backing slice consumes its full capacity. Share an
	// immutable buffer to exercise eviction without allocating 16 MiB in the test.
	matches := make([]ruleMatch, maxMatches/2, maxMatches)
	cost := ruleCacheMatchBytes * maxMatches
	capacity := ruleCacheMaxBytes / cost
	for i := 0; i <= capacity; i++ {
		cache.put([32]byte{byte(i)}, matches)
	}
	if _, ok := cache.entries.Get([32]byte{}); ok {
		t.Fatal("retained slice capacity did not count against the byte budget")
	}
	if got, ok := cache.entries.Get([32]byte{byte(capacity)}); !ok || len(got) != len(matches) {
		t.Fatal("new match data was lost when evicting the oldest entry")
	}
}

func TestRuleCacheRespectsCalendarYearAndForcedFields(t *testing.T) {
	cache := NewRuleCache()
	e := engineFor(t, 19, nil)
	e.SetRuleCache(cache)
	padding := strings.Repeat("neutral ", 40)
	const id = "11010519491231002X"
	for _, year := range []int{1948, 1949, 1948} {
		r := newMemoTestRequest(t, e, Policy{Personal: true}, year)
		if out, err := r.maskText(padding+id, noRuleKind, ""); err != nil || strings.Contains(out, id) != (year < 1949) {
			t.Fatalf("calendar year %d used a stale CN ID result: %v", year, err)
		}
	}
	policy := Policy{Secrets: true, Actions: map[string]string{"password": "block", "named_secret": "warn"}}
	requestFor(t, e, "text", padding, policy) // Warm an ordinary field's negative result.
	for range 2 {
		blocked := requestFor(t, e, "chat", map[string]string{"db_password": padding}, policy)
		if !blocked.Blocked || blocked.Body != nil || !reflect.DeepEqual(blocked.Hits, []Hit{{Kind: "password", Action: "block", Count: 1}}) {
			t.Fatalf("forced password did not block after an ordinary field was cached: %v", blocked.Hits)
		}
		warned := requestFor(t, e, "chat", map[string]string{"api_key": padding}, policy)
		if warned.Blocked || !reflect.DeepEqual(warned.Hits, []Hit{{Kind: "named_secret", Action: "warn", Count: 1}}) {
			t.Fatalf("forced named secret lost its own action: %v", warned.Hits)
		}
		if plain := requestFor(t, e, "text", padding, policy); plain.Blocked || len(plain.Hits) != 0 {
			t.Fatalf("forced matches leaked to an ordinary field: %v", plain.Hits)
		}
	}
}

func TestRuleCacheWarmHitsStillConsumeRequestBudget(t *testing.T) {
	text := strings.Repeat("plain ", 50) + "TKT-123"
	policy := Policy{Rules: []Rule{{Kind: "ticket", Pattern: `TKT-[0-9]{3}`}}}
	e := engineFor(t, 6, nil)
	e.SetRuleCache(NewRuleCache())
	requestFor(t, e, "text", text, policy)

	r := newMemoTestRequest(t, e, policy, 0)
	r.scanBytes = maxScanBytes - 1
	if _, err := r.maskText(text, noRuleKind, ""); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("warm field bypassed the scan budget: %v", err)
	}
	e.SetDetector(func([]string) ([][]Detection, error) {
		t.Fatal("detection ran before request validation")
		return nil, nil
	})
	r = newMemoTestRequest(t, e, policy, 0)
	r.deferredMatches = maxMatches
	if _, err := r.maskText(text, noRuleKind, ""); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("warm field bypassed the deferred-match budget: %v", err)
	}
}

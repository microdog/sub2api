package masking

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLabelledValuesStayLocalToTheirField(t *testing.T) {
	const date = "1990-05-12"
	const seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	fields := map[string]string{"birthday": date, "other_date": date, "mnemonic": seed, "other_words": seed, "hostname": "worker-42.internal"}
	args, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"messages": []any{map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"function": map[string]string{"name": "run_task", "arguments": string(args)}}}}}}
	p := Policy{Secrets: true, Personal: true}
	original := requestFor(t, engineFor(t, 7, nil), "chat", body, p)
	if len(original.Hits) != 0 {
		t.Fatalf("new rules changed a legacy policy: %v", original.Hits)
	}
	p.Kinds = map[string]bool{"birthday": true, "seed_phrase": true, "hostname": true}
	cache := NewRuleCache()
	for range 2 {
		e := engineFor(t, 7, nil)
		e.SetRuleCache(cache)
		result := requestFor(t, e, "chat", body, p)
		var msg struct {
			Messages []struct {
				Calls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
			}
		}
		if err := json.Unmarshal(result.Body, &msg); err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		if err := json.Unmarshal([]byte(msg.Messages[0].Calls[0].Function.Arguments), &got); err != nil {
			t.Fatal(err)
		}
		if got["other_date"] != date || got["other_words"] != seed || !validPlaceholder(got["birthday"]) || !validPlaceholder(got["mnemonic"]) || !validPlaceholder(got["hostname"]) || len(result.Hits) != 3 {
			t.Fatalf("label leaked between fields or was lost: %v", result.Hits)
		}
	}
}

func TestAdditionalRulesRequireExplicitKindsAndEnabledGroups(t *testing.T) {
	input := "Contact ops@example.org on https://customer.internal/segment or visit /home/oliver/project"
	p := Policy{Personal: true, Kinds: map[string]bool{"email": false, "web_url": true, "home_user": true}}
	infrastructure := false
	p.Infrastructure = &infrastructure
	result := requestFor(t, engineFor(t, 1, nil), "text", input, p)
	if len(result.Hits) != 0 {
		t.Fatalf("group did not override child settings: %v", result.Hits)
	}
	infrastructure = true
	p.Personal = false
	e := engineFor(t, 1, nil)
	result = requestFor(t, e, "text", input, p)
	if len(result.Hits) != 2 || !strings.Contains(string(result.Body), "ops@example.org") || strings.Contains(string(result.Body), "customer.internal") || strings.Contains(string(result.Body), "oliver") {
		t.Fatalf("independent infrastructure selection failed: %v", result.Hits)
	}
}

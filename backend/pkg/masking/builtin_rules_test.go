package masking

import (
	"encoding/json"
	"strings"
	"testing"
)

func assertRuleRoundTrip(t *testing.T, e *Engine, result Result, input string, values ...string) {
	t.Helper()
	mappings := e.Mappings()
	if len(mappings) != len(values) {
		t.Fatalf("got %d mappings, want %d", len(mappings), len(values))
	}
	want := input
	for _, value := range values {
		var replacement string
		for placeholder, original := range mappings {
			if original == value {
				replacement = placeholder
				break
			}
		}
		if !IsPlaceholder(replacement) {
			t.Fatalf("full value was not mapped: %q", value)
		}
		want = strings.ReplaceAll(want, value, replacement)
	}
	var masked string
	if err := json.Unmarshal(result.Body, &masked); err != nil {
		t.Fatal(err)
	}
	if masked != want {
		t.Fatalf("masked text = %q, want %q", masked, want)
	}
	dst, _ := reply(t, e, "application/json", string(result.Body))
	var restored string
	if err := json.Unmarshal(dst.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	if restored != input {
		t.Fatalf("restored text = %q, want %q", restored, input)
	}
}

func TestBuiltinAssignmentEscapes(t *testing.T) {
	followingValue := "following-value"
	slash := string('\\')
	for _, labels := range []struct{ first, firstKind, second, secondKind string }{
		{"password", "password", "token", "named_secret"},
		{"token", "named_secret", "password", "password"},
	} {
		for _, quote := range []string{"\"", "'"} {
			for _, test := range []struct{ name, value string }{
				{"escaped quote", "prefix" + slash + quote + "suffix"},
				{"escaped trailing backslash", "path" + slash + slash},
				{"three backslashes before quote", "prefix" + strings.Repeat(slash, 3) + quote + "suffix"},
				{"other escapes", "prefix" + slash + "n" + slash + "t" + slash + "u1234" + slash + "q" + slash + "path"},
			} {
				for _, action := range []string{"mask", "warn", "block"} {
					t.Run(labels.first+"/"+quote+"/"+test.name+"/"+action, func(t *testing.T) {
						followingAction := action
						if action == "block" {
							followingAction = "warn"
						}
						input := labels.first + "=" + quote + test.value + quote + "; " + labels.second + "=" + quote + followingValue + quote
						e := engineFor(t, 91, nil)
						result := requestFor(t, e, "text", input, Policy{
							Secrets: true,
							Actions: map[string]string{labels.firstKind: action, labels.secondKind: followingAction},
						})
						if action == "block" {
							if !result.Blocked || result.Body != nil || len(e.Mappings()) != 0 {
								t.Fatal("blocked assignment retained a body or mappings")
							}
							return
						}
						if result.Blocked || len(result.Hits) != 2 {
							t.Fatalf("expected both assignment detections: %+v", result.Hits)
						}
						if action == "warn" {
							var unchanged string
							if err := json.Unmarshal(result.Body, &unchanged); err != nil {
								t.Fatal(err)
							}
							if unchanged != input || len(e.Mappings()) != 0 {
								t.Fatal("warning changed assignment text or created mappings")
							}
							return
						}
						assertRuleRoundTrip(t, e, result, input, test.value, followingValue)
					})
				}
			}
		}
	}
}

func TestBuiltinPaymentCardFormats(t *testing.T) {
	for _, groups := range [][]string{
		{"3782", "822463", "10005"},
		{"3714", "496353", "98431"},
		{"4111", "1111", "1111", "1111"},
		{"4222", "2222", "2222", "2"},
		{"4000", "0000", "0000", "0000", "006"},
	} {
		for _, separator := range []string{"", " ", "-"} {
			number := strings.Join(groups, separator)
			for _, action := range []string{"mask", "warn", "block"} {
				t.Run(number+"/"+action, func(t *testing.T) {
					input := "Card " + number + "."
					e := engineFor(t, 92, nil)
					result := requestFor(t, e, "text", input, Policy{
						Personal: true,
						Kinds:    map[string]bool{"phone": false},
						Actions:  map[string]string{"bank_card": action},
					})
					if action == "block" {
						if !result.Blocked || result.Body != nil || len(e.Mappings()) != 0 {
							t.Fatal("blocked card retained a body or mappings")
						}
						return
					}
					if len(result.Hits) != 1 || result.Hits[0].Kind != "bank_card" || result.Hits[0].Action != action {
						t.Fatalf("unexpected card detections: %+v", result.Hits)
					}
					if action == "warn" {
						var unchanged string
						if err := json.Unmarshal(result.Body, &unchanged); err != nil {
							t.Fatal(err)
						}
						if unchanged != input || len(e.Mappings()) != 0 {
							t.Fatal("warning changed card text or created mappings")
						}
						return
					}
					assertRuleRoundTrip(t, e, result, input, number)
				})
			}
		}
	}
}

func TestBuiltinPaymentCardRejectsInvalidCandidates(t *testing.T) {
	valid := strings.Join([]string{"3782", "822463", "10005"}, "")
	for _, input := range []string{
		strings.Join([]string{"3782", "822463", "10006"}, " "),
		strings.Join([]string{"3782", "822463", "10006"}, "-"),
		"9" + valid,
		valid + strings.Repeat("9", 5),
		"id_" + valid,
		valid + "_id",
	} {
		t.Run(input, func(t *testing.T) {
			e := engineFor(t, 93, nil)
			result := requestFor(t, e, "text", input, Policy{Personal: true, Kinds: map[string]bool{"phone": false}})
			var unchanged string
			if err := json.Unmarshal(result.Body, &unchanged); err != nil {
				t.Fatal(err)
			}
			if unchanged != input || len(result.Hits) != 0 || len(e.Mappings()) != 0 {
				t.Fatalf("invalid card candidate was detected: %+v", result.Hits)
			}
		})
	}
}

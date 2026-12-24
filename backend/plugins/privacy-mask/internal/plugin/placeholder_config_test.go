package plugin

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
)

func TestLegacyConfigRetainsPlaceholderDefaultsAndCanonicalJSON(t *testing.T) {
	// A host rejects saved policies that require a rewrite on activation.
	// Use the bytes from a pre-category installation, not today's struct.
	raw := []byte(`{"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","policy":{"secrets":true,"personal":false,"words":null,"words_any_case":false,"rules":null,"allow":null,"actions":null},"mapping_ttl_seconds":86400}`)
	parsed, err := parseConfig(raw, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(parsed.config)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canonical, raw) {
		t.Fatalf("legacy normalized config changed:\n got %s\nwant %s", canonical, raw)
	}
	if parsed.config.placeholderTag() != masking.DefaultPlaceholderTag || !strings.Contains(parsed.note, "__"+masking.DefaultPlaceholderTag+"_") {
		t.Fatal("legacy config did not use the enabled default note and tag")
	}
	if parsed.config.InjectPlaceholderNote != nil || parsed.config.PlaceholderNote != nil || parsed.config.PlaceholderTag != "" {
		t.Fatal("default-only settings were serialized into legacy configuration")
	}
}

func TestDefaultNoteUsesTagWithoutRepeatingRealTokens(t *testing.T) {
	server := New()
	server.host = newMemoryHost()
	server.config.Store(fixtureConfig(t, `{"placeholder_tag":"TEAM-PII","policy":{"personal":true}}`))
	stream := processText(t, server, "customer@example.org")
	var input struct {
		Messages []struct{ Role, Content string }
	}
	if err := json.Unmarshal(stream.prepared.Bytes(), &input); err != nil {
		t.Fatal(err)
	}
	if len(input.Messages) != 2 || input.Messages[0].Role != "system" {
		t.Fatal("expected a system note before the masked user message")
	}
	note, token := input.Messages[0].Content, input.Messages[1].Content
	if !strings.HasPrefix(note, "<placeholder_instructions>\n") || !strings.HasSuffix(note, "\n</placeholder_instructions>") {
		t.Fatal("the default note must be enclosed in a placeholder_instructions block")
	}
	if !strings.HasPrefix(token, "__TEAM-PII_") || !strings.Contains(note, "__TEAM-PII_") || strings.Contains(note, token) {
		t.Fatal("the example should use the configured tag, not the user's actual token")
	}
}

func TestPlaceholderSettingsValidation(t *testing.T) {
	base := `"mapping_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mapping_ttl_seconds":86400,"policy":{"secrets":true}`
	for _, extra := range []string{
		`,"placeholder_tag":"bad tag"`,
		`,"placeholder_tag":"` + strings.Repeat("A", 33) + `"`,
		`,"inject_placeholder_note":true,"placeholder_note":"   "`,
		`,"placeholder_note":"` + strings.Repeat("x", 4097) + `"`,
	} {
		_, err := parseConfig([]byte("{"+base+extra+"}"), nil, false)
		if err == nil {
			t.Fatalf("invalid settings accepted: %q", extra)
		}
	}
	disabled := []byte("{" + base + `,"inject_placeholder_note":false,"placeholder_note":""` + "}")
	if _, err := parseConfig(disabled, nil, false); err != nil {
		t.Fatalf("disabled empty note rejected: %v", err)
	}
}

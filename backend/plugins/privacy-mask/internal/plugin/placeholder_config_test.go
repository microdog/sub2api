package plugin

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
)

func TestLegacyConfigRetainsPlaceholderDefaultsAndCanonicalJSON(t *testing.T) {
	config := Config{
		MappingKey:        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
		Policy:            masking.Policy{Secrets: true},
		MappingTTLSeconds: defaultTTL,
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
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
	if parsed.config.placeholderTag() != masking.DefaultPlaceholderTag || parsed.config.placeholderNote() != defaultPlaceholderNote {
		t.Fatal("legacy config did not use the enabled default note and tag")
	}
	if parsed.config.InjectPlaceholderNote != nil || parsed.config.PlaceholderNote != nil || parsed.config.PlaceholderTag != "" {
		t.Fatal("default-only settings were serialized into legacy configuration")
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

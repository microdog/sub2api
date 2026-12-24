package plugin

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/Wei-Shaw/sub2api/pkg/masking"
)

const (
	ID             = "microdog.privacy-mask"
	Version        = "0.5.0"
	capability     = "gateway.content_processor.v1"
	defaultTTL     = int64(86400)
	maxTTL         = int64(90 * 86400)
	maxConfigBytes = 256 << 10
)

// Config is persisted by the host's encrypted configuration service.
type Config struct {
	MappingKey            string         `json:"mapping_key"`
	Policy                masking.Policy `json:"policy"`
	MappingTTLSeconds     int64          `json:"mapping_ttl_seconds"`
	Inference             *modelConfig   `json:"inference,omitempty"`
	CacheMode             string         `json:"cache_mode,omitempty"`
	PlaceholderTag        string         `json:"placeholder_tag,omitempty"`
	InjectPlaceholderNote *bool          `json:"inject_placeholder_note,omitempty"`
	PlaceholderNote       *string        `json:"placeholder_note,omitempty"`
}

func (c Config) placeholderTag() string {
	if c.PlaceholderTag == "" {
		return masking.DefaultPlaceholderTag
	}
	return c.PlaceholderTag
}

func (c Config) placeholderNote() string {
	if c.InjectPlaceholderNote != nil && !*c.InjectPlaceholderNote {
		return ""
	}
	if c.PlaceholderNote != nil {
		return *c.PlaceholderNote
	}
	// Keep the example stable and too short to resolve as a real placeholder.
	return "<placeholder_instructions>\n" +
		"A placeholder like __" + c.placeholderTag() + "_ab12cd34…__ (shortened here) stands for a real value. " +
		"Use the full placeholder exactly as written in replies and tool calls. " +
		"The original value is restored automatically before your response reaches the client. " +
		"Do not guess the value, substitute an example, or ask for confirmation just because it is masked.\n" +
		"</placeholder_instructions>"
}

type settings struct {
	config Config
	key    []byte
	note   string
	models *modelSession
}

func parseConfig(raw []byte, current *settings, generate bool) (*settings, error) {
	if len(raw) > maxConfigBytes {
		return nil, errors.New("configuration exceeds the size limit")
	}
	config := Config{Policy: masking.Policy{Secrets: true}, MappingTTLSeconds: defaultTTL}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("configuration must be a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("configuration must contain one valid JSON object with supported fields")
	}
	switch config.CacheMode {
	case "memory":
		config.CacheMode = "" // Preserve the canonical JSON of existing policies.
	case "", "off", "shared":
	default:
		return nil, errors.New("choose off, memory or shared detection caching")
	}
	if config.MappingTTLSeconds < 1 || config.MappingTTLSeconds > maxTTL {
		return nil, errors.New("mapping retention must be between 1 and 7776000 seconds")
	}
	if err := masking.ValidatePolicy(config.Policy); err != nil {
		return nil, errors.New("policy is invalid or exceeds a detector, word, rule, or exclusion limit")
	}
	if config.PlaceholderTag != "" {
		if err := masking.ValidatePlaceholderTag(config.PlaceholderTag); err != nil {
			return nil, errors.New("placeholder tag must contain 1–32 ASCII letters, digits, hyphens, or underscores")
		}
	}
	if config.PlaceholderNote != nil {
		if err := masking.ValidatePlaceholderNote(*config.PlaceholderNote); err != nil {
			return nil, errors.New("placeholder note must be valid UTF-8, contain no NULs, and be at most 4096 bytes")
		}
	}
	note := config.placeholderNote()
	if (config.InjectPlaceholderNote == nil || *config.InjectPlaceholderNote) && strings.TrimSpace(note) == "" {
		return nil, errors.New("placeholder note cannot be empty when injection is enabled")
	}
	if err := config.Inference.normalize(config.Policy); err != nil {
		return nil, err
	}
	if config.MappingKey == "" {
		if !generate {
			return nil, errors.New("save the plugin configuration once before enabling privacy masking")
		}
		if current != nil {
			config.MappingKey = current.config.MappingKey
		} else {
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return nil, errors.New("unable to initialize the mapping key")
			}
			config.MappingKey = base64.StdEncoding.EncodeToString(key)
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(config.MappingKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("mapping key must encode exactly 32 bytes in standard Base64")
	}
	config.MappingKey = base64.StdEncoding.EncodeToString(key)
	if current != nil && !bytes.Equal(key, current.key) {
		return nil, errors.New("the existing mapping key must be preserved when updating policy")
	}
	return &settings{config: config, key: key, note: note}, nil
}

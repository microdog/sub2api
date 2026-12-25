package masking

import (
	"slices"
	"strings"
)

// Category describes a detector in the signed settings UI. Enabled is its
// default within an enabled group. Model names identify sources, not switches.
type Category struct {
	Kind    string   `json:"kind"`
	Group   string   `json:"group"`
	Label   string   `json:"label"`
	Enabled bool     `json:"enabled"`
	Rule    bool     `json:"rule"`
	Models  []string `json:"models"`
}

// Exception exempts a complete detected value, not any text around it.
// An empty Kind applies to all detectors. Only one of Value and Pattern is set.
type Exception struct {
	Kind    string `json:"kind,omitempty"`
	Value   string `json:"value,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	AnyCase bool   `json:"any_case,omitempty"`
}

type ruleScanner func(text string, year int, emit func(start, end int) error) error

var (
	guardOnly       = []string{"astrlink-guard"}
	bothModels      = []string{"astrlink-guard", "privacy-filter"}
	categoryCatalog = []Category{
		{"api_key", "secrets", "API keys", true, true, nil},
		{"private_key", "secrets", "Private keys", true, true, nil},
		{"jwt", "secrets", "JSON Web Tokens", true, true, nil},
		{"password", "secrets", "Passwords", true, true, nil},
		{"named_secret", "secrets", "Tokens and named credentials", true, true, bothModels},
		{"wallet_key", "secrets", "Wallet private keys", false, true, nil},
		{"seed_phrase", "secrets", "Wallet recovery phrases", false, true, nil},
		{"person", "personal", "Personal names", true, false, bothModels},
		{"email", "personal", "Email addresses", true, true, bothModels},
		{"phone", "personal", "Phone numbers", true, true, bothModels},
		{"address", "personal", "Postal addresses", true, false, bothModels},
		{"ssn", "personal", "US Social Security numbers", true, true, nil},
		{"cn_id", "personal", "Chinese identity numbers", true, true, nil},
		{"passport", "personal", "Passport numbers", false, true, nil},
		{"uscc", "personal", "Chinese unified social credit codes", false, true, nil},
		{"date", "personal", "Dates", true, false, bothModels},
		{"birthday", "personal", "Labeled birthdays", false, true, nil},
		{"account", "personal", "Account numbers", true, false, bothModels},
		{"bank_card", "personal", "Payment cards", true, true, guardOnly},
		{"iban", "personal", "International bank accounts (IBAN)", false, true, nil},
		{"home_user", "infrastructure", "Usernames in home paths", false, true, nil},
		{"username", "infrastructure", "Usernames", false, true, nil},
		{"hostname", "infrastructure", "Hostnames", false, true, nil},
		{"ip_address", "infrastructure", "IP addresses (model)", true, false, guardOnly},
		{"public_ip", "infrastructure", "Public IP addresses", false, true, nil},
		{"private_ip", "infrastructure", "Private and local IP addresses", false, true, nil},
		{"mac", "infrastructure", "MAC addresses", false, true, nil},
		{"serial", "infrastructure", "Device serial numbers", false, true, nil},
		{"bucket", "infrastructure", "Cloud storage buckets", false, true, nil},
		{"url", "infrastructure", "URLs (model)", true, false, bothModels},
		{"web_url", "infrastructure", "Web URLs", false, true, nil},
		{"word", "custom", "Protected words", true, true, nil},
	}
	categoryByKind = func() map[string]Category {
		byKind := make(map[string]Category, len(categoryCatalog))
		for _, category := range categoryCatalog {
			byKind[category.Kind] = category
		}
		return byKind
	}()
)

// Categories returns the ordered built-in kinds and their detection sources.
func Categories() []Category {
	out := slices.Clone(categoryCatalog)
	for i := range out {
		out[i].Models = slices.Clone(out[i].Models)
	}
	return out
}

func (p Policy) infrastructureEnabled() bool {
	if p.Infrastructure != nil {
		return *p.Infrastructure
	}
	return p.Personal
}

// Enabled applies the group master switch before a per-kind selection. The
// two original network model labels used to follow Personal, including for
// previously saved policies that have no infrastructure setting at all.
func (p Policy) Enabled(kind string) bool {
	category, known := categoryByKind[kind]
	switch category.Group {
	case "secrets":
		if !p.Secrets {
			return false
		}
	case "personal":
		if !p.Personal {
			return false
		}
	case "infrastructure":
		if !p.infrastructureEnabled() {
			return false
		}
	default:
		if p.Custom != nil && !*p.Custom {
			return false
		}
	}
	if enabled, ok := p.Kinds[kind]; ok {
		return enabled
	}
	return !known || category.Enabled
}

// A field label may supply a cue missing from the string itself. Check these
// spans locally, outside the memo for the same text under unrelated labels.
func (p *compiledPolicy) labelKind(label string) string {
	if len(p.Kinds) == 0 || len(label) > 128 {
		return ""
	}
	kind := extraLabelKind(label)
	if kind == "" {
		kind = walletLabelKind(label)
	}
	if kind != "" && p.Enabled(kind) {
		return kind
	}
	return ""
}

func (r *requestMasker) scanLabelled(label, text string, add func(int, int, ruleKind) error) error {
	kind := r.policy.labelKind(label)
	for i, detector := range r.policy.detectors {
		if detector.kind != kind || detector.scan == nil {
			continue
		}
		emit := func(start, end int) error { return add(start, end, firstDetectorRule+ruleKind(i)) }
		if kind == "wallet_key" || kind == "seed_phrase" {
			return walletScanLabelled(kind, label, text, emit)
		}
		return extraScanLabelled(kind, label, text, r.year, emit)
	}
	return nil
}

func (p Policy) knownKind(kind string) bool {
	if _, ok := categoryByKind[kind]; ok {
		return true
	}
	for _, rule := range p.Rules {
		if strings.ToLower(rule.Kind) == kind {
			return true
		}
	}
	return false
}

func (p Policy) validateCategories() error {
	if len(p.Kinds) > len(categoryCatalog)+maxRules {
		return errPolicy
	}
	for kind := range p.Kinds {
		if !kindPattern.MatchString(kind) || !p.knownKind(kind) {
			return errPolicy
		}
	}
	for kind, score := range p.Thresholds {
		if len(categoryByKind[kind].Models) == 0 || !(score > 0 && score <= 1) {
			return errPolicy
		}
	}
	return nil
}

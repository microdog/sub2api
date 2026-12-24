package masking

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Policy selects heuristic rule families and custom detectors. Allow excludes
// exact field or matched values. Actions are keyed by detector kind and may
// be mask (default), warn (unchanged), or block (reject the entire request).
// Built-in kinds are api_key, private_key, jwt, password, named_secret,
// email, phone, ssn, cn_id, bank_card, and word. Models may also supply
// person, address, date, account, ip_address and url.
type Policy struct {
	Secrets      bool              `json:"secrets"`
	Personal     bool              `json:"personal"`
	Words        []string          `json:"words"`
	WordsAnyCase bool              `json:"words_any_case"`
	Rules        []Rule            `json:"rules"`
	Allow        []string          `json:"allow"`
	Actions      map[string]string `json:"actions"`
}

// Rule supplies exactly one RE2 pattern or literal prefix. A prefix rule
// matches the literal prefix and the value immediately following it.
type Rule struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Prefix  string `json:"prefix"`
}

const (
	maxRules          = 64
	maxWords          = 256
	maxMatches        = 16384
	maxDeferredFields = 16384
	maxScanBytes      = 256 << 20
)

var (
	errPolicy      = errors.New("masking: invalid or oversized policy")
	kindPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	nameSeparators = strings.NewReplacer("_", "", "-", "", ".", "")
	assignmentRE   = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])["']?([a-z][a-z0-9_.-]{0,100})["']?\s*[:=]\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|((?:bearer\s+|basic\s+)?[^\s,"';}&\]]+))`)
	urlPasswordRE  = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/?#"'<>]*:([^\s/?#"'<>]+)@`)
)

type detector struct {
	kind    string
	re      *regexp.Regexp
	literal string
	prefix  bool
	check   func(string, int) bool
}

// Selected patterns adapted from Magpie (internal/redact/redact.go).
// Copyright (c) 2026 yetone. See LICENSE.magpie for the MIT notice.
var secrets = []detector{
	{kind: "private_key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)},
	{kind: "api_key", re: regexp.MustCompile(`\b(?:sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[abposr]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})`)},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*`), check: validJWT},
}

var personal = []detector{
	{kind: "email", re: regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]{1,64}@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)*\.[A-Z]{2,63}\b`)},
	{kind: "ssn", re: regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`), check: validSSN},
	{kind: "cn_id", re: regexp.MustCompile(`\b[1-9][0-9]{16}[0-9Xx]\b`), check: validCNID},
	{kind: "bank_card", re: regexp.MustCompile(`\b[3-6][0-9]{3}(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,3})?\b`), check: luhn},
	{kind: "phone", re: regexp.MustCompile(`(?:\+1[ .-]?)?(?:\([2-9][0-9]{2}\)|\b[2-9][0-9]{2})[ .-]?[2-9][0-9]{2}[ .-]?[0-9]{4}\b|(?:\+?86[ -]?)?\b1[3-9][0-9]{9}\b|\+[1-9][0-9]{0,2}(?:[ .-]?[0-9]{1,4}){2,4}\b`), check: validPhone},
}

type compiledPolicy struct {
	Policy
	allow     map[string]struct{}
	actions   map[string]string
	detectors []detector
}

// ValidatePolicy checks action names, custom rule syntax, and resource limits.
func ValidatePolicy(policy Policy) error { _, err := compilePolicy(policy); return err }

func compilePolicy(p Policy) (compiledPolicy, error) {
	var c compiledPolicy
	if len(p.Words) > maxWords || len(p.Rules) > maxRules || len(p.Actions) > maxRules+17 || len(p.Allow) > maxWords {
		return c, errPolicy
	}
	c.Policy = p
	if p.Secrets {
		c.detectors = append(c.detectors, secrets...)
	}
	if p.Personal {
		c.detectors = append(c.detectors, personal...)
	}
	for _, word := range p.Words {
		if !validPolicyText(word, 256) {
			return c, errPolicy
		}
		d := detector{kind: "word", literal: word}
		if p.WordsAnyCase {
			d.re = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(word))
		}
		c.detectors = append(c.detectors, d)
	}
	for _, rule := range p.Rules {
		kind := strings.ToLower(rule.Kind)
		if !kindPattern.MatchString(kind) || (rule.Prefix == "") == (rule.Pattern == "") {
			return c, errPolicy
		}
		d := detector{kind: kind, literal: rule.Prefix, prefix: rule.Prefix != ""}
		if d.prefix {
			if !validPolicyText(rule.Prefix, 256) {
				return c, errPolicy
			}
		} else {
			if !validPolicyText(rule.Pattern, 256) {
				return c, errPolicy
			}
			parsed, err := syntax.Parse(rule.Pattern, syntax.Perl)
			if err != nil || patternWidth(parsed, 1) > 512 {
				return c, errPolicy
			}
			d.re, err = regexp.Compile(rule.Pattern)
			if err != nil || d.re.MatchString("") {
				return c, errPolicy
			}
		}
		c.detectors = append(c.detectors, d)
	}
	c.allow = make(map[string]struct{}, len(p.Allow))
	for _, value := range p.Allow {
		if !validPolicyText(value, 4096) {
			return c, errPolicy
		}
		c.allow[value] = struct{}{}
	}
	c.actions = make(map[string]string, len(p.Actions))
	for kind, action := range p.Actions {
		kind = strings.ToLower(kind)
		if !kindPattern.MatchString(kind) || (action != "mask" && action != "warn" && action != "block") {
			return c, errPolicy
		}
		if prev, ok := c.actions[kind]; ok && prev != action {
			return c, errPolicy
		}
		c.actions[kind] = action
	}
	return c, nil
}

func validPolicyText(value string, maxBytes int) bool {
	return len(value) > 0 && len(value) <= maxBytes && utf8.ValidString(value)
}

// Bound the work of expanding nested counted repetitions before the regexp
// compiler sees them. RE2 already bounds match complexity by program size.
func patternWidth(re *syntax.Regexp, multiplier int) int {
	if re.Op == syntax.OpRepeat {
		multiplier *= max(re.Min, re.Max, 1)
	}
	if multiplier > 512 {
		return multiplier
	}
	width := multiplier * max(1, len(re.Rune))
	for _, child := range re.Sub {
		width += patternWidth(child, multiplier)
		if width > 512 {
			break
		}
	}
	return width
}

// Rule kinds index the request's compiled detectors or identify a named
// secret. Cache entries never retain strings, including custom kind names.
type ruleKind uint16

const (
	noRuleKind ruleKind = iota
	passwordRule
	privateKeyRule
	namedSecretRule
	firstDetectorRule
)

func (p *compiledPolicy) kindName(kind ruleKind) string {
	switch kind {
	case passwordRule:
		return "password"
	case privateKeyRule:
		return "private_key"
	case namedSecretRule:
		return "named_secret"
	default:
		return p.detectors[kind-firstDetectorRule].kind
	}
}

func namedKind(key string) ruleKind {
	key = nameSeparators.Replace(strings.ToLower(key))
	switch {
	case strings.HasSuffix(key, "password"), strings.HasSuffix(key, "passwd"), strings.HasSuffix(key, "passphrase"):
		return passwordRule
	case strings.HasSuffix(key, "privatekey"):
		return privateKeyRule
	case strings.HasSuffix(key, "secret"), strings.HasSuffix(key, "apikey"), strings.HasSuffix(key, "accesstoken"), strings.HasSuffix(key, "refreshtoken"), strings.HasSuffix(key, "authtoken"), strings.HasSuffix(key, "clienttoken"), strings.HasSuffix(key, "bottoken"):
		return namedSecretRule
	case key == "token", key == "authorization", key == "credential", key == "credentials", key == "awssecretaccesskey":
		return namedSecretRule
	}
	return noRuleKind
}

type span struct {
	start, end   int
	kind, action string
}

func (r *requestMasker) maskText(text string, forcedKind ruleKind) (string, error) {
	if text == "" {
		return text, nil
	}
	if _, ok := r.policy.allow[text]; ok {
		return text, nil
	}
	cost := len(text) * (len(r.policy.detectors) + 2)
	if cost > maxScanBytes-r.scanBytes {
		return "", errBodyTooLarge
	}
	r.scanBytes += cost
	var candidates []span
	var placeholders [][]int
	if strings.Contains(text, "__") {
		placeholders = placeholderRE.FindAllStringIndex(text, maxMatches+1)
		if len(placeholders) > maxMatches {
			return "", errBodyTooLarge
		}
	}
	add := func(start, end int, rule ruleKind) error {
		if end <= start {
			return nil
		}
		if _, ok := r.policy.allow[text[start:end]]; ok {
			return nil
		}
		if len(placeholders) != 0 {
			i := sort.Search(len(placeholders), func(i int) bool { return placeholders[i][1] > start })
			if i < len(placeholders) && placeholders[i][0] <= start && placeholders[i][1] >= end {
				return nil
			}
		}
		if len(candidates) == maxMatches {
			return errBodyTooLarge
		}
		kind := r.policy.kindName(rule)
		action := r.policy.actions[kind]
		if action == "" {
			action = "mask"
		}
		candidates = append(candidates, span{start, end, kind, action})
		return nil
	}
	if forcedKind != noRuleKind {
		if err := add(0, len(text), forcedKind); err != nil {
			return "", err
		}
	}
	if err := r.memoizedRules(text, forcedKind, add); err != nil {
		return "", err
	}
	if r.engine.detect != nil {
		// Unlike rules-only processing, candidates for every field stay live
		// until the whole request has passed validation and inference.
		if len(r.fields) == maxDeferredFields || len(candidates) > maxMatches-r.deferredMatches {
			return "", errBodyTooLarge
		}
		r.deferredMatches += len(candidates)
		for _, candidate := range candidates {
			if candidate.action == "block" {
				r.blocked = true
			}
		}
		r.fields = append(r.fields, &modelText{original: text, candidates: candidates, placeholders: placeholders})
		return text, nil
	}
	return r.applyText(text, candidates, nil)
}

func (r *requestMasker) scanRules(text string, add func(int, int, ruleKind) error) error {
	for i, d := range r.policy.detectors {
		kind := firstDetectorRule + ruleKind(i)
		if d.re != nil {
			spans := d.re.FindAllStringIndex(text, maxMatches+1)
			if len(spans) > maxMatches {
				return errBodyTooLarge
			}
			for _, s := range spans {
				if d.check != nil && !d.check(text[s[0]:s[1]], r.year) {
					continue
				}
				if (d.kind == "bank_card" || d.kind == "phone") && splitsDigitRun(text, s[0], s[1]) {
					continue
				}
				if err := add(s[0], s[1], kind); err != nil {
					return err
				}
			}
			continue
		}
		for position := 0; position < len(text); {
			i := strings.Index(text[position:], d.literal)
			if i < 0 {
				break
			}
			start := position + i
			end := start + len(d.literal)
			if d.prefix {
				for end < len(text) && !strings.ContainsRune(" \t\r\n\"'`,;}]&", rune(text[end])) {
					end++
				}
				if end == start+len(d.literal) {
					position = end
					continue
				}
			}
			if err := add(start, end, kind); err != nil {
				return err
			}
			position = end
		}
	}
	if r.policy.Secrets {
		matches := assignmentRE.FindAllStringSubmatchIndex(text, maxMatches+1)
		if len(matches) > maxMatches {
			return errBodyTooLarge
		}
		for _, m := range matches {
			kind := namedKind(text[m[2]:m[3]])
			if kind == noRuleKind {
				continue
			}
			for i := 4; i < len(m); i += 2 {
				if m[i] >= 0 {
					if err := add(m[i], m[i+1], kind); err != nil {
						return err
					}
					break
				}
			}
		}
		matches = urlPasswordRE.FindAllStringSubmatchIndex(text, maxMatches+1)
		if len(matches) > maxMatches {
			return errBodyTooLarge
		}
		for _, m := range matches {
			if err := add(m[2], m[3], passwordRule); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *requestMasker) applyText(text string, candidates []span, placeholders [][]int) (string, error) {
	if len(candidates) == 0 {
		return text, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.end != b.end {
			return a.end < b.end
		}
		return a.kind < b.kind
	})
	masks := candidates[:0]
	var previous span
	for i, s := range candidates {
		duplicate := i != 0 && s == previous
		previous = s
		if duplicate {
			continue
		}
		r.hits[Hit{Kind: s.kind, Action: s.action}]++
		if s.action == "block" {
			r.blocked = true
		}
		if s.action == "mask" {
			masks = append(masks, s)
		}
	}
	if r.blocked || len(masks) == 0 {
		return text, nil
	}
	var b strings.Builder
	cursor := 0
	for i := 0; i < len(masks); {
		start, end := masks[i].start, masks[i].end
		i++
		for i < len(masks) && masks[i].start < end {
			end = max(end, masks[i].end)
			i++
		}
		// Existing placeholders are opaque even when a detection crosses one.
		for len(placeholders) != 0 && placeholders[0][1] <= start {
			placeholders = placeholders[1:]
		}
		for len(placeholders) != 0 && placeholders[0][0] < end {
			protected := placeholders[0]
			if start < protected[0] {
				if err := r.writeMask(&b, text, cursor, start, protected[0]); err != nil {
					return "", err
				}
				cursor = protected[0]
			}
			start = max(start, protected[1])
			if protected[1] > end {
				break
			}
			placeholders = placeholders[1:]
		}
		if start < end {
			if err := r.writeMask(&b, text, cursor, start, end); err != nil {
				return "", err
			}
			cursor = end
		}
	}
	_, _ = b.WriteString(text[cursor:])
	return b.String(), nil
}

func (r *requestMasker) writeMask(b *strings.Builder, text string, cursor, start, end int) error {
	placeholder, err := r.placeholder(text[start:end])
	if err != nil {
		return err
	}
	r.growth -= max(0, len(placeholder)-(end-start))
	if r.growth < 0 {
		return errBodyTooLarge
	}
	_, _ = b.WriteString(text[cursor:start])
	_, _ = b.WriteString(placeholder)
	return nil
}

func validJWT(token string, _ int) bool {
	header, rest, _ := strings.Cut(token, ".")
	payload, signature, _ := strings.Cut(rest, ".")
	if len(header) > 4096 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return false
	}
	var claims struct {
		Alg string `json:"alg"`
	}
	return payload != "" && json.Unmarshal(decoded, &claims) == nil && claims.Alg != "" && (signature != "" || claims.Alg == "none")
}

func validSSN(s string, _ int) bool {
	return s[:3] != "000" && s[:3] != "666" && s[0] != '9' && s[4:6] != "00" && s[7:] != "0000"
}

func validCNID(s string, year int) bool {
	birth, err := time.Parse("20060102", s[6:14])
	if err != nil || birth.Year() < 1900 || birth.Year() > year {
		return false
	}
	weights := [...]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i, w := range weights {
		sum += int(s[i]-'0') * w
	}
	return s[17]&^32 == "10X98765432"[sum%11]&^32
}

func luhn(s string, _ int) bool {
	sum, n := 0, 0
	for i := len(s) - 1; i >= 0; i-- {
		if !digit(s[i]) {
			continue
		}
		d := int(s[i] - '0')
		if n%2 != 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && n <= 19 && sum%10 == 0
}

func validPhone(s string, _ int) bool {
	n := 0
	for i := range len(s) {
		if digit(s[i]) {
			n++
		}
	}
	return n >= 10 && n <= 15
}

func digit(b byte) bool { return b >= '0' && b <= '9' }

func splitsDigitRun(s string, start, end int) bool {
	for start > 0 && (s[start-1] == ' ' || s[start-1] == '-') {
		start--
	}
	for end < len(s) && (s[end] == ' ' || s[end] == '-') {
		end++
	}
	return start > 0 && digit(s[start-1]) || end < len(s) && digit(s[end])
}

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
	"unicode"
	"unicode/utf8"
)

// Policy selects heuristic rule families and custom detectors. Allow excludes
// exact field or matched values. Actions are keyed by detector kind and may
// be mask (default), warn (unchanged), or block (reject the entire request).
// Categories lists built-in kinds, sources and defaults. Infrastructure
// inherits Personal when unset; Custom is enabled unless explicitly disabled.
type Policy struct {
	Secrets        bool               `json:"secrets"`
	Personal       bool               `json:"personal"`
	Words          []string           `json:"words"`
	WordsAnyCase   bool               `json:"words_any_case"`
	Rules          []Rule             `json:"rules"`
	Allow          []string           `json:"allow"`
	Actions        map[string]string  `json:"actions"`
	Infrastructure *bool              `json:"infrastructure,omitempty"`
	Custom         *bool              `json:"custom,omitempty"`
	Kinds          map[string]bool    `json:"kinds,omitempty"`
	Thresholds     map[string]float64 `json:"thresholds,omitempty"`
	WordsWhole     bool               `json:"words_whole,omitempty"`
	AllowAnyCase   bool               `json:"allow_any_case,omitempty"`
	KeepKeyForm    bool               `json:"keep_key_form,omitempty"`
	Exceptions     []Exception        `json:"exceptions,omitempty"`
	// Attachments controls requests that carry image, file, audio, or video
	// blocks. Empty or "pass" forwards those blocks unchanged without
	// inspecting them; "reject" refuses the request.
	Attachments string `json:"attachments,omitempty"`
}

func (p Policy) rejectsAttachments() bool { return p.Attachments == "reject" }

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
	assignmentRE   = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])["']?([a-z][a-z0-9_.-]{0,100})["']?\s*[:=]\s*(?:"((?:\\[^\r\n]|[^"\\\r\n])+)"|'((?:\\[^\r\n]|[^'\\\r\n])+)'|((?:bearer\s+|basic\s+)?[^\s,"';}&\]]+))`)
	urlPasswordRE  = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/?#"'<>]*:([^\s/?#"'<>]+)@`)
)

type detector struct {
	kind    string
	re      *regexp.Regexp
	literal string
	prefix  bool
	check   func(string, int) bool
	scan    ruleScanner
	whole   bool
}

// Selected patterns adapted from Magpie (internal/redact/redact.go).
// Copyright (c) 2026 yetone. See LICENSE.magpie for the MIT notice.
var secrets = []detector{
	{kind: "private_key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)},
	{kind: "api_key", scan: scanAPIKeys},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*`), check: validJWT},
}

var apiKeyRE = regexp.MustCompile(`\b(?:sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[abposr]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{43,})`)

var personal = []detector{
	{kind: "email", re: regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]{1,64}@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)*\.[A-Z]{2,63}\b`)},
	{kind: "ssn", re: regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`), check: validSSN},
	{kind: "cn_id", re: regexp.MustCompile(`\b[1-9][0-9]{16}[0-9Xx]\b`), check: validCNID},
	{kind: "bank_card", re: regexp.MustCompile(`\b(?:3[47][0-9]{2}(?:[ -]?[0-9]{6})(?:[ -]?[0-9]{5})|[3-6][0-9]{3}(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,3})?)\b`), check: luhn},
	{kind: "phone", re: regexp.MustCompile(`(?:\+1[ .-]?)?(?:\([2-9][0-9]{2}\)|\b[2-9][0-9]{2})[ .-]?[2-9][0-9]{2}[ .-]?[0-9]{4}\b|(?:\+?86[ -]?)?\b1[3-9][0-9]{9}\b|\+[1-9][0-9]{0,2}(?:[ .-]?[0-9]{1,4}){2,4}\b`), check: validPhone},
}

type compiledPolicy struct {
	Policy
	allow      map[string]struct{}
	actions    map[string]string
	detectors  []detector
	exceptions []compiledException
}

type compiledException struct {
	kind    string
	value   string
	anyCase bool
	re      *regexp.Regexp
}

// ValidatePolicy checks kind references, action names, custom rule syntax, and resource limits.
func ValidatePolicy(policy Policy) error { _, err := compilePolicy(policy); return err }

func compilePolicy(p Policy) (compiledPolicy, error) {
	var c compiledPolicy
	if len(p.Words) > maxWords || len(p.Rules) > maxRules || len(p.Actions) > maxRules+len(categoryCatalog) || len(p.Allow) > maxWords || len(p.Exceptions) > maxRules {
		return c, errPolicy
	}
	if err := p.validateCategories(); err != nil {
		return c, err
	}
	switch p.Attachments {
	case "", "pass", "reject":
	default:
		return c, errPolicy
	}
	c.Policy = p
	for _, family := range [][]detector{secrets, personal} {
		for _, d := range family {
			if p.Enabled(d.kind) {
				c.detectors = append(c.detectors, d)
			}
		}
	}
	for _, category := range categoryCatalog {
		if !p.Enabled(category.Kind) {
			continue
		}
		scan := extraScanners[category.Kind]
		if scan == nil {
			scan = walletScanners[category.Kind]
		}
		if scan != nil {
			c.detectors = append(c.detectors, detector{kind: category.Kind, scan: scan})
		}
	}
	custom := p.Custom == nil || *p.Custom
	for _, word := range p.Words {
		if !validPolicyText(word, 256) {
			return c, errPolicy
		}
		if !custom || !p.Enabled("word") {
			continue
		}
		d := detector{kind: "word", literal: word, whole: p.WordsWhole}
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
			var err error
			d.re, err = compileBoundedPattern(rule.Pattern, false, false)
			if err != nil {
				return c, err
			}
		}
		enabled, specified := p.Kinds[kind]
		if custom && (!specified || enabled) {
			c.detectors = append(c.detectors, d)
		}
	}
	c.allow = make(map[string]struct{}, len(p.Allow))
	for _, value := range p.Allow {
		if !validPolicyText(value, 4096) {
			return c, errPolicy
		}
		if p.AllowAnyCase {
			value = foldKey(value)
		}
		c.allow[value] = struct{}{}
	}
	for _, exception := range p.Exceptions {
		kind := strings.ToLower(exception.Kind)
		if (kind != "" && (!kindPattern.MatchString(kind) || !p.knownKind(kind))) || (exception.Value == "") == (exception.Pattern == "") {
			return c, errPolicy
		}
		e := compiledException{kind: kind, value: exception.Value, anyCase: exception.AnyCase}
		if exception.Value != "" {
			if !validPolicyText(exception.Value, 4096) {
				return c, errPolicy
			}
		} else {
			var err error
			e.re, err = compileBoundedPattern(exception.Pattern, exception.AnyCase, true)
			if err != nil {
				return c, err
			}
		}
		c.exceptions = append(c.exceptions, e)
	}
	c.actions = make(map[string]string, len(p.Actions))
	for kind, action := range p.Actions {
		kind = strings.ToLower(kind)
		if !kindPattern.MatchString(kind) || !p.knownKind(kind) || (action != "mask" && action != "warn" && action != "block") {
			return c, errPolicy
		}
		if prev, ok := c.actions[kind]; ok && prev != action {
			return c, errPolicy
		}
		c.actions[kind] = action
	}
	return c, nil
}

func compileBoundedPattern(pattern string, anyCase, whole bool) (*regexp.Regexp, error) {
	if !validPolicyText(pattern, 256) {
		return nil, errPolicy
	}
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || patternWidth(parsed, 1) > 512 {
		return nil, errPolicy
	}
	if whole {
		pattern = `\A(?:` + pattern + `)\z`
	}
	if anyCase {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil || re.MatchString("") {
		return nil, errPolicy
	}
	return re, nil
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

func (r *requestMasker) maskText(text string, forcedKind ruleKind, label string) (string, error) {
	if text == "" {
		return text, nil
	}
	if r.policy.allows(text) {
		return text, nil
	}
	if err := r.chargeScan(len(text), len(r.policy.detectors)+2); err != nil {
		return "", err
	}
	var candidates []span
	placeholders, err := r.protectedSpans(text)
	if err != nil {
		return "", err
	}
	add := func(start, end int, rule ruleKind) error {
		if end <= start {
			return nil
		}
		kind := r.policy.kindName(rule)
		if rule < firstDetectorRule && !r.policy.Enabled(kind) {
			return nil
		}
		if excluded, err := r.excluded(text[start:end], kind); err != nil || excluded {
			return err
		}
		if len(placeholders) != 0 {
			i := sort.Search(len(placeholders), func(i int) bool { return placeholders[i][1] > start })
			if i < len(placeholders) {
				if placeholders[i][0] <= start && placeholders[i][1] >= end {
					return nil
				}
				keyStart, keyEnd, ok := keyFormRange(text[start:end], kind)
				if kind == "named_secret" && ok && placeholders[i][0] == start+keyStart && placeholders[i][1] == start+keyEnd {
					return nil
				}
			}
		}
		if len(candidates) == maxMatches {
			return errBodyTooLarge
		}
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
	if label != "" {
		if err := r.scanLabelled(label, text, add); err != nil {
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
	return r.applyText(text, candidates, placeholders)
}

func foldKey(value string) string {
	var folded strings.Builder
	folded.Grow(len(value))
	for _, r := range value {
		lowest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < lowest {
				lowest = next
			}
		}
		_, _ = folded.WriteRune(lowest)
	}
	return folded.String()
}

func (r *compiledPolicy) allows(value string) bool {
	// A case fold preserves rune count; a longer field cannot equal any
	// bounded allowlist entry. Never normalize an entire long history here.
	if len(r.allow) == 0 || len(value) > 4096*utf8.UTFMax {
		return false
	}
	if r.AllowAnyCase {
		value = foldKey(value)
	}
	_, ok := r.allow[value]
	return ok
}

func (r *requestMasker) excluded(value, kind string) (bool, error) {
	if r.policy.allows(value) {
		return true, nil
	}
	for _, exception := range r.policy.exceptions {
		if exception.kind != "" && exception.kind != kind {
			continue
		}
		if err := r.chargeScan(len(value), 1); err != nil {
			return false, err
		}
		if exception.value != "" {
			if value == exception.value || exception.anyCase && strings.EqualFold(value, exception.value) {
				return true, nil
			}
		} else if exception.re.MatchString(value) {
			return true, nil
		}
	}
	return false, nil
}

func (r *requestMasker) chargeScan(bytes, detectors int) error {
	if bytes != 0 && detectors > (maxScanBytes-r.scanBytes)/bytes {
		return errBodyTooLarge
	}
	r.scanBytes += bytes * detectors
	return nil
}

func wholeWordBoundary(text string, start, end int) bool {
	left, right := runeBefore(text, start), runeAt(text, end)
	first, _ := utf8.DecodeRuneInString(text[start:end])
	last, _ := utf8.DecodeLastRuneInString(text[start:end])
	if wordRune(left) && wordRune(first) || wordRune(right) && wordRune(last) {
		return false
	}
	// A separator between digits is not a boundary (1.5, 1,234).
	if (left == '.' || left == ',') && unicode.IsDigit(first) && unicode.IsDigit(runeBefore(text, start-1)) {
		return false
	}
	return right != '.' && right != ',' || !unicode.IsDigit(last) || !unicode.IsDigit(runeAt(text, end+1))
}

func runeBefore(text string, at int) rune {
	if at == 0 {
		return 0
	}
	r, _ := utf8.DecodeLastRuneInString(text[:at])
	return r
}

func runeAt(text string, at int) rune {
	if at == len(text) {
		return 0
	}
	r, _ := utf8.DecodeRuneInString(text[at:])
	return r
}

func wordRune(r rune) bool {
	// Han and kana need no separating space, including at a script change.
	if unicode.IsLetter(r) {
		return !unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana)
	}
	return unicode.IsNumber(r) || unicode.IsMark(r) || unicode.Is(unicode.Pc, r)
}

func (r *requestMasker) scanRules(text string, add func(int, int, ruleKind) error) error {
	for i, d := range r.policy.detectors {
		kind := firstDetectorRule + ruleKind(i)
		if d.scan != nil {
			if err := d.scan(text, r.year, func(start, end int) error { return add(start, end, kind) }); err != nil {
				return err
			}
			continue
		}
		if d.re != nil && !d.whole {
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
		for position, matches := 0, 0; position < len(text); {
			var start, end int
			if d.re != nil {
				// Case folding can change the byte length of a literal.
				match := d.re.FindStringIndex(text[position:])
				if match == nil {
					break
				}
				start, end = position+match[0], position+match[1]
			} else {
				offset := strings.Index(text[position:], d.literal)
				if offset < 0 {
					break
				}
				start = position + offset
				end = start + len(d.literal)
			}
			if d.whole {
				// A rejected fragment can overlap a complete word (ab-ab in
				// xab-ab-ab). Bound work even for repeated rejected prefixes.
				matches++
				if matches > maxMatches {
					return errBodyTooLarge
				}
				if !wholeWordBoundary(text, start, end) {
					_, width := utf8.DecodeRuneInString(text[start:])
					position = start + width
					continue
				}
			}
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
			if kind == noRuleKind || !r.policy.Enabled(r.policy.kindName(kind)) {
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
	}
	if r.policy.Enabled("password") {
		matches := urlPasswordRE.FindAllStringSubmatchIndex(text, maxMatches+1)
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
		keyStart, keyEnd, keyEligible := 0, 0, false
		if r.policy.KeepKeyForm {
			keyStart, keyEnd, keyEligible = keyFormRange(text[start:end], masks[i-1].kind)
			keyStart, keyEnd = start+keyStart, start+keyEnd
		}
		for i < len(masks) && masks[i].start < end {
			if keyEligible {
				otherStart, otherEnd, ok := keyFormRange(text[masks[i].start:masks[i].end], masks[i].kind)
				keyEligible = ok && masks[i].start+otherStart == keyStart && masks[i].start+otherEnd == keyEnd
			}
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
				if err := r.writeMask(&b, text, cursor, start, protected[0], false); err != nil {
					return "", err
				}
				cursor = protected[0]
			}
			if start < protected[0] || protected[1] < end {
				keyEligible = false
			}
			start = max(start, protected[1])
			if protected[1] > end {
				break
			}
			placeholders = placeholders[1:]
		}
		if start < end {
			if keyEligible {
				start, end = keyStart, keyEnd
			}
			if err := r.writeMask(&b, text, cursor, start, end, keyEligible); err != nil {
				return "", err
			}
			cursor = end
		}
	}
	_, _ = b.WriteString(text[cursor:])
	return b.String(), nil
}

func (r *requestMasker) writeMask(b *strings.Builder, text string, cursor, start, end int, keyEligible bool) error {
	placeholder, err := r.placeholder(text[start:end], keyEligible)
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

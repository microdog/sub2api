package masking

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"strings"
)

const (
	maxKeyAliasLen = 256
	shapeHeaderLen = 3 // marker/version and two digits encoding the body length
	shapeAlnum     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	shapeHex       = "0123456789abcdef"
)

// Key forms describe public syntax only. Formats with ambiguous structure or
// too few free characters (e.g. Slack tokens and AWS IDs) use normal tokens.
type keyForm struct {
	prefix     string
	min, fixed int // length of the entire body, including an internal separator
	urlSafe    bool
	antPadding bool
	hex        bool
	separator  byte
	split      int
}

// Choose the most specific prefix first; an unsupported suffix on a versioned
// key must not silently fall through to a more permissive generic format.
var keyForms = [128][]keyForm{
	'A': {{prefix: "AIza", fixed: 35, urlSafe: true}},
	'S': {{prefix: "SG.", fixed: 66, urlSafe: true, separator: '.', split: 22}},
	'd': {{prefix: "dop_v1_", fixed: 64, hex: true}},
	'g': {
		{prefix: "github_pat_", fixed: 82, separator: '_', split: 22},
		{prefix: "ghp_", min: 30}, {prefix: "gho_", min: 30}, {prefix: "ghu_", min: 30},
		{prefix: "ghs_", min: 30}, {prefix: "ghr_", min: 30},
		{prefix: "glpat-", min: 20, urlSafe: true}, {prefix: "gsk_", min: 40},
	},
	'h': {{prefix: "hf_", min: 30}},
	'n': {{prefix: "npm_", fixed: 36}},
	'p': {{prefix: "pypi-", min: 50, urlSafe: true}},
	'r': {{prefix: "rk_live_", min: 20}},
	's': {
		{prefix: "sk-ant-api03-", min: 20, urlSafe: true, antPadding: true},
		{prefix: "sk-ant-admin01-", min: 20, urlSafe: true, antPadding: true},
		{prefix: "sk-ant-oat01-", min: 20, urlSafe: true, antPadding: true},
		{prefix: "sk-proj-", min: 20, urlSafe: true},
		{prefix: "sk-svcacct-", min: 20, urlSafe: true},
		{prefix: "sk-admin-", min: 20, urlSafe: true},
		{prefix: "sk-or-v1-", fixed: 64, hex: true},
		{prefix: "sk_live_", min: 20},
		{prefix: "sk-", min: 20, urlSafe: true},
	},
	'x': {{prefix: "xai-", min: 40}},
}

func (f keyForm) encoding() (alphabet string, marker byte) {
	if f.hex {
		return shapeHex, 'f'
	}
	return shapeAlnum, 'z'
}

func (f keyForm) validLength(n int) bool {
	// 17 independent base62 digits give over 101 bits; 25 hex digits give
	// 100 bits. Neither the header nor a required separator contributes.
	minDigits := 17
	if f.hex {
		minDigits = 25
	}
	if f.separator != 0 {
		minDigits++
	}
	return n >= max(f.min, shapeHeaderLen+minDigits) && n <= maxKeyAliasLen-len(f.prefix) && (f.fixed == 0 || n == f.fixed)
}

func alnumByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func hexByte(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

func (f keyForm) fixedByte(i, length int) byte {
	if f.separator != 0 && i == f.split {
		return f.separator
	}
	if f.antPadding && length == 95 && i >= 93 {
		return 'A'
	}
	return 0
}

func (f keyForm) bodyByte(c byte, i, length int, alias bool) bool {
	if want := f.fixedByte(i, length); want != 0 {
		return c == want
	}
	if f.hex {
		return hexByte(c)
	}
	return alnumByte(c) || !alias && f.urlSafe && (c == '-' || c == '_')
}

func originalKeyForm(value string) (keyForm, bool) {
	if value == "" || len(value) > maxKeyAliasLen || value[0] >= byte(len(keyForms)) {
		return keyForm{}, false
	}
	for _, f := range keyForms[value[0]] {
		if !strings.HasPrefix(value, f.prefix) {
			continue
		}
		if f.prefix == "sk-" && (strings.HasPrefix(value, "sk-ant-") || strings.HasPrefix(value, "sk-or-")) {
			return keyForm{}, false
		}
		body := value[len(f.prefix):]
		if !f.validLength(len(body)) {
			return keyForm{}, false
		}
		for i := range len(body) {
			if !f.bodyByte(body[i], i, len(body), false) {
				return keyForm{}, false
			}
		}
		return f, true
	}
	return keyForm{}, false
}

// keyFormRange keeps policy checks and inference concealment on the entire
// detection while identifying the one credential that can retain its form.
func keyFormRange(text, kind string) (start, end int, ok bool) {
	if kind != "api_key" && kind != "named_secret" {
		return 0, 0, false
	}
	if _, ok := originalKeyForm(text); ok {
		return 0, len(text), true
	}
	if kind != "named_secret" {
		return 0, 0, false
	}
	start, end = 0, len(text)
	for start < end && (text[start] == ' ' || text[start] == '\t') {
		start++
	}
	if end-start <= len("Bearer") || !strings.EqualFold(text[start:start+len("Bearer")], "Bearer") {
		return 0, 0, false
	}
	start += len("Bearer")
	if text[start] != ' ' && text[start] != '\t' {
		return 0, 0, false
	}
	for start < end && (text[start] == ' ' || text[start] == '\t') {
		start++
	}
	for end > start && strings.ContainsRune(" \t.,:!?)]}>`", rune(text[end-1])) {
		end--
	}
	_, ok = originalKeyForm(text[start:end])
	return start, end, ok
}

func (e *Engine) keyAlias(value string) string {
	f, ok := originalKeyForm(value)
	if !ok {
		return ""
	}
	alphabet, version := f.encoding()
	n := len(value) - len(f.prefix)
	var alias [maxKeyAliasLen]byte
	copy(alias[:], f.prefix)
	body := alias[len(f.prefix):len(value)]
	body[0], body[1], body[2] = version, alphabet[n/len(alphabet)], alphabet[n%len(alphabet)]
	mac := hmac.New(sha256.New, e.key)
	i := shapeHeaderLen
	for block := byte(0); i < n && block < 16; block++ {
		mac.Reset()
		_, _ = io.WriteString(mac, "sub2api-mask-key-form-v1\x00")
		_, _ = mac.Write([]byte{block})
		_, _ = io.WriteString(mac, value)
		var digest [sha256.Size]byte
		var encoded [sha256.Size * 2]byte
		var digits int
		if f.hex {
			digits = hex.Encode(encoded[:], mac.Sum(digest[:0]))
		} else {
			// Reject the two non-alphanumeric digits instead of biasing the
			// distribution or introducing a delimiter in the generated body.
			digits = base64.RawURLEncoding.EncodedLen(len(digest))
			base64.RawURLEncoding.Encode(encoded[:digits], mac.Sum(digest[:0]))
			// The final digit in an independently encoded SHA-256 block has
			// fewer possible values, so it does not contribute a digit.
			digits--
		}
		for _, c := range encoded[:digits] {
			if c == '-' || c == '_' {
				continue
			}
			for fixed := f.fixedByte(i, n); i < n && fixed != 0; fixed = f.fixedByte(i, n) {
				body[i] = fixed
				i++
			}
			if i == n {
				break
			}
			body[i] = c
			i++
		}
	}
	if i != n || value == string(alias[:len(value)]) {
		return ""
	}
	return string(alias[:len(value)])
}

// IsKeyAlias reports whether value has the bounded syntax of a shaped
// placeholder. It does not authenticate the alias or establish a mapping.
func IsKeyAlias(value string) bool {
	if value == "" || len(value) > maxKeyAliasLen {
		return false
	}
	n, _ := keyAliasPrefix(value, false)
	return n == len(value)
}

// A pending provider prefix is shared by every possible original. Stop
// before underscores, which can also start a regular placeholder.
func publicKeyPrefix(text string) bool {
	if strings.Contains(text, "_") {
		return false
	}
	for _, f := range keyForms[text[0]] {
		if strings.HasPrefix(f.prefix, text) {
			return true
		}
	}
	return false
}

// keyAliasPrefix recognizes an alias without needing a word boundary after it;
// the embedded length permits adjacent aliases even with no punctuation.
func keyAliasPrefix(text string, stream bool) (n int, pending bool) {
	if text[0] >= byte(len(keyForms)) {
		return 0, false
	}
	for _, f := range keyForms[text[0]] {
		if strings.HasPrefix(text, f.prefix) {
			n, pending = f.aliasBodyPrefix(text[len(f.prefix):], stream)
			if n != 0 {
				n += len(f.prefix)
			}
			return n, pending
		}
		if stream && strings.HasPrefix(f.prefix, text) {
			return 0, true
		}
	}
	return 0, false
}

func (f keyForm) aliasBodyPrefix(body string, stream bool) (n int, pending bool) {
	alphabet, version := f.encoding()
	if len(body) == 0 {
		return 0, stream
	}
	if body[0] != version {
		return 0, false
	}
	length := 0
	for i := 1; i < shapeHeaderLen; i++ {
		if i == len(body) {
			return 0, stream
		}
		digit := strings.IndexByte(alphabet, body[i])
		if digit < 0 {
			return 0, false
		}
		length = length*len(alphabet) + digit
	}
	if !f.validLength(length) {
		return 0, false
	}
	for i := shapeHeaderLen; i < min(len(body), length); i++ {
		if !f.bodyByte(body[i], i, length, true) {
			return 0, false
		}
	}
	if len(body) < length {
		return 0, stream
	}
	return length, false
}

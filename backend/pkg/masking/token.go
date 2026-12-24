package masking

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
)

const (
	DefaultPlaceholderTag = "D"
	placeholderDelimiter  = "__"
	maxPlaceholderTagLen  = 32
	placeholderAttempts   = 4
	compactDigestBytes    = 12
	compactDigestLen      = compactDigestBytes * 4 / 3
	legacyDigestLen       = sha256.Size * 2
)

type placeholderKind uint8

const (
	aliasPlaceholder placeholderKind = iota
	compactPlaceholder
	legacyPlaceholder
)

type ordinaryPlaceholder struct {
	tag, id string
	kind    placeholderKind
}

func (p ordinaryPlaceholder) length() int {
	if p.id == "" {
		return 0
	}
	return 2*len(placeholderDelimiter) + len(p.tag) + 1 + len(p.id)
}

func placeholderTagByte(c byte) bool { return alnumByte(c) || c == '_' || c == '-' }

// ValidatePlaceholderTag checks the configurable text between the placeholder
// delimiters. Existing tags remain valid for restoring earlier conversations.
func ValidatePlaceholderTag(tag string) error {
	if len(tag) == 0 || len(tag) > maxPlaceholderTagLen {
		return errors.New("masking: invalid placeholder tag")
	}
	for i := range len(tag) {
		if !placeholderTagByte(tag[i]) {
			return errors.New("masking: invalid placeholder tag")
		}
	}
	return nil
}

// IsPlaceholder reports whether text has the syntax of an ordinary compact or
// legacy placeholder. Authenticating its mapping requires the scope key.
func IsPlaceholder(text string) bool {
	p, _ := ordinaryPlaceholderPrefix(text)
	return p.id != "" && p.length() == len(text)
}

// ordinaryPlaceholderPrefix recognizes either format at the current position.
// An underscore can belong to the tag or introduce a legacy ID. Its fixed
// length and alphabet distinguish it from the tag's other underscores.
func ordinaryPlaceholderPrefix(text string) (ordinaryPlaceholder, bool) {
	if len(text) < len(placeholderDelimiter) {
		return ordinaryPlaceholder{}, text == "_"
	}
	if text[:len(placeholderDelimiter)] != placeholderDelimiter {
		return ordinaryPlaceholder{}, false
	}
	rest := text[len(placeholderDelimiter):]
	pending := false
	for i := 0; i < len(rest) && i <= maxPlaceholderTagLen; i++ {
		switch rest[i] {
		case '.':
			if i == 0 {
				return ordinaryPlaceholder{}, false
			}
			id, partial := placeholderIDPrefix(rest[i+1:], compactDigestLen, placeholderTagByte)
			return ordinaryPlaceholder{tag: rest[:i], id: id, kind: compactPlaceholder}, partial
		case '_':
			if i != 0 {
				id, partial := placeholderIDPrefix(rest[i+1:], legacyDigestLen, hexByte)
				if id != "" {
					return ordinaryPlaceholder{tag: rest[:i], id: id, kind: legacyPlaceholder}, false
				}
				pending = pending || partial
			}
		}
		if !placeholderTagByte(rest[i]) {
			return ordinaryPlaceholder{}, false
		}
	}
	return ordinaryPlaceholder{}, pending || len(rest) <= maxPlaceholderTagLen
}

func placeholderIDPrefix(text string, length int, validDigit func(byte) bool) (string, bool) {
	for i := range min(len(text), length) {
		if !validDigit(text[i]) {
			return "", false
		}
	}
	if len(text) < length {
		return "", true
	}
	suffix := text[length:]
	for i := range min(len(suffix), len(placeholderDelimiter)) {
		if suffix[i] != placeholderDelimiter[i] {
			return "", false
		}
	}
	if len(suffix) < len(placeholderDelimiter) {
		return "", true
	}
	return text[:length], false
}

func (e *Engine) token(value string, attempt int) string {
	digest := e.placeholderDigest(compactPlaceholder, e.placeholderTag, value, attempt)
	var id [compactDigestLen]byte
	base64.RawURLEncoding.Encode(id[:], digest[:compactDigestBytes])
	return placeholderDelimiter + e.placeholderTag + "." + string(id[:]) + placeholderDelimiter
}

func (e *Engine) placeholderDigest(kind placeholderKind, tag, value string, attempt int) [sha256.Size]byte {
	mac := hmac.New(sha256.New, e.key)
	if kind == legacyPlaceholder {
		// The original format did not include the tag in the MAC.
		_, _ = io.WriteString(mac, "sub2api-mask-v1\x00")
		_, _ = io.WriteString(mac, strconv.Itoa(attempt))
		_, _ = io.WriteString(mac, "\x00")
	} else {
		_, _ = io.WriteString(mac, "sub2api-mask-v2\x00")
		var frame [6]byte
		frame[0] = byte(len(tag))
		frame[1] = byte(attempt)
		binary.BigEndian.PutUint32(frame[2:], uint32(len(value)))
		_, _ = mac.Write(frame[:])
		_, _ = io.WriteString(mac, tag)
	}
	_, _ = io.WriteString(mac, value)
	var digest [sha256.Size]byte
	_ = mac.Sum(digest[:0])
	return digest
}

func (e *Engine) authenticPlaceholder(p ordinaryPlaceholder, value string) bool {
	var id [sha256.Size]byte
	var n int
	var err error
	if p.kind == legacyPlaceholder {
		n, err = hex.Decode(id[:], []byte(p.id))
	} else {
		n, err = base64.RawURLEncoding.Decode(id[:], []byte(p.id))
	}
	if err != nil {
		return false
	}
	for attempt := range placeholderAttempts {
		digest := e.placeholderDigest(p.kind, p.tag, value, attempt)
		if hmac.Equal(digest[:n], id[:n]) {
			return true
		}
	}
	return false
}

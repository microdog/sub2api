package masking

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sort"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/detectioncache"
)

const (
	ruleCacheMinBytes   = 256
	ruleCacheMaxBytes   = 16 << 20
	ruleCacheTTL        = 10 * time.Minute
	ruleCacheMatchBytes = 12 // Two uint32 offsets and a uint16 kind, with alignment.
	ruleCacheDomain     = "sub2api-rule-match-v1\x00"
)

// RuleCache is a bounded, concurrent cache of scoped rule matches. It retains
// only HMAC keys and immutable offsets and rule IDs, not text or mappings.
type RuleCache struct {
	entries *detectioncache.Cache[[]ruleMatch]
}

// NewRuleCache returns an empty rule cache shareable by request engines.
func NewRuleCache() *RuleCache {
	return &RuleCache{entries: detectioncache.New[[]ruleMatch](ruleCacheMaxBytes, ruleCacheTTL)}
}

type ruleMatch struct {
	start, end uint32
	kind       ruleKind
}

func (c *RuleCache) put(key [sha256.Size]byte, matches []ruleMatch) {
	c.entries.Put(key, matches, cap(matches)*ruleCacheMatchBytes)
}

type ruleCacheKey struct {
	mac    hash.Hash
	prefix [len(ruleCacheDomain) + sha256.Size + 8 + 1]byte
	buffer [4096]byte
}

func newRuleCacheKey(secret []byte, policy Policy, year int) *ruleCacheKey {
	k := &ruleCacheKey{mac: hmac.New(sha256.New, secret)}
	h := sha256.New()
	var flags byte
	if policy.Secrets {
		flags |= 1
	}
	if policy.Personal {
		flags |= 2
	}
	if policy.WordsAnyCase {
		flags |= 4
	}
	if policy.WordsWhole {
		flags |= 8
	}
	if policy.Custom == nil || *policy.Custom {
		flags |= 16
	}
	if policy.infrastructureEnabled() {
		flags |= 32
	}
	k.buffer[0] = flags
	_, _ = h.Write(k.buffer[:1])
	writeLength := func(n int) {
		binary.BigEndian.PutUint32(k.buffer[:4], uint32(n))
		_, _ = h.Write(k.buffer[:4])
	}
	writeString := func(s string) {
		writeLength(len(s))
		k.writeString(h, s)
	}
	kinds := make([]string, 0, len(policy.Kinds))
	for kind := range policy.Kinds {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	writeLength(len(kinds))
	for _, kind := range kinds {
		writeString(kind)
		if policy.Kinds[kind] {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	writeLength(len(policy.Words))
	for _, word := range policy.Words {
		writeString(word)
	}
	writeLength(len(policy.Rules))
	for _, rule := range policy.Rules {
		writeString(rule.Kind)
		writeString(rule.Pattern)
		writeString(rule.Prefix)
	}
	copy(k.prefix[:], ruleCacheDomain)
	_ = h.Sum(k.prefix[len(ruleCacheDomain):len(ruleCacheDomain)])
	binary.BigEndian.PutUint64(k.prefix[len(ruleCacheDomain)+sha256.Size:], uint64(year))
	return k
}

func (k *ruleCacheKey) sum(forced ruleKind, text string) (key [sha256.Size]byte) {
	k.prefix[len(k.prefix)-1] = byte(forced)
	k.mac.Reset()
	_, _ = k.mac.Write(k.prefix[:])
	k.writeString(k.mac, text)
	_ = k.mac.Sum(key[:0])
	return key
}

func (k *ruleCacheKey) writeString(h hash.Hash, text string) {
	for len(text) != 0 {
		n := copy(k.buffer[:], text)
		_, _ = h.Write(k.buffer[:n])
		text = text[n:]
	}
}

// A request builds its rule fingerprint once, on the first eligible field.
// Allow and Actions do not affect matching; maskText reapplies them to replayed
// offsets. Detector order is significant because cached IDs index that order.
func (r *requestMasker) memoizedRules(text string, forced ruleKind, add func(int, int, ruleKind) error) error {
	cache := r.engine.ruleCache
	if cache == nil || cache.entries == nil || len(text) < ruleCacheMinBytes || len(r.policy.detectors) == 0 {
		return r.scanRules(text, add)
	}
	if r.ruleKey == nil {
		r.ruleKey = newRuleCacheKey(r.engine.key, r.policy.Policy, r.year)
	}
	key := r.ruleKey.sum(forced, text)
	if matches, ok := cache.entries.Get(key); ok {
		for _, match := range matches {
			if err := add(int(match.start), int(match.end), match.kind); err != nil {
				return err
			}
		}
		return nil
	}
	var matches []ruleMatch
	overflow := false
	err := r.scanRules(text, func(start, end int, kind ruleKind) error {
		if err := add(start, end, kind); err != nil {
			return err
		}
		if !overflow && start < end {
			if len(matches) == maxMatches {
				overflow, matches = true, nil
			} else {
				matches = append(matches, ruleMatch{uint32(start), uint32(end), kind})
			}
		}
		return nil
	})
	if err == nil && !overflow {
		cache.put(key, matches)
	}
	return err
}

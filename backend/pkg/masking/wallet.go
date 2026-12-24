package masking

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base32"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// The wallet recognizers are adapted from magpie's internal/redact/crypto.go.
// See LICENSE.magpie. Checksum and keypair checks distinguish exported secrets
// from public addresses, transaction signatures, and arbitrary digests.
var walletScanners = map[string]ruleScanner{
	"wallet_key":  walletScanKeys,
	"seed_phrase": walletScanSeeds,
}

var (
	walletPrefixRE  = regexp.MustCompile(`ed25519:[1-9A-HJ-NP-Za-km-z]{86,88}|suiprivkey1[0-9a-z]{58}|(?:ed25519|secp256k1)-priv-0x[0-9a-fA-F]{64}|nsec1[02-9ac-hj-np-z]{58}|AGE-SECRET-KEY-1[0-9A-Z]{58}|secret-extended-key-(?:main|test)1[0-9a-z]{150,320}`)
	walletHexRE     = regexp.MustCompile(`(?i)0x[0-9a-f]{56,64}|[0-9a-f]{64}`)
	walletBase58RE  = regexp.MustCompile(`[1-9A-HJ-NP-Za-km-z]{51,}`)
	walletStellarRE = regexp.MustCompile(`S[A-Z2-7]{55}`)
	walletKeypairRE = regexp.MustCompile(`\[\s*\d{1,3}(?:\s*,\s*\d{1,3}){63}\s*\]`)
	walletSeedRE    = regexp.MustCompile(`(?i)(?:\b(?:seed|mnemonic|phrase|recovery)\b|助记词|助記詞|シード|ニーモニック|시드|니모닉)[^.\n]{0,24}?(?:\n[ \t]*)?\b([a-z]{3,8}(?:[ \t]+[a-z]{3,8}){11,40})\b`)
)

var walletKeyCues = [...]string{"priv", "secret", "signer", "signing", "deployer", "wallet", "pk", "私钥", "私鑰", "秘密鍵", "개인키", "비밀키"}
var walletNotKeyWords = [...]string{"hash", "sha", "digest", "sum", "pub", "addr", "tx", "fingerprint", "id"}

func walletScanKeys(text string, _ int, emit func(int, int) error) error {
	count := 0
	boundedEmit := func(start, end int) error {
		if count == maxMatches {
			return errBodyTooLarge
		}
		count++
		return emit(start, end)
	}
	for _, rule := range []struct {
		re    *regexp.Regexp
		check func(string, int, int) bool
	}{
		{walletPrefixRE, nil},
		{walletHexRE, walletHexKeyAt},
		{walletBase58RE, walletCheckedKeyAt},
		{walletStellarRE, func(s string, start, end int) bool { return walletStellarSeed(s[start:end]) }},
		{walletKeypairRE, func(s string, start, end int) bool { return walletSolanaKeypair(s[start:end]) }},
	} {
		for position := 0; position < len(text); {
			match := rule.re.FindStringIndex(text[position:])
			if match == nil {
				break
			}
			start, end := position+match[0], position+match[1]
			position = end
			if rule.re != walletKeypairRE && !walletTokenBounds(text, start, end) {
				continue
			}
			if rule.check != nil && !rule.check(text, start, end) {
				continue
			}
			if err := boundedEmit(start, end); err != nil {
				return err
			}
		}
	}
	return nil
}

func walletScanSeeds(text string, _ int, emit func(int, int) error) error {
	count := 0
	for position := 0; position < len(text); {
		match := walletSeedRE.FindStringSubmatchIndex(text[position:])
		if match == nil {
			break
		}
		start, end, ok := walletSeedPhraseAt(text, position+match[2], position+match[3])
		// The candidate word run can include a following cue, e.g. the
		// second "mnemonic" in a pair of labelled phrases on one line.
		// Consume only the validated phrase, or just the leading cue.
		if !ok {
			position += match[2]
			continue
		}
		position = end
		if count == maxMatches {
			return errBodyTooLarge
		}
		count++
		if err := emit(start, end); err != nil {
			return err
		}
	}
	return nil
}

// walletScanLabelled supplies context lost when a JSON string value is scanned
// separately from its property name. It emits additional spans only for a
// whole hex private-key value or a whole English seed phrase. The caller also
// runs walletScanners for self-identifying formats and cues inside the value.
func walletScanLabelled(kind, label, value string, emit func(int, int) error) error {
	if walletLabelKind(label) != kind {
		return nil
	}
	start := len(value) - len(strings.TrimLeft(value, " \t\r\n"))
	end := len(strings.TrimRight(value, " \t\r\n"))
	if start >= end {
		return nil
	}
	switch kind {
	case "wallet_key":
		match := walletHexRE.FindStringIndex(value[start:end])
		if match != nil && match[0] == 0 && match[1] == end-start {
			return emit(start, end)
		}
	case "seed_phrase":
		a, b, ok := walletSeedPhraseAt(value, start, end)
		if ok && a == start && b == end {
			return emit(start, end)
		}
	}
	return nil
}

var walletLabelSeparators = strings.NewReplacer("_", "", "-", "", ".", "", " ", "")

// walletLabelKind identifies JSON properties that supply wallet context.
func walletLabelKind(label string) string {
	name := walletLabelSeparators.Replace(strings.ToLower(label))
	switch name {
	case "seed", "seedphrase", "mnemonic", "mnemonicphrase", "recovery", "recoveryphrase", "phrase", "助记词", "助記詞", "シード", "ニーモニック", "시드", "니모닉":
		return "seed_phrase"
	}
	if walletKeyAt(label, len(label), len(label)) {
		return "wallet_key"
	}
	return ""
}

func walletHexKeyAt(s string, start, end int) bool {
	if strings.HasSuffix(s[:start], "ed25519-priv-") || strings.HasSuffix(s[:start], "secp256k1-priv-") {
		return false
	}
	return walletKeyAt(s, start, end)
}

func walletTokenBounds(s string, start, end int) bool {
	return (start == 0 || !walletNameByte(s[start-1])) && (end == len(s) || !walletNameByte(s[end]))
}

func walletNameByte(c byte) bool {
	return walletLetter(c) || c >= '0' && c <= '9' || c == '_'
}

func walletLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// walletKeyAt requires a cue on the same line within 48 bytes of the hex.
func walletKeyAt(s string, start, _ int) bool {
	beforeStart := max(0, start-48)
	if newline := strings.LastIndexByte(s[beforeStart:start], '\n'); newline >= 0 {
		beforeStart += newline + 1
	}
	before := walletLowerASCII(s[beforeStart:start])
	cue, cueEnd := -1, 0
	for _, word := range walletKeyCues {
		for position := 0; position < len(before); {
			index := strings.Index(before[position:], word)
			if index < 0 {
				break
			}
			at := position + index
			position = at + len(word)
			if word == "pk" && (at > 0 && walletLetter(before[at-1]) || position < len(before) && walletLetter(before[position])) {
				continue
			}
			if at > cue {
				cue, cueEnd = at, position
			}
		}
	}
	if cue < 0 {
		return false
	}
	between := before[cueEnd:]
	for _, word := range walletNotKeyWords {
		if word == "id" {
			name := strings.TrimLeft(between, "_- ")
			if strings.HasPrefix(name, "id") && (len(name) == 2 || !walletLetter(name[2])) {
				return false
			}
		} else if strings.Contains(between, word) {
			return false
		}
	}
	return true
}

func walletLowerASCII(s string) string {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			lower := []byte(s)
			for j := i; j < len(lower); j++ {
				if lower[j] >= 'A' && lower[j] <= 'Z' {
					lower[j] += 'a' - 'A'
				}
			}
			return string(lower)
		}
	}
	return s
}

const walletBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var walletBase58Index = func() (index [256]int8) {
	for i := range index {
		index[i] = -1
	}
	for i := range walletBase58Alphabet {
		index[walletBase58Alphabet[i]] = int8(i)
	}
	return index
}()

// walletBase58 is called only on the bounded lengths checked by its caller.
func walletBase58(s string) []byte {
	var number, digit big.Int
	radix := big.NewInt(58)
	for i := range len(s) {
		value := walletBase58Index[s[i]]
		if value < 0 {
			return nil
		}
		number.Mul(&number, radix)
		digit.SetInt64(int64(value))
		number.Add(&number, &digit)
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	return append(make([]byte, zeros), number.Bytes()...)
}

func walletBase58Check(s string) []byte {
	decoded := walletBase58(s)
	if len(decoded) < 5 {
		return nil
	}
	payload, checksum := decoded[:len(decoded)-4], decoded[len(decoded)-4:]
	hash := sha256.Sum256(payload)
	hash = sha256.Sum256(hash[:])
	if !bytes.Equal(hash[:4], checksum) {
		return nil
	}
	return payload
}

func walletCheckedKeyAt(s string, start, end int) bool {
	value := s[start:end]
	if len(value) != 51 && len(value) != 52 && len(value) != 85 && len(value) != 86 && len(value) != 87 && len(value) != 88 && len(value) != 111 {
		return false
	}
	switch len(value) {
	case 51, 52:
		payload := walletBase58Check(value)
		return len(payload) == 33 || len(payload) == 34 && payload[33] == 1
	case 85, 86, 87, 88:
		// The prefixed recognizer already emits NEAR's complete value.
		if start >= len("ed25519:") && s[start-len("ed25519:"):start] == "ed25519:" {
			return false
		}
		return walletSeedAndPublic(walletBase58(value))
	case 111:
		if !strings.ContainsRune("xyztuvYZUV", rune(value[0])) || value[1:4] != "prv" {
			return false
		}
		payload := walletBase58Check(value)
		return len(payload) == 78 && payload[45] == 0
	}
	return false
}

func walletSeedAndPublic(value []byte) bool {
	return len(value) == ed25519.PrivateKeySize && bytes.Equal(ed25519.NewKeyFromSeed(value[:ed25519.SeedSize]), value)
}

func walletSolanaKeypair(value string) bool {
	var key [ed25519.PrivateKeySize]byte
	position := 1
	for i := range key {
		for position < len(value) && strings.ContainsRune(" \t\r\n", rune(value[position])) {
			position++
		}
		start := position
		for position < len(value) && value[position] >= '0' && value[position] <= '9' {
			position++
		}
		number, err := strconv.ParseUint(value[start:position], 10, 8)
		if err != nil {
			return false
		}
		key[i] = byte(number)
		for position < len(value) && strings.ContainsRune(" \t\r\n", rune(value[position])) {
			position++
		}
		if position >= len(value) || i < len(key)-1 && value[position] != ',' || i == len(key)-1 && value[position] != ']' {
			return false
		}
		position++
	}
	return position == len(value) && walletSeedAndPublic(key[:])
}

func walletStellarSeed(value string) bool {
	var decoded [35]byte
	n, err := base32.StdEncoding.WithPadding(base32.NoPadding).Decode(decoded[:], []byte(value))
	if err != nil || n != len(decoded) || decoded[0] != 18<<3 {
		return false
	}
	checksum := walletCRC16(decoded[:33])
	return decoded[33] == byte(checksum) && decoded[34] == byte(checksum>>8)
}

func walletCRC16(value []byte) uint16 {
	var checksum uint16
	for _, b := range value {
		checksum ^= uint16(b) << 8
		for range 8 {
			if checksum&0x8000 != 0 {
				checksum = checksum<<1 ^ 0x1021
			} else {
				checksum <<= 1
			}
		}
	}
	return checksum
}

// The English BIP39 list comes from trezor/python-mnemonic, under MIT.
// See LICENSE.bip39 for its source URL, copyright, and permission notice.
//
//go:embed wallet_bip39_english.txt
var walletEnglishText string

var walletEnglish = sync.OnceValue(func() map[string]bool {
	words := make(map[string]bool, 2048)
	for _, word := range strings.Fields(walletEnglishText) {
		words[word] = true
	}
	return words
})

var walletPhraseLengths = [...]int{25, 24, 21, 18, 15, 12}

// walletSeedPhraseAt preserves the longest valid phrase length in a word run.
// It accepts BIP39's lengths and Algorand's 25-word export format.
func walletSeedPhraseAt(s string, start, end int) (int, int, bool) {
	words := walletEnglish()
	bestStart, bestCount, bestEnd := 0, 0, 0
	runStart, runCount := -1, 0
	var ends [25]int
	for position := start; position < end; {
		for position < end && (s[position] == ' ' || s[position] == '\t') {
			position++
		}
		next := position
		for next < end && s[next] != ' ' && s[next] != '\t' {
			next++
		}
		if position == next {
			break
		}
		if next-position >= 3 && next-position <= 8 && words[walletLowerASCII(s[position:next])] {
			if runStart < 0 {
				runStart, runCount = position, 0
			}
			runCount++
			if runCount <= len(ends) {
				ends[runCount-1] = next
			}
			if runCount > bestCount {
				bestStart, bestCount = runStart, runCount
				for _, length := range walletPhraseLengths {
					if runCount >= length {
						bestEnd = ends[length-1]
						break
					}
				}
			}
		} else {
			runStart = -1
		}
		position = next
	}
	return bestStart, bestEnd, bestCount >= 12
}

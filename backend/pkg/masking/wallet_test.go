package masking

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

const (
	walletTestHex  = "ac0974bec39a17e36ba4a6b4d238ff94" + "4bacb478cbed5efcae784d7bf4f2ff80"
	walletTestXprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPq" +
		"jiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
	walletTestXpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29" +
		"ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
	walletTestPhrase = "legal winner thank year wave sausage worth useful legal winner thank yellow"
)

func walletTestSeed(name string) []byte {
	seed := sha256.Sum256([]byte("masking wallet test " + name))
	return seed[:]
}

func walletTestSecret(name string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(walletTestSeed(name))
}

func walletTestBase58(value []byte) string {
	var number, remainder big.Int
	number.SetBytes(value)
	radix := big.NewInt(58)
	var encoded []byte
	for number.Sign() > 0 {
		number.DivMod(&number, radix, &remainder)
		encoded = append(encoded, walletBase58Alphabet[remainder.Int64()])
	}
	for _, b := range value {
		if b != 0 {
			break
		}
		encoded = append(encoded, '1')
	}
	for left, right := 0, len(encoded)-1; left < right; left, right = left+1, right-1 {
		encoded[left], encoded[right] = encoded[right], encoded[left]
	}
	return string(encoded)
}

func walletTestBase58Check(payload []byte) string {
	hash := sha256.Sum256(payload)
	hash = sha256.Sum256(hash[:])
	encoded := append([]byte{}, payload...)
	return walletTestBase58(append(encoded, hash[:4]...))
}

func walletTestStellar(version byte, name string) string {
	payload := append([]byte{version}, walletTestSeed(name)...)
	checksum := walletCRC16(payload)
	payload = append(payload, byte(checksum), byte(checksum>>8))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload)
}

func walletTestKeypair(value []byte) string {
	var out strings.Builder
	_ = out.WriteByte('[')
	for i, b := range value {
		if i > 0 {
			_, _ = out.WriteString(",\n  ")
		}
		fmt.Fprint(&out, b)
	}
	_ = out.WriteByte(']')
	return out.String()
}

func walletTestSpans(t *testing.T, kind, text string) [][2]int {
	t.Helper()
	var spans [][2]int
	err := walletScanners[kind](text, 2026, func(start, end int) error {
		if start < 0 || end <= start || end > len(text) {
			t.Fatalf("invalid byte span [%d,%d) for %d bytes", start, end, len(text))
		}
		spans = append(spans, [2]int{start, end})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return spans
}

func TestWalletPrivateKeyFormats(t *testing.T) {
	seed := walletTestSeed("wif")
	compressed := append(append([]byte{0x80}, seed...), 1)
	cases := map[string]string{
		"evm":             "0x" + walletTestHex,
		"wif":             walletTestBase58Check(append([]byte{0x80}, seed...)),
		"compressed_wif":  walletTestBase58Check(compressed),
		"litecoin_wif":    walletTestBase58Check(append([]byte{0xb0}, seed...)),
		"testnet_wif":     walletTestBase58Check(append(append([]byte{0xef}, seed...), 1)),
		"bip32":           walletTestXprv,
		"solana":          walletTestBase58(walletTestSecret("solana")),
		"solana_keyfile":  walletTestKeypair(walletTestSecret("keyfile")),
		"near":            "ed25519:" + walletTestBase58(walletTestSecret("near")),
		"sui":             "suiprivkey1" + strings.Repeat("a", 58),
		"aptos_ed25519":   "ed25519-priv-0x" + walletTestHex,
		"aptos_secp256k1": "secp256k1-priv-0x" + walletTestHex,
		"stellar":         walletTestStellar(18<<3, "stellar"),
		"nostr":           "nsec1" + strings.Repeat("q", 58),
		"age":             "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58),
		"zcash_main":      "secret-extended-key-main1" + strings.Repeat("a", 160),
		"zcash_test":      "secret-extended-key-test1" + strings.Repeat("a", 320),
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			prefix := "开始 𠀋 value "
			if name == "evm" {
				prefix = "开始 𠀋 私钥 "
			}
			text := prefix + value + " 完了"
			spans := walletTestSpans(t, "wallet_key", text)
			want := [2]int{len(prefix), len(prefix) + len(value)}
			if len(spans) != 1 || spans[0] != want {
				t.Fatalf("got spans %v, want %v", spans, want)
			}
		})
	}
}

func TestWalletHexContext(t *testing.T) {
	key := "0x" + walletTestHex
	for _, text := range []string{
		"PRIVATE_KEY=" + key,
		"DEPLOYER_PK=" + key,
		"forge script --private-key " + key,
		"--private-key " + walletTestHex,
		`new ethers.Wallet("` + key + `", provider)`,
		"privKey: '" + key + "'",
		"我的私钥是" + key,
		"私鑰 " + key,
		"秘密鍵 " + key,
		"개인키 " + key,
		"비밀키 " + key,
		"signingKey=" + key,
		"STARKNET_PRIVATE_KEY=0x" + walletTestHex[:56],
		"PRIVATE_KEY=" + key[:len(key)-1], // Prefixed Starknet keys have 56–64 digits.
		"PRIVATE_KEY=0X" + strings.ToUpper(walletTestHex),
	} {
		if spans := walletTestSpans(t, "wallet_key", text); len(spans) != 1 {
			t.Errorf("%q got %v, want one key", text, spans)
		}
	}
	for _, text := range []string{
		key,
		walletTestHex,
		"sha256:" + walletTestHex,
		"wallet tx hash " + key,
		"wallet address " + key,
		"wallet public key " + key,
		"privateKeyToPublic(" + key + ")",
		"wallet_id=" + key,
		"walletId=" + key,
		"secrets.env sha256 " + walletTestHex,
		walletTestHex + "  secrets.env",
		"pkg-lock " + walletTestHex,
		"key " + key,
		"PRIVATE_KEY\n" + key,
		"PRIVATE_KEY" + strings.Repeat(" ", 49) + key,
		"PRIVATE_KEY=" + key + "f",
		"PRIVATE_KEY=" + walletTestHex + "f",
		"PRIVATE_KEY=" + walletTestHex[:63],
		"PRIVATE_KEY=0x" + walletTestHex[:55],
		"PRIVATE_KEY=_" + key,
	} {
		if spans := walletTestSpans(t, "wallet_key", text); len(spans) != 0 {
			t.Errorf("%q got spans %v", text, spans)
		}
	}
}

func TestWalletPublicValues(t *testing.T) {
	signature := sha512.Sum512([]byte("public transaction signature"))
	private := walletTestSecret("public")
	publicKey, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected an Ed25519 public key")
	}
	public := walletTestBase58(publicKey)
	wif := walletTestBase58Check(append([]byte{0x80}, walletTestSeed("invalid-wif")...))
	stellar := walletTestStellar(18<<3, "invalid-stellar")
	for name, text := range map[string]string{
		"evm_address":        "wallet address 0x" + walletTestHex[:40],
		"bitcoin_address":    "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
		"tron_address":       "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
		"bech32_address":     "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
		"ipfs":               "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
		"xpub":               walletTestXpub,
		"bad_bip32":          "tprv" + walletTestXprv[4:],
		"bad_wif":            wif[:len(wif)-1] + "0",
		"bad_compressed_wif": walletTestBase58Check(append(append([]byte{0x80}, walletTestSeed("compression")...), 2)),
		"solana_public":      public,
		"solana_signature":   walletTestBase58(signature[:]),
		"near_public":        "ed25519:" + public,
		"numeric_signature":  walletTestKeypair(signature[:]),
		"numeric_zeros":      walletTestKeypair(make([]byte, 64)),
		"numeric_overflow":   "[" + strings.TrimPrefix(walletTestKeypair(private), "[")[:1] + "256" + strings.TrimPrefix(walletTestKeypair(private), "[")[1:],
		"stellar_public":     walletTestStellar(6<<3, "public"),
		"stellar_bad_crc":    strings.TrimSuffix(stellar, stellar[len(stellar)-1:]) + string(map[byte]byte{'A': 'B', 'B': 'A'}[stellar[len(stellar)-1]]),
		"nostr_public":       "npub1" + strings.Repeat("q", 58),
		"aptos_public":       "ed25519-pub-0x" + walletTestHex,
		"public_only_file":   `{"public_key":"` + public + `","transactionHash":"0x` + walletTestHex + `","extended_public_key":"` + walletTestXpub + `"}`,
		"long_base58":        strings.Repeat(walletBase58Alphabet, 2048),
		"long_hex":           "PRIVATE_KEY=" + strings.Repeat("abcdef0123456789", 4096),
		"long_array":         strings.Repeat("[1,2,3,", 4096),
	} {
		t.Run(name, func(t *testing.T) {
			if spans := walletTestSpans(t, "wallet_key", text); len(spans) != 0 {
				t.Fatalf("public value got spans %v", spans)
			}
		})
	}
}

func TestWalletPrefixedBounds(t *testing.T) {
	for _, value := range []string{
		"nsec1" + strings.Repeat("q", 58),
		"suiprivkey1" + strings.Repeat("a", 58),
		"AGE-SECRET-KEY-1" + strings.Repeat("Q", 58),
		"ed25519-priv-0x" + walletTestHex,
		"secp256k1-priv-0x" + walletTestHex,
		walletTestXprv,
		walletTestStellar(18<<3, "bounds"),
	} {
		for _, text := range []string{value[:len(value)-1], value + "a", "a" + value, "_" + value, value + "_"} {
			if spans := walletTestSpans(t, "wallet_key", text); len(spans) != 0 {
				t.Errorf("invalid whole-token boundary %q got %v", text, spans)
			}
		}
	}
	for _, length := range []int{149, 150, 151, 320, 321} {
		value := "secret-extended-key-main1" + strings.Repeat("a", length)
		spans := walletTestSpans(t, "wallet_key", value)
		if length >= 150 && length <= 320 {
			if len(spans) != 1 || spans[0] != [2]int{0, len(value)} {
				t.Errorf("Zcash length %d got %v", length, spans)
			}
		} else if len(spans) != 0 {
			t.Errorf("invalid Zcash length %d got %v", length, spans)
		}
		for _, text := range []string{"a" + value, "_" + value, value + "_"} {
			if spans := walletTestSpans(t, "wallet_key", text); len(spans) != 0 {
				t.Errorf("invalid Zcash token boundary at length %d got %v", length, spans)
			}
		}
	}
	for _, length := range []int{86, 87, 88} {
		value := "ed25519:" + strings.Repeat("A", length)
		if spans := walletTestSpans(t, "wallet_key", value); len(spans) != 1 || spans[0] != [2]int{0, len(value)} {
			t.Errorf("NEAR length %d got %v", length, spans)
		}
	}
	for _, length := range []int{85, 89} {
		if spans := walletTestSpans(t, "wallet_key", "ed25519:"+strings.Repeat("A", length)); len(spans) != 0 {
			t.Errorf("invalid NEAR length %d got %v", length, spans)
		}
	}
}

func TestWalletSeedPhrases(t *testing.T) {
	for _, length := range walletPhraseLengths {
		words := strings.Fields(walletTestPhrase)
		phrase := make([]string, length)
		for i := range phrase {
			phrase[i] = words[i%len(words)]
		}
		value := strings.Join(phrase, " ")
		for _, cue := range []string{"seed phrase: ", "mnemonic = ", "Recovery phrase:\n  ", "助记词：", "助記詞：", "シード: ", "ニーモニック: ", "시드: ", "니모닉: "} {
			prefix := "开始 𠀋 " + cue
			spans := walletTestSpans(t, "seed_phrase", prefix+value+". 完了")
			if len(spans) != 1 || spans[0] != [2]int{len(prefix), len(prefix) + len(value)} {
				t.Errorf("%d words after %q got %v", length, cue, spans)
			}
		}
	}
	for _, text := range []string{
		"Seed phrase: my words are " + walletTestPhrase,
		"MNEMONIC=" + strings.ToUpper(walletTestPhrase),
		"seed: " + strings.ReplaceAll(walletTestPhrase, " ", "\t"),
	} {
		if spans := walletTestSpans(t, "seed_phrase", text); len(spans) != 1 {
			t.Errorf("%q got %v", text, spans)
		}
	}
	text := "seed phrase: " + walletTestPhrase + " able"
	if spans := walletTestSpans(t, "seed_phrase", text); len(spans) != 1 || text[spans[0][0]:spans[0][1]] != walletTestPhrase {
		t.Errorf("thirteenth word got %v", spans)
	}
	for _, text := range []string{
		walletTestPhrase,
		"wallet " + walletTestPhrase,
		"secret " + walletTestPhrase,
		"seed phrase: " + strings.Join(strings.Fields(walletTestPhrase)[:11], " "),
		"mnemonic: legal winner thank year wave sausage zebras useful legal winner thank yellow",
		"recovery mode lets the system restore state after crash without losing user data",
		"seed the database with sample users before running each integration suite again today",
		"Seeded random numbers produce stable output across machines when tests compare golden files",
		"seed. " + walletTestPhrase,
	} {
		if spans := walletTestSpans(t, "seed_phrase", text); len(spans) != 0 {
			t.Errorf("non-phrase %q got %v", text, spans)
		}
	}
}

func TestWalletSuccessiveRecoveryPhrases(t *testing.T) {
	const other = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	const line = "mnemonic: " + walletTestPhrase + " mnemonic: " + other
	policy := Policy{Secrets: true, Kinds: map[string]bool{"seed_phrase": true}}
	e := engineFor(t, 8, nil)
	result := requestFor(t, e, "text", line, policy)
	if len(result.Hits) != 1 || result.Hits[0].Count != 2 || strings.Contains(string(result.Body), walletTestPhrase) || strings.Contains(string(result.Body), other) {
		t.Fatalf("one-line phrases not both masked: %v", result.Hits)
	}
	policy.Allow = []string{walletTestPhrase}
	policy.Actions = map[string]string{"seed_phrase": "block"}
	for _, sample := range []string{line, "seed: " + strings.Repeat("zebras ", 12) + "mnemonic: " + other} {
		result = requestFor(t, engineFor(t, 9, nil), "text", sample, policy)
		if !result.Blocked || len(result.Body) != 0 {
			t.Fatal("a preceding allowed or invalid run suppressed the next recovery phrase")
		}
	}
}

func TestWalletLabelledValues(t *testing.T) {
	for label, kind := range map[string]string{
		"privateKey": "wallet_key", "DEPLOYER_PK": "wallet_key", "私钥": "wallet_key",
		"mnemonic": "seed_phrase", "seed_phrase": "seed_phrase", "recoveryPhrase": "seed_phrase", "助记词": "seed_phrase",
		"public_key": "", "wallet_address": "", "walletId": "", "transactionHash": "", "seeded": "",
	} {
		if got := walletLabelKind(label); got != kind {
			t.Errorf("label %q got %q, want %q", label, got, kind)
		}
	}
	for _, sample := range []struct {
		kind, label, value string
		want               bool
	}{
		{"wallet_key", "privateKey", "0x" + walletTestHex, true},
		{"wallet_key", "DEPLOYER_PK", walletTestHex, true},
		{"wallet_key", "wallet_address", "0x" + walletTestHex, false},
		{"wallet_key", "public_key", walletTestHex, false},
		{"wallet_key", "privateKey", walletTestHex + "f", false},
		{"seed_phrase", "seedPhrase", walletTestPhrase, true},
		{"seed_phrase", "助記詞", walletTestPhrase, true},
		{"seed_phrase", "public_words", walletTestPhrase, false},
		{"seed_phrase", "mnemonic", walletTestPhrase + " able", false},
	} {
		value := " \t" + sample.value + "\r\n"
		var spans [][2]int
		err := walletScanLabelled(sample.kind, sample.label, value, func(start, end int) error {
			spans = append(spans, [2]int{start, end})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if sample.want {
			if len(spans) != 1 || spans[0] != [2]int{2, 2 + len(sample.value)} {
				t.Errorf("%q got spans %v", sample.label, spans)
			}
		} else if len(spans) != 0 {
			t.Errorf("%q got unexpected spans %v", sample.label, spans)
		}
	}
}

func TestWalletEmitErrors(t *testing.T) {
	stop := errors.New("stop wallet scan")
	for _, sample := range []struct{ kind, text string }{
		{"wallet_key", "nsec1" + strings.Repeat("q", 58)},
		{"wallet_key", "private_key=0x" + walletTestHex},
		{"wallet_key", walletTestXprv},
		{"wallet_key", walletTestStellar(18<<3, "error")},
		{"wallet_key", walletTestKeypair(walletTestSecret("error"))},
		{"seed_phrase", "mnemonic: " + walletTestPhrase},
	} {
		calls := 0
		err := walletScanners[sample.kind](sample.text+"\n"+sample.text, 2026, func(int, int) error {
			calls++
			return stop
		})
		if err != stop || calls != 1 {
			t.Errorf("%s got error %v after %d calls", sample.kind, err, calls)
		}
	}
	for _, kind := range []string{"wallet_key", "seed_phrase"} {
		label, value := "privateKey", walletTestHex
		if kind == "seed_phrase" {
			label, value = "mnemonic", walletTestPhrase
		}
		if err := walletScanLabelled(kind, label, value, func(int, int) error { return stop }); err != stop {
			t.Errorf("labelled %s got %v", kind, err)
		}
	}
}

func TestWalletMatchBounds(t *testing.T) {
	for kind, value := range map[string]string{
		"wallet_key":  "nsec1" + strings.Repeat("q", 58),
		"seed_phrase": "mnemonic: " + walletTestPhrase,
	} {
		calls := 0
		err := walletScanners[kind](strings.Repeat(value+"\n", maxMatches+1), 2026, func(int, int) error {
			calls++
			return nil
		})
		if err != errBodyTooLarge || calls != maxMatches {
			t.Errorf("%s got %v after %d calls, want limit %d", kind, err, calls, maxMatches)
		}
	}
}

func TestWalletBIP39Wordlist(t *testing.T) {
	words := walletEnglish()
	if len(words) != 2048 || !words["abandon"] || !words["zoo"] || words["the"] {
		t.Fatalf("unexpected BIP39 wordlist with %d entries", len(words))
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(walletEnglishText))); digest != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Fatalf("wordlist SHA-256 %s", digest)
	}
}

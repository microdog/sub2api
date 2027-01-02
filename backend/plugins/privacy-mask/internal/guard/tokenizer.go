// Adapted from yetone/magpie internal/pii/guard/tokenizer.go (MIT).
package guard

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
)

// The tokenizer is the model's tokenizer.json as Hugging Face's
// tokenizers library runs it (XLM-RoBERTa's): special tokens split out
// first, then SentencePiece's precompiled normalization (NFKC and the
// like), a split at whitespace, Metaspace's "▁", and a Unigram model
// over its pieces. Each token says which bytes of the text it came
// from, as the library's offsets do.

const vocabSize = 40003

type tokenizer struct {
	pieces  pieceIndex
	scores  []float64
	maxLen  int // the longest piece, in bytes
	unk     int
	unkCost float64
	special []special
	trie    []uint32 // the charsmap's double array
	norm    []byte   // and the strings it points at
}

type special struct {
	text   string
	id     int
	lstrip bool
}

// token is a piece's id, and the bytes of the text [start, end) it is
// for.
type token struct {
	id         int
	start, end int
}

func loadTokenizer(b []byte) (*tokenizer, error) {
	var f struct {
		AddedTokens []struct {
			ID      int    `json:"id"`
			Content string `json:"content"`
			Special bool   `json:"special"`
			Lstrip  bool   `json:"lstrip"`
		} `json:"added_tokens"`
		Normalizer struct {
			Type        string `json:"type"`
			Normalizers []struct {
				Type    string `json:"type"`
				Charmap string `json:"precompiled_charsmap"`
			} `json:"normalizers"`
			Charmap string `json:"precompiled_charsmap"`
		} `json:"normalizer"`
		Model struct {
			Type  string    `json:"type"`
			UnkID int       `json:"unk_id"`
			Vocab vocabSpan `json:"vocab"`
		} `json:"model"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.Model.Type != "Unigram" {
		return nil, fmt.Errorf("a %s model", f.Model.Type)
	}
	t := &tokenizer{scores: make([]float64, 0, vocabSize), unk: f.Model.UnkID}
	// the pieces' text is made in one string of its size, held for the
	// life of the tokenizer: a JSON string's text is no longer than it
	room := 0
	if err := f.Model.Vocab.each(false, func(piece []byte, _ bool, _ float64) error {
		room += len(piece)
		return nil
	}); err != nil {
		return nil, err
	}
	var text strings.Builder
	text.Grow(room)
	starts := make([]uint32, 1, vocabSize+1)
	least := 0.0
	err := f.Model.Vocab.each(true, func(piece []byte, quoted bool, score float64) error {
		if quoted {
			var p string
			if err := json.Unmarshal(piece, &p); err != nil {
				return err
			}
			_, _ = text.WriteString(p)
		} else {
			_, _ = text.Write(piece)
		}
		starts = append(starts, uint32(text.Len()))
		n := len(starts) - 1
		t.maxLen = max(t.maxLen, int(starts[n]-starts[n-1]))
		t.scores = append(t.scores, score)
		least = min(least, score)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(t.scores) != vocabSize {
		return nil, fmt.Errorf("a %s model of %d pieces", f.Model.Type, len(t.scores))
	}
	t.pieces = newPieceIndex(text.String(), starts)
	t.unkCost = least - 10
	for _, a := range f.AddedTokens {
		if a.Special {
			t.special = append(t.special, special{a.Content, a.ID, a.Lstrip})
		}
	}
	cm := f.Normalizer.Charmap
	if f.Normalizer.Type == "Sequence" && len(f.Normalizer.Normalizers) == 1 {
		cm = f.Normalizer.Normalizers[0].Charmap
	}
	raw, err := base64.StdEncoding.DecodeString(cm)
	if err != nil || len(raw) < 4 {
		return nil, errors.New("no precompiled charsmap")
	}
	n := int(binary.LittleEndian.Uint32(raw))
	if n%4 != 0 || 4+n > len(raw) {
		return nil, errors.New("bad precompiled charsmap")
	}
	t.trie = make([]uint32, n/4)
	for i := range t.trie {
		t.trie[i] = binary.LittleEndian.Uint32(raw[4+4*i:])
	}
	t.norm = raw[4+n:]
	return t, nil
}

// vocabSpan is a tokenizer.json's model.vocab, [["piece", score], ...],
// read in place to avoid copying and allocating each vocabulary entry.
type vocabSpan []byte

// UnmarshalJSON keeps the list's bytes, which are the file's: no copy.
func (v *vocabSpan) UnmarshalJSON(b []byte) error {
	*v = b
	return nil
}

// each gives every entry's piece and score in order: the piece's text
// as it is in the file, or, when quoted says so, the JSON string (quotes
// and escapes) for the caller to decode. Without scores, each score is
// skipped, not read, and given as 0.
func (v vocabSpan) each(scores bool, f func(piece []byte, quoted bool, score float64) error) error {
	b := []byte(v)
	i := 0
	ws := func() {
		for i < len(b) && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
			i++
		}
	}
	bad := func() error { return fmt.Errorf("model.vocab: unexpected byte at %d", i) }
	expect := func(c byte) bool {
		ws()
		if i < len(b) && b[i] == c {
			i++
			return true
		}
		return false
	}
	if !expect('[') {
		return bad()
	}
	if expect(']') {
		return nil
	}
	for {
		if !expect('[') || !expect('"') {
			return bad()
		}
		start, escaped := i, false
		for i < len(b) && b[i] != '"' {
			if b[i] == '\\' {
				escaped = true
				i++
			}
			i++
		}
		if i >= len(b) {
			return bad()
		}
		piece := b[start:i]
		i++
		quoted := escaped || !utf8.Valid(piece)
		if quoted {
			piece = b[start-1 : i]
		}
		if !expect(',') {
			return bad()
		}
		ws()
		end := i
		for end < len(b) && strings.IndexByte("+-.0123456789eE", b[end]) >= 0 {
			end++
		}
		score := 0.0
		if scores {
			var err error
			// Parse the score directly from the immutable vocabulary bytes.
			if end == i {
				return bad()
			}
			if score, err = strconv.ParseFloat(unsafe.String(&b[i], end-i), 64); err != nil {
				return fmt.Errorf("model.vocab: a score: %v", err)
			}
		}
		i = end
		if !expect(']') {
			return bad()
		}
		if err := f(piece, quoted, score); err != nil {
			return err
		}
		if expect(']') {
			return nil
		}
		if !expect(',') {
			return bad()
		}
	}
}

const maxTokens = 131072 // AstrLink's documented per-request token cap.

var errTokenLimit = inference.Fail(inference.ClassTokenLimit, errors.New("guard: token limit exceeded"))

// encode is text's tokens, without <s> and </s>.
func (t *tokenizer) encode(ctx context.Context, text string) ([]token, error) {
	var out []token
	for at := 0; at < len(text); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s, e, id := t.nextSpecial(text, at)
		if s < 0 {
			s, e = len(text), len(text)
		}
		var err error
		out, err = t.encodePlain(ctx, out, text[at:s], at)
		if err != nil {
			return nil, err
		}
		if id >= 0 {
			if len(out) == maxTokens {
				return nil, errTokenLimit
			}
			out = append(out, token{id, s, e})
		}
		at = e
	}
	return out, nil
}

// nextSpecial finds the first of Guard's distinct <...> special tokens,
// including preceding whitespace for the token that strips it.
func (t *tokenizer) nextSpecial(text string, at int) (int, int, int) {
	for pos := at; pos < len(text); {
		i := strings.IndexByte(text[pos:], '<')
		if i < 0 {
			break
		}
		pos += i
		for _, sp := range t.special {
			if !strings.HasPrefix(text[pos:], sp.text) {
				continue
			}
			start := pos
			if sp.lstrip {
				for start > at {
					r, n := utf8.DecodeLastRuneInString(text[at:start])
					if !unicode.IsSpace(r) {
						break
					}
					start -= n
				}
			}
			return start, pos + len(sp.text), sp.id
		}
		pos++
	}
	return -1, -1, -1
}

// nchar is a character of the normalized text, and the bytes of the
// text it came from.
type nchar struct {
	r    rune
	s, e int32 // input is limited to 4 MiB
}

func (t *tokenizer) encodePlain(ctx context.Context, out []token, text string, base int) ([]token, error) {
	var stack [64]nchar
	// Reserve the first slot for Metaspace's synthetic prefix.
	piece := stack[:1]
	flush := func() bool {
		if len(piece) > 1 {
			word := piece[1:]
			if word[0].r != '▁' {
				piece[0] = nchar{'▁', word[0].s, word[0].e}
				word = piece
			}
			var ok bool
			out, ok = t.unigram(ctx, out, word)
			if !ok {
				return false
			}
			piece = piece[:1]
		}
		return true
	}
	keepSpace, inSpace := false, false
	ok := t.normalize(ctx, text, base, func(c nchar) bool {
		if unicode.IsSpace(c.r) {
			if !flush() {
				return false
			}
			inSpace = true
			if !keepSpace {
				return true
			}
			if c.r == ' ' {
				c.r = '▁'
			}
			piece = append(piece, c)
			return flush()
		}
		if inSpace || c.r == '▁' {
			if !flush() {
				return false
			}
		}
		inSpace = false
		keepSpace = c.r >= '0' && c.r <= '9'
		piece = append(piece, c)
		return true
	})
	if !ok || !flush() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, errTokenLimit
	}
	return out, nil
}

// normalize is SentencePiece's precompiled normalization: look up each
// grapheme under 6 bytes as a whole, and otherwise look up its characters.
func (t *tokenizer) normalize(ctx context.Context, text string, base int, emit func(nchar) bool) bool {
	add := func(part string, at int, to string) bool {
		s, e := 0, 0
		for _, r := range to {
			if e < len(part) {
				s = e
				_, size := utf8.DecodeRuneInString(part[s:])
				e += size
			}
			if !emit(nchar{r, int32(at + s), int32(at + e)}) {
				return false
			}
		}
		return true
	}
	checkAt := 0
	for at := 0; at < len(text); {
		if at >= checkAt {
			if ctx.Err() != nil {
				return false
			}
			checkAt = at + 4096
		}
		width := graphemeWidth(text[at:])
		gr := text[at : at+width]
		baseAt := base + at
		at += width
		if len(gr) < 6 {
			if to, ok := t.transform(gr); ok {
				if !add(gr, baseAt, to) {
					return false
				}
				continue
			}
		}
		for i := 0; i < len(gr); {
			r, size := utf8.DecodeRuneInString(gr[i:])
			part := gr[i : i+size]
			if to, ok := t.transform(part); ok {
				if !add(part, baseAt+i, to) {
					return false
				}
			} else if !emit(nchar{r, int32(baseAt + i), int32(baseAt + i + size)}) {
				return false
			}
			i += size
		}
	}
	return true
}

// transform is what the charsmap maps the shortest key at the start of s
// to.
func (t *tokenizer) transform(s string) (string, bool) {
	unit := func(i uint32) (uint32, bool) {
		if int(i) >= len(t.trie) {
			return 0, false
		}
		return t.trie[i], true
	}
	offset := func(u uint32) uint32 { return (u >> 10) << ((u & (1 << 9)) >> 6) }
	pos := uint32(0)
	u, ok := unit(pos)
	if !ok {
		return "", false
	}
	pos ^= offset(u)
	for i := 0; i < len(s); i++ {
		c := uint32(s[i])
		if c == 0 {
			break
		}
		pos ^= c
		u, ok = unit(pos)
		if !ok || u&((1<<31)|0xFF) != c {
			return "", false
		}
		pos ^= offset(u)
		if (u>>8)&1 == 1 {
			v, ok := unit(pos)
			if !ok {
				return "", false
			}
			at := int(v & ((1 << 31) - 1))
			if at > len(t.norm) {
				return "", false
			}
			end := at
			for end < len(t.norm) && t.norm[end] != 0 {
				end++
			}
			return string(t.norm[at:end]), true
		}
	}
	return "", false
}

// unigram is the Viterbi best split of word into pieces, as the
// tokenizers library finds it (on a tie the split found first), with a
// run of characters no piece has as one <unk>.
func (t *tokenizer) unigram(ctx context.Context, out []token, word []nchar) ([]token, bool) {
	n := len(word)
	var atStack [64]int32
	at := atStack[:0]
	if n+1 > len(atStack) {
		at = make([]int32, 0, n+1)
	}
	var bufStack [128]byte
	buf := bufStack[:0]
	for _, c := range word {
		at = append(at, int32(len(buf)))
		buf = utf8.AppendRune(buf, c.r)
	}
	at = append(at, int32(len(buf)))
	type node struct {
		score float64
		from  int32
		id    int32 // piece ID + 1; 0 means unreachable
	}
	var bestStack [64]node
	var best []node
	if n+1 <= len(bestStack) {
		best = bestStack[:n+1]
	} else {
		best = make([]node, n+1)
	}
	best[0].id = 1
	for ci := range n {
		if ci&4095 == 0 && ctx.Err() != nil {
			return nil, false
		}
		if best[ci].id == 0 {
			continue
		}
		from := at[ci]
		base := best[ci].score
		single := false
		for cj := ci + 1; cj <= n && int(at[cj]-from) <= t.maxLen; cj++ {
			id, ok := t.pieces.find(buf[from:at[cj]])
			if !ok {
				continue
			}
			c := base + t.scores[id]
			if nd := &best[cj]; nd.id == 0 || c > nd.score {
				*nd = node{c, int32(ci), int32(id + 1)}
			}
			if cj == ci+1 {
				single = true
			}
		}
		if !single {
			c := base + t.unkCost
			if nd := &best[ci+1]; nd.id == 0 || c > nd.score {
				*nd = node{c, int32(ci), int32(t.unk + 1)}
			}
		}
	}
	start := len(out)
	for cj := n; cj > 0; {
		nd := best[cj]
		id := int(nd.id - 1)
		if id == t.unk && len(out) > start && out[len(out)-1].id == id {
			out[len(out)-1].start = int(word[nd.from].s)
		} else {
			if len(out) == maxTokens {
				return nil, false
			}
			out = append(out, token{id, int(word[nd.from].s), int(word[cj-1].e)})
		}
		cj = int(nd.from)
	}
	slices.Reverse(out[start:])
	return out, true
}

// pieceIndex is a tokenizer's pieces, each to its id: every piece's bytes
// back to back in one string, where each starts, and an open-addressed
// table of ids by a hash of the bytes. A piece that is there twice is the
// first id.
type pieceIndex struct {
	text   string
	starts []uint32 // piece i is text[starts[i]:starts[i+1]]
	slots  []uint32 // an id + 1; 0 is an empty slot
	seed   maphash.Seed
}

func newPieceIndex(text string, starts []uint32) pieceIndex {
	n := len(starts) - 1
	x := pieceIndex{text: text, starts: starts, seed: maphash.MakeSeed()}
	// at most three quarters full, so a miss ends after a few slots
	x.slots = make([]uint32, 1<<bits.Len(uint(max(n+n/3, 1))))
	mask := uint64(len(x.slots) - 1)
	for id := range n {
		p := text[starts[id]:starts[id+1]]
		for i := maphash.String(x.seed, p) & mask; ; i = (i + 1) & mask {
			if x.slots[i] == 0 {
				x.slots[i] = uint32(id + 1)
				break
			}
			if x.piece(int(x.slots[i]-1)) == p {
				break // the first id stays
			}
		}
	}
	return x
}

func (x *pieceIndex) piece(id int) string { return x.text[x.starts[id]:x.starts[id+1]] }

// find is the id of the piece whose bytes are b.
func (x *pieceIndex) find(b []byte) (int, bool) {
	if len(x.slots) == 0 {
		return 0, false
	}
	mask := uint64(len(x.slots) - 1)
	for i := maphash.Bytes(x.seed, b) & mask; ; i = (i + 1) & mask {
		s := x.slots[i]
		if s == 0 {
			return 0, false
		}
		if x.piece(int(s-1)) == string(b) {
			return int(s - 1), true
		}
	}
}

package masking

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxTurnBytes       = 2 << 20 // model text followed for one record
	maxTurnRecordBytes = 128 << 10
	maxTurnLookups     = 4096
)

// TurnStore keeps what a signed assistant turn said, so the turn goes back to
// the provider as the provider wrote it. A record holds hashes, positions and
// placeholders, but can quote model text around a placeholder in nested JSON:
// it must be stored encrypted in the engine's scope. Both methods are best
// effort. A turn without a record is masked like any other text.
type TurnStore interface {
	// LoadTurns returns the records it has, by ID.
	LoadTurns(ids []string) map[string][]byte
	SaveTurn(id string, record []byte)
}

// SetTurnStore enables replay of signed Anthropic assistant turns.
func (e *Engine) SetTurnStore(store TurnStore) { e.turns = store }

// turnRecord maps each string of a turn, as the client received it, to the
// edits that turn it back into what the model wrote.
type turnRecord struct {
	Texts map[string][]textEdit `json:"texts"`
}

// textEdit replaces a byte range of the client's text. Text is one
// placeholder, or the model's own JSON where restoring re-encoded it.
type textEdit struct {
	Start int    `json:"s"`
	End   int    `json:"e"`
	Text  string `json:"t"`
}

// modelWritten is request text the provider wrote itself. Its type keeps the
// request walk and the detectors away from it; it encodes as a string.
type modelWritten string

func (e *Engine) turnID(signature string) string {
	mac := hmac.New(sha256.New, e.key)
	_, _ = io.WriteString(mac, "sub2api-mask-turn-v1\x00")
	_, _ = io.WriteString(mac, signature)
	return hex.EncodeToString(mac.Sum(nil))
}

func turnTextKey(path, text string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, strconv.Itoa(len(path))+":"+path)
	_, _ = io.WriteString(h, text)
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil)[:16])
}

// blockSignature is the seal of an Anthropic thinking block, or "".
func blockSignature(block map[string]any) string {
	var signature string
	switch block["type"] {
	case "thinking":
		signature, _ = block["signature"].(string)
	case "redacted_thinking":
		signature, _ = block["data"].(string)
	}
	return signature
}

func toolUseBlock(block map[string]any) bool {
	typ, _ := block["type"].(string)
	return strings.HasSuffix(typ, "tool_use")
}

// replayTurns puts recorded signed turns back as the model wrote them. Text
// that differs from the record, such as an edited turn, is left to be masked.
func (r *requestMasker) replayTurns(value any) error {
	root, _ := value.(map[string]any)
	messages, _ := root["messages"].([]any)
	type signedTurn struct {
		content []any
		ids     []string
	}
	var turns []signedTurn
	var ids []string
	for _, item := range messages {
		message, _ := item.(map[string]any)
		content, _ := message["content"].([]any)
		if message["role"] != "assistant" {
			continue
		}
		turn := signedTurn{content: content}
		for _, item := range content {
			block, _ := item.(map[string]any)
			if signature := blockSignature(block); signature != "" && len(ids) < maxTurnLookups {
				id := r.engine.turnID(signature)
				turn.ids = append(turn.ids, id)
				ids = append(ids, id)
			}
		}
		if len(turn.ids) != 0 {
			turns = append(turns, turn)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	records := r.engine.turns.LoadTurns(ids)
	for _, turn := range turns {
		for _, id := range turn.ids {
			var record turnRecord
			if raw, ok := records[id]; !ok || json.Unmarshal(raw, &record) != nil {
				continue
			}
			for _, item := range turn.content {
				block, _ := item.(map[string]any)
				key := ""
				if block["type"] == "text" {
					key = "text"
				} else if toolUseBlock(block) {
					key = "input"
				}
				if child, ok := block[key]; ok {
					replayed, err := r.replayValue(child, key, record)
					if err != nil {
						return err
					}
					block[key] = replayed
				}
			}
		}
	}
	return nil
}

func (r *requestMasker) replayValue(value any, path string, record turnRecord) (any, error) {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			replayed, err := r.replayValue(child, path+"\x00."+key, record)
			if err != nil {
				return nil, err
			}
			v[key] = replayed
		}
	case []any:
		for i, child := range v {
			replayed, err := r.replayValue(child, path+"\x00#"+strconv.Itoa(i), record)
			if err != nil {
				return nil, err
			}
			v[i] = replayed
		}
	case string:
		edits, ok := record.Texts[turnTextKey(path, v)]
		if !ok {
			return v, nil
		}
		text, ok, err := r.replayText(v, edits)
		if err != nil || !ok {
			return v, err
		}
		r.replayed = r.replayed || text != v
		return modelWritten(text), nil
	}
	return value, nil
}

// replayText applies edits, and reports false when a placeholder could no
// longer be restored in the response.
func (r *requestMasker) replayText(text string, edits []textEdit) (string, bool, error) {
	if len(edits) == 0 {
		return text, true, nil
	}
	var b strings.Builder
	cursor, regular := 0, false
	for _, edit := range edits {
		value := text[edit.Start:edit.End]
		ordinary, _ := ordinaryPlaceholderPrefix(edit.Text)
		single := ordinary.id != "" && ordinary.length() == len(edit.Text)
		switch {
		case single && r.engine.authenticPlaceholder(ordinary, value),
			!single && IsKeyAlias(edit.Text) && r.engine.keyAlias(value) == edit.Text:
			if accepted, err := r.reserveMapping(edit.Text, value); !accepted || err != nil {
				return "", false, err
			}
			regular = regular || single
		case single:
			return "", false, nil
		default:
			known := true
			if _, err := scanPlaceholders(edit.Text, false, func(start, end int, kind placeholderKind) (bool, error) {
				key := edit.Text[start:end]
				if _, ok := r.added[key]; !ok {
					original, err := r.engine.resolveValue(key, false)
					if err != nil {
						return false, err
					}
					known = known && original != key
				}
				regular = regular || kind != aliasPlaceholder
				return true, nil
			}); err != nil || !known {
				return "", false, err
			}
		}
		if r.growth -= max(0, len(edit.Text)-len(value)); r.growth < 0 {
			return "", false, errBodyTooLarge
		}
		_, _ = b.WriteString(text[cursor:edit.Start])
		_, _ = b.WriteString(edit.Text)
		cursor = edit.End
	}
	_, _ = b.WriteString(text[cursor:])
	r.usedRegular = r.usedRegular || regular
	return b.String(), true, nil
}

// turnRecorder follows the provider's text of one Anthropic reply, before
// placeholders in it are restored.
type turnRecorder struct {
	blocks []*turnBlock
	at     map[json.Number]*turnBlock // by stream index
	size   int
}

type turnBlock struct {
	tool            bool
	text, signature strings.Builder
}

func (t *turnRecorder) start(block map[string]any) *turnBlock {
	b := &turnBlock{tool: toolUseBlock(block)}
	t.blocks = append(t.blocks, b)
	t.add(&b.signature, blockSignature(block))
	if b.tool {
		if input, _ := block["input"].(map[string]any); len(input) != 0 {
			encoded, _ := json.Marshal(input)
			t.add(&b.text, string(encoded))
		}
	} else if text, ok := block["text"].(string); ok && block["type"] == "text" {
		t.add(&b.text, text)
	}
	return b
}

func (t *turnRecorder) add(b *strings.Builder, text string) {
	if t.size += len(text); t.size <= maxTurnBytes {
		_, _ = b.WriteString(text)
	}
}

// observeTurn reads a decoded response event or body. The record is saved
// before the event that ends the turn is written: the client may answer, or
// disconnect, as soon as it has it.
func (w *Writer) observeTurn(value any) {
	if w.turn == nil {
		return
	}
	event, _ := value.(map[string]any)
	index, _ := event["index"].(json.Number)
	switch event["type"] {
	case "content_block_start":
		block, _ := event["content_block"].(map[string]any)
		w.turn.at[index] = w.turn.start(block)
	case "content_block_delta":
		b := w.turn.at[index]
		delta, _ := event["delta"].(map[string]any)
		if b == nil {
			return
		}
		switch delta["type"] {
		case "text_delta":
			text, _ := delta["text"].(string)
			w.turn.add(&b.text, text)
		case "input_json_delta":
			text, _ := delta["partial_json"].(string)
			w.turn.add(&b.text, text)
		case "signature_delta":
			text, _ := delta["signature"].(string)
			w.turn.add(&b.signature, text)
		}
	case "message":
		content, _ := event["content"].([]any)
		for _, item := range content {
			block, _ := item.(map[string]any)
			w.turn.start(block)
		}
		w.saveTurn()
	case "message_delta", "message_stop":
		w.saveTurn()
	}
}

func (w *Writer) saveTurn() {
	turn := w.turn
	w.turn = nil
	signature := ""
	for _, b := range turn.blocks {
		if signature = b.signature.String(); signature != "" {
			break
		}
	}
	if signature == "" || turn.size > maxTurnBytes {
		return
	}
	record := turnRecord{Texts: make(map[string][]textEdit)}
	ambiguous := make(map[string]bool)
	add := func(path, original, restored string) {
		key := turnTextKey(path, restored)
		edits := w.engine.textEdits(original, restored)
		if previous, ok := record.Texts[key]; ok && !sameEdits(previous, edits) {
			// The client's copy of both reads the same, so neither can be
			// told apart when it comes back.
			ambiguous[key] = true
		}
		record.Texts[key] = edits
	}
	for _, b := range turn.blocks {
		original := b.text.String()
		if original == "" {
			continue
		}
		w.budget = maxResponseBytes
		if !b.tool {
			if restored, err := w.engine.restoreTextWithLimit(original, false, len(original)+w.budget); err == nil {
				add("text", original, restored)
			}
			continue
		}
		restored, err := w.restoreArgument(original, 0, true)
		var before, after any
		if err != nil || jsonDecode([]byte(original), &before) != nil || jsonDecode([]byte(restored), &after) != nil {
			continue
		}
		pairStrings(before, after, "input", add)
	}
	for key := range ambiguous {
		delete(record.Texts, key)
	}
	if len(record.Texts) == 0 {
		return
	}
	if encoded, err := json.Marshal(record); err == nil && len(encoded) <= maxTurnRecordBytes {
		w.engine.turns.SaveTurn(w.engine.turnID(signature), encoded)
	}
}

// pairStrings visits the strings of two JSON values of the same structure.
func pairStrings(before, after any, path string, visit func(path, before, after string)) {
	switch v := before.(type) {
	case map[string]any:
		other, _ := after.(map[string]any)
		for key, child := range v {
			pairStrings(child, other[key], path+"\x00."+key, visit)
		}
	case []any:
		other, _ := after.([]any)
		for i, child := range v {
			if i < len(other) {
				pairStrings(child, other[i], path+"\x00#"+strconv.Itoa(i), visit)
			}
		}
	case string:
		if restored, ok := after.(string); ok {
			visit(path, v, restored)
		}
	}
}

func sameEdits(a, b []textEdit) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// textEdits says how to turn restored back into original.
func (e *Engine) textEdits(original, restored string) []textEdit {
	if original == restored {
		return nil
	}
	var edits []textEdit
	var b strings.Builder
	cursor := 0
	_, _ = scanPlaceholders(original, false, func(start, end int, kind placeholderKind) (bool, error) {
		value, ok := e.mappings[original[start:end]]
		if !ok {
			return kind == legacyPlaceholder, nil
		}
		_, _ = b.WriteString(original[cursor:start])
		edits = append(edits, textEdit{Start: b.Len(), End: b.Len() + len(value), Text: original[start:end]})
		_, _ = b.WriteString(value)
		cursor = end
		return true, nil
	})
	_, _ = b.WriteString(original[cursor:])
	if b.String() == restored {
		return edits
	}
	// Restoring inside nested JSON encodes it again, which can change its
	// spacing and key order. Keep the model's text where the two differ.
	start, shorter := 0, min(len(original), len(restored))
	for start < shorter && original[start] == restored[start] {
		start++
	}
	for start > 0 && start < len(restored) && !utf8.RuneStart(restored[start]) {
		start--
	}
	tail := 0
	for tail < shorter-start && original[len(original)-1-tail] == restored[len(restored)-1-tail] {
		tail++
	}
	for tail > 0 && !utf8.RuneStart(restored[len(restored)-tail]) {
		tail--
	}
	return []textEdit{{Start: start, End: len(restored) - tail, Text: original[start : len(original)-tail]}}
}

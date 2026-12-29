// Package masking implements request-owned, reversible text masking.
package masking

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxRequestBytes      = 32 << 20
	maxResponseBytes     = 8 << 20
	maxEventBytes        = 1 << 20 // parse guard; larger events are relayed as they came
	maxMappingEntries    = 8192
	maxMappingValueBytes = (256 << 10) - 64 // room for authenticated storage overhead
	maxMappingTotalBytes = 4 << 20
	maxUnresolved        = 1000
)

var (
	// ErrDetection identifies unavailable or invalid model inference.
	ErrDetection = errors.New("masking: detection failed")

	errInvalidJSON      = errors.New("masking: invalid JSON body")
	errDuplicateJSON    = errors.New("masking: duplicate JSON member")
	errUnsupportedInput = errors.New("masking: unsupported protocol or content type")
	errBodyTooLarge     = errors.New("masking: body exceeds resource limit")
	errMappings         = errors.New("masking: mapping resource limit exceeded")
	errInvalidMapping   = errors.New("masking: invalid scope mapping")
)

// Detection identifies a half-open UTF-8 byte range in one input field.
// Kind is a normalized detector kind governed by the request policy.
type Detection struct {
	Start, End int
	Kind       string
}

// Detector returns exactly one span slice per input field, in input order.
// Inputs conceal rule-masked values and existing placeholders with spaces.
type Detector func([]string) ([][]Detection, error)

// Hit is a count-only detector summary; it never contains matched values.
type Hit struct {
	Kind, Action string
	Count        int
}

// Result contains the transformed request and count-only hits. If Blocked,
// Body is nil and no new mappings are retained by the engine.
type Result struct {
	Body    []byte
	Hits    []Hit
	Blocked bool
}

// Engine owns a single request's scope and mapping snapshot. It and its writer
// must only be used serially within that request.
type Engine struct {
	key            []byte
	mappings       map[string]string
	mappingBytes   int
	resolve        func(string) (string, error)
	detect         Detector
	ruleCache      *RuleCache
	turns          TurnStore
	recordTurn     bool            // the response is an Anthropic reply to follow
	missing        map[string]bool // whether this miss was observed in the response
	placeholderTag string
	systemNote     string
}

// NewEngine takes a scope key and optional trusted, scope-local mappings
// previously returned by Mappings. The key is copied.
func NewEngine(scopeKey []byte, mappings map[string]string) (*Engine, error) {
	return NewEngineWithPlaceholderTag(scopeKey, mappings, DefaultPlaceholderTag)
}

// NewEngineWithPlaceholderTag prepares placeholders with tag while accepting
// authenticated mappings created with any previously configured tag.
func NewEngineWithPlaceholderTag(scopeKey []byte, mappings map[string]string, tag string) (*Engine, error) {
	if len(scopeKey) < 16 || len(scopeKey) > 128 {
		return nil, errInvalidMapping
	}
	if err := ValidatePlaceholderTag(tag); err != nil {
		return nil, err
	}
	if len(mappings) > maxMappingEntries {
		return nil, errMappings
	}
	engine := &Engine{
		key: bytes.Clone(scopeKey), mappings: make(map[string]string, len(mappings)),
		placeholderTag: tag,
	}
	for key, value := range mappings {
		if err := engine.importMapping(key, value); err != nil {
			return nil, err
		}
	}
	return engine, nil
}

// SetResolver sets an optional lookup for a missing response placeholder or
// a previously issued key alias in a request. It receives the exact token and
// must use only this request's scope.
// Returning empty with no error leaves the placeholder unchanged. Other
// lookup errors fail restoration. Values are cached for this request.
func (e *Engine) SetResolver(resolve func(string) (string, error)) { e.resolve = resolve }

// SetDetector enables per-request model detection. A nil detector selects
// rules-only masking. Detector failures reject the request with ErrDetection.
func (e *Engine) SetDetector(d Detector) { e.detect = d }

// SetRuleCache enables scoped rule-match reuse across requests. Nil disables it.
func (e *Engine) SetRuleCache(cache *RuleCache) { e.ruleCache = cache }

// ValidatePlaceholderNote accepts bounded UTF-8 instruction text without NULs.
func ValidatePlaceholderNote(note string) error {
	if len(note) > 4096 || !utf8.ValidString(note) || strings.ContainsRune(note, '\x00') {
		return errors.New("masking: invalid placeholder note")
	}
	return nil
}

// SetPlaceholderNote enables conditional system-instruction injection. The note
// is added only when this request emits a standard placeholder.
func (e *Engine) SetPlaceholderNote(note string) error {
	if err := ValidatePlaceholderNote(note); err != nil {
		return err
	}
	e.systemNote = note
	return nil
}

// Mappings returns a snapshot from placeholder to original text. Values are
// sensitive and should only be persisted encrypted in the same scope.
func (e *Engine) Mappings() map[string]string {
	out := make(map[string]string, len(e.mappings))
	for key, value := range e.mappings {
		out[key] = value
	}
	return out
}

// NewResponseWriter wraps a JSON or SSE destination. Finish must be called
// after the last write, including after a Flush, to observe all errors.
func (e *Engine) NewResponseWriter(dst http.ResponseWriter) *Writer {
	w := &Writer{engine: e, dst: dst}
	if e.recordTurn {
		w.turn = &turnRecorder{at: make(map[json.Number]*turnBlock)}
	}
	return w
}

func (e *Engine) importMapping(key, value string) error {
	if value == "" || len(value) > maxMappingValueBytes || !utf8.ValidString(value) {
		return errInvalidMapping
	}
	// Regenerate the key in this scope before trusting the resolver's value.
	if p, _ := ordinaryPlaceholderPrefix(key); p.id != "" && p.length() == len(key) {
		if e.authenticPlaceholder(p, value) {
			return e.addMapping(strings.Clone(key), value)
		}
	} else if IsKeyAlias(key) && e.keyAlias(value) == key {
		return e.addMapping(strings.Clone(key), value)
	}
	return errInvalidMapping
}

func (e *Engine) addMapping(key, value string) error {
	if existing, ok := e.mappings[key]; ok {
		if existing != value {
			return errInvalidMapping
		}
		return nil
	}
	if len(value) > maxMappingValueBytes || len(e.mappings) >= maxMappingEntries || e.mappingBytes+len(key)+len(value) > maxMappingTotalBytes {
		return errMappings
	}
	e.mappings[key] = strings.Clone(value)
	e.mappingBytes += len(key) + len(value)
	return nil
}

func (e *Engine) resolveValue(key string, response bool) (string, error) {
	if value, ok := e.mappings[key]; ok {
		return value, nil
	}
	if seen, ok := e.missing[key]; ok {
		if response && !seen {
			e.missing[strings.Clone(key)] = true
		}
		return key, nil
	}
	if len(e.missing) >= maxUnresolved {
		return "", errMappings
	}
	if e.resolve != nil {
		value, err := e.resolve(key)
		if err != nil {
			return "", err
		}
		if value != "" {
			if err = e.importMapping(key, value); err != nil {
				return "", err
			}
			return value, nil
		}
	}
	if e.missing == nil {
		e.missing = make(map[string]bool)
	}
	e.missing[strings.Clone(key)] = response
	return key, nil
}

func (e *Engine) unresolvedCount() int {
	count := 0
	for _, seen := range e.missing {
		if seen {
			count++
		}
	}
	return count
}

func (e *Engine) restoreTextWithLimit(text string, embedded bool, limit int) (string, error) {
	restored, _, err := e.restoreTextPrefix(text, embedded, false, limit)
	return restored, err
}

func (e *Engine) restoreTextPrefix(text string, embedded, stream bool, limit int) (string, string, error) {
	var b strings.Builder
	cursor := 0
	consumed, err := scanPlaceholders(text, stream, func(start, end int, kind placeholderKind) (bool, error) {
		key := text[start:end]
		value, err := e.resolveValue(key, true)
		if err != nil || value == key {
			return kind == legacyPlaceholder, err
		}
		if embedded {
			quoted, _ := json.Marshal(value)
			value = string(quoted[1 : len(quoted)-1])
		}
		if b.Len()+start-cursor+len(value) > limit {
			return false, errBodyTooLarge
		}
		_, _ = b.WriteString(text[cursor:start])
		_, _ = b.WriteString(value)
		cursor = end
		return true, nil
	})
	if err != nil {
		return "", "", err
	}
	if b.Len()+consumed-cursor > limit {
		return "", "", errBodyTooLarge
	}
	if cursor == 0 {
		return text[:consumed], text[consumed:], nil
	}
	_, _ = b.WriteString(text[cursor:consumed])
	return b.String(), text[consumed:], nil
}

// MaskJSON prepares an anthropic, responses, chat, gemini, or text request.
// Attachments, async requests, and unsupported protocol forms are rejected.
func (e *Engine) MaskJSON(body []byte, protocol string, policy Policy) (Result, error) {
	switch protocol {
	case "anthropic", "responses", "chat", "gemini", "text":
	default:
		return Result{}, errUnsupportedInput
	}
	if len(body) > maxRequestBytes {
		return Result{}, errBodyTooLarge
	}
	p, err := compilePolicy(policy)
	if err != nil {
		return Result{}, err
	}
	var value any
	if err = jsonDecode(body, &value); err != nil {
		return Result{}, errInvalidJSON
	}
	request := &requestMasker{engine: e, policy: p, hits: make(map[Hit]int), added: make(map[string]string), growth: maxRequestBytes - len(body)}
	if p.Personal {
		// Date validators and the memo key must use the same local year, even
		// if the request starts just before a calendar boundary.
		request.year = time.Now().Year()
	}
	switch root := value.(type) {
	case map[string]any:
		if protocol == "responses" && root["background"] == true {
			return Result{}, errUnsupportedInput
		}
		if protocol == "gemini" {
			for _, key := range []string{"cachedContent", "cached_content", "previousInteractionId", "previous_interaction_id"} {
				if root[key] != nil {
					return Result{}, errUnsupportedInput
				}
			}
		}
	case string:
		if protocol != "text" {
			return Result{}, errUnsupportedInput
		}
	default:
		return Result{}, errUnsupportedInput
	}
	e.recordTurn = protocol == "anthropic" && e.turns != nil
	if e.recordTurn {
		if err = request.replayTurns(value); err != nil {
			return Result{}, err
		}
	}
	value, changed, err := request.walk(value, false, false, 0)
	if err != nil {
		return Result{}, err
	}
	if e.detect != nil {
		value, err = request.detect(value)
		if err != nil {
			return Result{}, err
		}
		changed = request.changed
	}
	changed = changed || request.replayed
	result := Result{Body: body, Blocked: request.blocked}
	for hit, count := range request.hits {
		hit.Count = count
		result.Hits = append(result.Hits, hit)
	}
	sort.Slice(result.Hits, func(i, j int) bool { return result.Hits[i].Kind < result.Hits[j].Kind })
	if request.blocked {
		result.Body = nil
		return result, nil
	}
	if changed && request.usedRegular && e.systemNote != "" {
		value, err = injectPlaceholderNote(value, protocol, e.systemNote)
		if err != nil {
			return Result{}, err
		}
	}
	if changed {
		result.Body, err = json.Marshal(value)
		if err != nil {
			return Result{}, errInvalidJSON
		}
		if len(result.Body) > maxRequestBytes {
			return Result{}, errBodyTooLarge
		}
	}
	for key, value := range request.added {
		if err := e.addMapping(key, value); err != nil {
			return Result{}, err
		}
	}
	return result, nil
}

type requestMasker struct {
	engine                          *Engine
	policy                          compiledPolicy
	ruleKey                         *ruleCacheKey
	year                            int
	hits                            map[Hit]int
	added                           map[string]string
	mappingBytes, growth, scanBytes int
	blocked                         bool
	fields                          []*modelText
	deferredMatches                 int
	changed, usedRegular, replayed  bool
}

func (r *requestMasker) placeholder(value string, keyEligible bool) (string, error) {
	if keyEligible && r.policy.KeepKeyForm {
		if key := r.engine.keyAlias(value); key != "" {
			if accepted, err := r.reserveMapping(key, value); accepted || err != nil {
				return key, err
			}
		}
	}
	for i := range placeholderAttempts {
		key := r.engine.token(value, i)
		if accepted, err := r.reserveMapping(key, value); accepted || err != nil {
			r.usedRegular = accepted
			return key, err
		}
	}
	return "", errInvalidMapping
}

// reserveMapping distinguishes a token collision (try another token) from an
// exhausted request budget, and reuses an existing binding for the same value.
func (r *requestMasker) reserveMapping(key, value string) (bool, error) {
	if original, ok := r.added[key]; ok {
		return original == value, nil
	}
	if original, ok := r.engine.mappings[key]; ok {
		return original == value, nil
	}
	size := len(key) + len(value)
	if len(value) > maxMappingValueBytes || len(r.added)+len(r.engine.mappings) >= maxMappingEntries || r.mappingBytes+r.engine.mappingBytes+size > maxMappingTotalBytes {
		return false, errMappings
	}
	r.added[key] = value
	r.mappingBytes += size
	return true, nil
}

func (r *requestMasker) walk(value any, deep, schema bool, depth int) (any, bool, error) {
	if depth > maxJSONDepth {
		return nil, false, errBodyTooLarge
	}
	changed := false
	switch v := value.(type) {
	case map[string]any:
		if !deep && !schema {
			if unsupportedBlock(v) {
				if r.policy.rejectsAttachments() {
					return nil, false, errUnsupportedInput
				}
				// Attachments are not text: forward the block as it came
				// instead of masking inside it.
				return v, false, nil
			}
			if hasSignature(v) || opaqueBlock(v) {
				return v, false, nil
			}
		}
		for key, child := range v {
			if schema && key != "description" {
				_, edited, err := r.walk(child, false, true, depth+1)
				if err != nil {
					return nil, false, err
				}
				changed = changed || edited
				continue
			}
			if !deep && isOpaqueKey(key) {
				continue
			}
			if !deep && isSchemaKey(key) {
				_, edited, err := r.walk(child, false, true, depth+1)
				if err != nil {
					return nil, false, err
				}
				changed = changed || edited
				continue
			}
			childDeep := deep || toolPayload(v, key)
			if !deep && childDeep && (key == "content" || key == "output") {
				if blocks, ok := child.([]any); ok {
					result, edited, err := r.walkToolContent(blocks, depth)
					if err != nil {
						return nil, false, err
					}
					if edited {
						v[key] = result
						changed = true
					}
					continue
				}
			}
			kind := noRuleKind
			if r.policy.Secrets {
				kind = namedKind(key)
			}
			s, isString := child.(string)
			var label string
			if isString && r.policy.labelKind(key) != "" {
				label = key
			}
			if !childDeep && !isSelectedContentKey(key) && key != "description" && kind == noRuleKind && label == "" {
				continue
			}
			if isString {
				argument := kind == noRuleKind && label == "" && (key == "arguments" || key == "args" || key == "partial_json" || (deep && looksNested(s)))
				result, edited, err := r.maskString(s, kind, label, argument, depth+1)
				if err != nil {
					return nil, false, err
				}
				if edited {
					v[key] = result
					changed = true
				}
			} else {
				result, edited, err := r.walk(child, childDeep || kind != noRuleKind, false, depth+1)
				if err != nil {
					return nil, false, err
				}
				if edited {
					v[key] = result
					changed = true
				}
			}
		}
	case []any:
		for i, child := range v {
			result, edited, err := r.walk(child, deep, schema, depth+1)
			if err != nil {
				return nil, false, err
			}
			if edited {
				v[i] = result
				changed = true
			}
		}
	case string:
		if schema {
			return value, false, nil
		}
		return r.maskString(v, noRuleKind, "", deep && looksNested(v), depth+1)
	}
	return value, changed, nil
}

func looksNested(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) > 0 && (s[0] == '{' || s[0] == '[')
}

func (r *requestMasker) maskString(s string, kind ruleKind, label string, argument bool, depth int) (any, bool, error) {
	if argument {
		return r.maskArgument(s, depth)
	}
	before := len(r.fields)
	result, err := r.maskText(s, kind, label)
	if err != nil {
		return nil, false, err
	}
	if len(r.fields) != before {
		return r.fields[before], true, nil
	}
	return result, result != s, nil
}

func (r *requestMasker) maskArgument(s string, depth int) (any, bool, error) {
	if r.policy.allows(s) {
		return s, false, nil
	}
	if looksNested(s) {
		var v any
		decodeErr := jsonDecode([]byte(s), &v)
		if errors.Is(decodeErr, errDuplicateJSON) || errors.Is(decodeErr, errBodyTooLarge) {
			return nil, false, decodeErr
		}
		if decodeErr == nil {
			result, changed, err := r.walk(v, true, false, depth)
			if err != nil {
				return nil, false, err
			}
			if !changed {
				return s, false, nil
			}
			if r.engine.detect != nil {
				return &modelArgument{original: s, value: result}, true, nil
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return nil, false, errInvalidJSON
			}
			return string(encoded), true, nil
		}
	}
	return r.maskString(s, noRuleKind, "", false, depth)
}

func jsonDecode(body []byte, value *any) error {
	if !utf8.Valid(body) {
		return errInvalidJSON
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	decoded, err := decodeValue(decoder, 0)
	if err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errInvalidJSON
	}
	*value = decoded
	return nil
}

// Reject duplicate keys rather than scanning only the value Go kept and then
// forwarding an unchanged body whose upstream parser might read differently.
func decodeValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errBodyTooLarge
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, errInvalidJSON
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, errInvalidJSON
			}
			if _, duplicate := object[name]; duplicate {
				return nil, errDuplicateJSON
			}
			value, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			object[name] = value
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
			return nil, errInvalidJSON
		}
		return object, nil
	case json.Delim('['):
		array := make([]any, 0)
		for decoder.More() {
			value, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
			return nil, errInvalidJSON
		}
		return array, nil
	case json.Delim('}'), json.Delim(']'):
		return nil, errInvalidJSON
	default:
		return token, nil
	}
}

func toolPayload(object map[string]any, key string) bool {
	typ, _ := object["type"].(string)
	switch key {
	case "arguments", "args", "partial_json":
		return true
	case "input":
		return typ == "tool_use" || typ == "custom_tool_call"
	case "output":
		return typ == "function_call_output" || typ == "custom_tool_call_output"
	case "content":
		return typ == "tool_result" || object["role"] == "tool" || object["role"] == "function"
	case "response":
		_, ok := object["name"]
		return ok
	}
	return false
}

func isSelectedContentKey(key string) bool {
	switch key {
	case "system", "systemInstruction", "system_instruction", "instructions", "developer", "messages", "message", "contents", "content", "text", "output_text", "prompt", "query", "input", "output", "result", "response", "arguments", "partial_json", "function", "function_call", "functionCall", "functionResponse", "functionDeclarations", "function_declarations", "tool_calls", "tool_use", "tool_result", "tools", "functions", "parts", "candidates", "choices", "delta", "summary", "refusal", "prefix", "suffix", "search_query", "search_queries", "queries", "requests", "content_block", "item", "error", "generationConfig", "generation_config", "generationConfigOverride", "toolConfig", "tool_config", "output_config", "format", "response_format":
		return true
	}
	return false
}

func isOpaqueKey(key string) bool {
	switch key {
	case "signature", "thoughtSignature", "thought_signature", "encrypted_content", "ciphertext", "sealed_content", "encrypted_data":
		return true
	}
	return false
}

func hasSignature(object map[string]any) bool {
	if _, ok := object["thoughtSignature"].(string); ok {
		return true
	}
	if _, ok := object["thought_signature"].(string); ok {
		return true
	}
	return false
}

func opaqueBlock(object map[string]any) bool {
	typ, _ := object["type"].(string)
	switch typ {
	case "thinking", "thinking_delta", "signature_delta", "redacted_thinking", "compaction":
		return true
	}
	if typ == "reasoning" {
		_, sealed := object["encrypted_content"]
		return sealed
	}
	return object["thought"] == true
}

func isSchemaKey(key string) bool {
	switch key {
	case "schema", "json_schema", "input_schema", "parameters", "parametersJsonSchema", "parameters_json_schema", "responseSchema", "responseJsonSchema", "response_schema", "response_json_schema":
		return true
	}
	return false
}

// A tool result may carry protocol content blocks, but its ordinary JSON
// data is opaque to protocol type checks (it can legitimately name an image).
// Attachment blocks are forwarded unchanged or rejected by policy; text
// blocks are masked.
func (r *requestMasker) walkToolContent(blocks []any, depth int) (any, bool, error) {
	changed := false
	for i, block := range blocks {
		if object, ok := block.(map[string]any); ok && unsupportedBlock(object) {
			if r.policy.rejectsAttachments() {
				return nil, false, errUnsupportedInput
			}
			continue
		}
		result, edited, err := r.walk(block, true, false, depth+1)
		if err != nil {
			return nil, false, err
		}
		if edited {
			blocks[i] = result
			changed = true
		}
	}
	return blocks, changed, nil
}

// attachmentTypeBlock reports a protocol content block whose type is an
// image, file, audio, or video attachment.
func attachmentTypeBlock(object map[string]any) bool {
	typ, _ := object["type"].(string)
	switch typ {
	case "image", "image_url", "input_image", "file", "input_file", "file_data", "inline_data", "audio", "input_audio", "video", "input_video", "document", "computer_screenshot":
		return true
	}
	return false
}

func unsupportedBlock(object map[string]any) bool {
	if attachmentTypeBlock(object) {
		return true
	}
	for _, key := range []string{"inlineData", "inline_data", "fileData", "file_data", "image_url", "input_image", "image_data", "input_file", "input_audio", "audio_data", "input_video", "video_data", "file_id", "image_id", "audio_url"} {
		if _, ok := object[key]; ok {
			return true
		}
	}
	for _, key := range []string{"media_type", "mime_type", "mediaType", "mimeType"} {
		if media, ok := object[key].(string); ok {
			media = strings.ToLower(media)
			if strings.HasPrefix(media, "image/") || strings.HasPrefix(media, "audio/") || strings.HasPrefix(media, "video/") {
				return true
			}
		}
	}
	return false
}

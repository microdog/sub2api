package masking

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

const (
	maxPendingFrames   = 1024
	maxPendingStreams  = 1024
	maxStreamPathBytes = 1024
	oversizedPath      = "\x00"
	maxPendingBytes    = 2 << 20
	maxJSONDepth       = 128
)

// Writer restores JSON and streaming SSE without changing protocol structure.
// Like http.ResponseWriter, it is not safe for concurrent use.
type Writer struct {
	engine  *Engine
	dst     http.ResponseWriter
	body    []byte
	status  int
	mode    string
	err     error
	done    bool
	started bool
	budget  int

	scan        int
	lineStart   int
	pending     map[string]pendingDelta
	visible     int // pending public key prefixes already emitted to the client
	arguments   map[string]*argumentDelta
	queue       []*sseFrame
	queuedBytes int
}

var _ http.ResponseWriter = (*Writer)(nil)
var _ http.Flusher = (*Writer)(nil)

func (w *Writer) Header() http.Header { return w.dst.Header() }

func (w *Writer) WriteHeader(status int) {
	if w.status == 0 && !w.started && !w.done {
		w.status = status
	}
}

func (w *Writer) start() error {
	if w.mode != "" {
		return nil
	}
	if w.dst == nil || w.engine == nil {
		return errUnsupportedInput
	}
	header := w.dst.Header()
	for _, value := range header.Values("Content-Encoding") {
		if !strings.EqualFold(strings.TrimSpace(value), "identity") && strings.TrimSpace(value) != "" {
			return errUnsupportedInput
		}
	}
	if contentType := header.Get("Content-Type"); contentType != "" {
		mediaType, _, err := mime.ParseMediaType(contentType)
		switch {
		case err != nil:
			return errUnsupportedInput
		case mediaType == "text/event-stream":
			w.mode = "sse"
		case mediaType == "application/json", strings.HasSuffix(mediaType, "+json"):
			w.mode = "json"
		default:
			return errUnsupportedInput
		}
	} else {
		w.mode = "json"
	}
	header.Del("Content-Length")
	header.Del("ETag")
	return nil
}

// Write accepts upstream bytes. Complete SSE events are written immediately
// unless an incomplete placeholder or encoded tool argument is waiting for
// its next delta.
func (w *Writer) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.done {
		return 0, errors.New("masking: response writer already finished")
	}
	if err := w.start(); err != nil {
		w.err = err
		return 0, err
	}
	if w.mode == "json" {
		if len(p) > maxResponseBytes-len(w.body) {
			w.err = errBodyTooLarge
			return 0, w.err
		}
		w.body = append(w.body, p...)
		return len(p), nil
	}
	for offset := 0; offset < len(p); {
		n := min(len(p)-offset, maxEventBytes+1-len(w.body))
		w.body = append(w.body, p[offset:offset+n]...)
		offset += n
		if err := w.consumeFrames(); err != nil {
			w.err = err
			return 0, err
		}
		if len(w.body) > maxEventBytes {
			w.err = errBodyTooLarge
			return 0, w.err
		}
	}
	return len(p), nil
}

// Flush flushes the destination. Comment keepalives bypass waiting deltas.
// A destination flush error is retained and returned by Write or Finish.
func (w *Writer) Flush() {
	if w.err != nil || w.done {
		return
	}
	if err := w.start(); err != nil {
		w.err = err
		return
	}
	if w.mode == "sse" {
		w.commitHeader()
		w.err = w.flushDestination()
	}
}

func (w *Writer) flushDestination() error {
	controller := http.NewResponseController(w.dst)
	if err := controller.Flush(); !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

// Finish writes the transformed JSON body or drains outstanding SSE events.
// It is idempotent and returns destination, decoding and resolver errors.
func (w *Writer) Finish() error {
	if w.done {
		return w.err
	}
	w.done = true
	if w.err != nil {
		return w.err
	}
	if err := w.start(); err != nil {
		w.err = err
		return err
	}
	if w.mode == "sse" {
		if len(w.body) != 0 {
			w.err = w.handleFrame(w.body)
			w.body = nil
		}
		if w.err == nil {
			w.err = w.drain()
		}
	} else if len(w.body) != 0 {
		var value any
		if err := jsonDecode(w.body, &value); err != nil {
			w.err = errInvalidJSON
			return w.err
		}
		frame := sseFrame{}
		w.budget = maxResponseBytes
		if err := w.restoreRoot(&value, &frame, false); err != nil {
			w.err = err
			return err
		}
		output := w.body
		if frame.changed {
			var err error
			output, err = json.Marshal(value)
			if err != nil {
				w.err = errInvalidJSON
				return w.err
			}
		}
		if len(output) > maxResponseBytes {
			w.err = errBodyTooLarge
			return w.err
		}
		w.err = w.emit(output)
	}
	if w.err == nil && w.status != 0 && !w.started {
		w.dst.WriteHeader(w.status)
		w.started = true
	}
	return w.err
}

// Unresolved reports the bounded number of distinct unmapped placeholders
// left unchanged in the response.
func (w *Writer) Unresolved() int { return w.engine.unresolvedCount() }

func (w *Writer) commitHeader() {
	if !w.started {
		if w.status != 0 {
			w.dst.WriteHeader(w.status)
		}
		w.started = true
	}
}

func (w *Writer) emit(p []byte) error {
	w.commitHeader()
	n, err := w.dst.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

// consumeFrames scans each byte once even when writes split every byte. SSE
// permits CR, LF and CRLF, and the line terminator can straddle Write calls.
func (w *Writer) consumeFrames() error {
	for w.scan < len(w.body) {
		c := w.body[w.scan]
		if c != '\n' && c != '\r' {
			w.scan++
			continue
		}
		end := w.scan + 1
		if c == '\r' {
			if end == len(w.body) {
				break
			}
			if w.body[end] == '\n' {
				end++
			}
		}
		if w.scan == w.lineStart {
			if err := w.handleFrame(w.body[:end]); err != nil {
				return err
			}
			w.body = w.body[end:]
			w.scan, w.lineStart = 0, 0
		} else {
			w.scan, w.lineStart = end, end
		}
	}
	return nil
}

type sseFrame struct {
	raw        []byte
	value      any
	changed    bool
	start, end int // range of data lines in raw
	endings    string
	growth     int
	queued     bool
}

func (f *sseFrame) retainedBytes() int {
	// The frame owns the raw bytes and a decoded tree. Reserve a second
	// raw-sized allowance for decoded fields, plus restored value growth.
	return 2*len(f.raw) + max(0, f.growth)
}

func (w *Writer) changedField(frame *sseFrame, delta int) {
	before := frame.retainedBytes()
	frame.changed = true
	frame.growth += delta
	if frame.queued {
		w.queuedBytes += frame.retainedBytes() - before
	}
}

func (w *Writer) waiting() int { return len(w.pending) + len(w.arguments) }

type pendingDelta struct {
	text string
	sent int // leading bytes of a provider prefix already visible downstream
	set  func(string)
}

func (w *Writer) handleFrame(raw []byte) error {
	if len(raw) > maxEventBytes {
		return errBodyTooLarge
	}
	frame := &sseFrame{raw: raw, start: -1}
	var payload []byte
	for offset := 0; offset < len(raw); {
		line := raw[offset:]
		n := bytes.IndexAny(line, "\r\n")
		if n < 0 {
			n = len(line)
		}
		end := offset + n
		if end < len(raw) {
			end++
			if raw[end-1] == '\r' && end < len(raw) && raw[end] == '\n' {
				end++
			}
		}
		line = line[:n]
		if bytes.Equal(line, []byte("data")) || bytes.HasPrefix(line, []byte("data:")) {
			if frame.start < 0 {
				frame.start = offset
				frame.endings = string(raw[offset+n : end])
			} else {
				payload = append(payload, '\n')
			}
			frame.end = end
			if len(line) > 4 {
				payload = append(payload, bytes.TrimPrefix(line[5:], []byte(" "))...)
			}
		}
		offset = end
	}
	if frame.start < 0 && commentOnly(raw) {
		if err := w.emit(raw); err != nil {
			return err
		}
		return w.flushDestination()
	}
	if frame.start >= 0 && len(bytes.TrimSpace(payload)) != 0 && !bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
		if err := jsonDecode(payload, &frame.value); err != nil {
			return errInvalidJSON
		}
		w.budget = maxEventBytes
		if err := w.restoreRoot(&frame.value, frame, true); err != nil {
			return err
		}
	}
	if frame.start >= 0 && bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
		if err := w.drain(); err != nil {
			return err
		}
	}
	if len(w.queue) == 0 && w.waiting() == w.visible {
		return w.emitFrame(frame)
	}
	if len(w.queue) >= maxPendingFrames || w.queuedBytes+frame.retainedBytes() > maxPendingBytes {
		return errBodyTooLarge
	}
	frame.raw = bytes.Clone(raw)
	frame.queued = true
	w.queue = append(w.queue, frame)
	w.queuedBytes += frame.retainedBytes()
	if w.waiting() == w.visible {
		return w.flushQueue()
	}
	return nil
}

func commentOnly(raw []byte) bool {
	comment := false
	for len(raw) != 0 {
		n := bytes.IndexAny(raw, "\r\n")
		if n < 0 {
			n = len(raw)
		}
		if n > 0 {
			if raw[0] != ':' {
				return false
			}
			comment = true
		}
		raw = bytes.TrimLeft(raw[n:], "\r\n")
	}
	return comment
}

func (w *Writer) emitFrame(frame *sseFrame) error {
	if !frame.changed {
		return w.emit(frame.raw)
	}
	payload, err := json.Marshal(frame.value)
	if err != nil {
		return errInvalidJSON
	}
	if len(frame.raw)-frame.end+frame.start+len(payload)+len(frame.endings)+6 > maxEventBytes {
		return errBodyTooLarge
	}
	out := make([]byte, 0, len(frame.raw)-frame.end+frame.start+len(payload)+len(frame.endings)+6)
	out = append(out, frame.raw[:frame.start]...)
	out = append(out, "data: "...)
	out = append(out, payload...)
	out = append(out, frame.endings...)
	// Preserve non-data fields interleaved with multiline data.
	for remaining := frame.raw[frame.start:frame.end]; len(remaining) != 0; {
		n := bytes.IndexAny(remaining, "\r\n")
		if n < 0 {
			n = len(remaining)
		}
		end := n
		if end < len(remaining) {
			end++
			if remaining[n] == '\r' && end < len(remaining) && remaining[end] == '\n' {
				end++
			}
		}
		if !bytes.Equal(remaining[:n], []byte("data")) && !bytes.HasPrefix(remaining[:n], []byte("data:")) {
			out = append(out, remaining[:end]...)
		}
		remaining = remaining[end:]
	}
	out = append(out, frame.raw[frame.end:]...)
	return w.emit(out)
}

func (w *Writer) drain() error {
	for _, arg := range w.arguments {
		w.budget = maxEventBytes
		if err := w.finishArgument(arg); err != nil {
			return err
		}
	}
	clear(w.arguments)
	// A suffix may contain a complete token after an unfinished prefix.
	// With no future delta, restore what can be matched and retain the rest.
	for _, p := range w.pending {
		if p.sent == len(p.text) {
			continue
		}
		text, err := w.engine.restoreTextWithLimit(p.text, false, len(p.text)+maxEventBytes)
		if err != nil {
			return err
		}
		p.set(text[p.sent:])
	}
	clear(w.pending)
	w.visible = 0
	return w.flushQueue()
}

func (w *Writer) flushQueue() error {
	if w.queuedBytes > maxPendingBytes {
		return errBodyTooLarge
	}
	for _, frame := range w.queue {
		if err := w.emitFrame(frame); err != nil {
			return err
		}
	}
	clear(w.queue)
	w.queue = w.queue[:0]
	w.queuedBytes = 0
	return nil
}

func (w *Writer) memberPath(path, key string) string {
	if w.mode != "sse" {
		return ""
	}
	if path == oversizedPath || len(path)+len(key)+5 > maxStreamPathBytes {
		return oversizedPath
	}
	return path + strconv.Itoa(len(key)) + ":" + key
}

func (w *Writer) restoreRoot(value *any, frame *sseFrame, stream bool) error {
	if text, ok := (*value).(string); ok {
		return w.restoreString(text, "", false, false, func(s string) {
			if s != text {
				w.changedField(frame, len(s)-len(text))
				*value = s
			}
		}, nil)
	}
	if obj, ok := (*value).(map[string]any); ok && stream {
		if _, gemini := obj["candidates"]; gemini {
			return w.restore(*value, frame, "gemini", "", false, true, 0)
		}
	}
	return w.restore(*value, frame, "", "", false, false, 0)
}

func (w *Writer) restore(value any, frame *sseFrame, path, container string, deep, delta bool, depth int) error {
	if depth > maxJSONDepth {
		return errBodyTooLarge
	}
	switch v := value.(type) {
	case map[string]any:
		if !deep && (hasSignature(v) || opaqueBlock(v)) {
			return nil
		}
		typ, _ := v["type"].(string)
		if depth == 0 && typ != "" {
			path = w.memberPath(path, typ)
		}
		for _, key := range []string{"output_index", "content_index", "index", "item_id", "call_id"} {
			if id, ok := v[key].(json.Number); ok {
				path = w.memberPath(path, key+"="+string(id))
			}
			if id, ok := v[key].(string); ok {
				path = w.memberPath(path, key+"="+id)
			}
		}
		for key, child := range v {
			if !deep && isOpaqueKey(key) {
				continue
			}
			if !deep && isSchemaKey(key) {
				if err := w.restoreSchema(child, frame, depth+1); err != nil {
					return err
				}
				continue
			}
			embedded := key == "arguments" || key == "partial_json" || (key == "delta" && typ == "response.function_call_arguments.delta")
			childDeep := deep || toolPayload(v, key) || embedded
			if !childDeep && !isSelectedContentKey(key) && key != "description" {
				continue
			}
			childDelta := delta || key == "delta" || (container == "choices" && depth == 2 && key == "text")
			if key == "functionCall" || key == "functionResponse" {
				childDelta = false
			}
			childPath := w.memberPath(path, key)
			if text, ok := child.(string); ok {
				set := func(s string) {
					if s != text {
						w.changedField(frame, len(s)-len(text))
						text = s
						v[key] = s
					}
				}
				if !childDelta && (embedded || childDeep) && looksNested(text) {
					arg, err := w.restoreArgument(text, depth+1, false)
					if err != nil {
						return err
					}
					set(arg)
				} else if err := w.restoreString(text, childPath, childDelta, embedded, set, func(s string) { set(text + s) }); err != nil {
					return err
				}
			} else if err := w.restore(child, frame, childPath, key, childDeep, childDelta, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range v {
			indexed := false
			if obj, ok := child.(map[string]any); ok {
				_, indexed = obj["index"].(json.Number)
			}
			childPath := path
			if !indexed {
				childPath = w.memberPath(path, strconv.Itoa(i))
			}
			if text, ok := child.(string); ok {
				set := func(s string) {
					if s != text {
						w.changedField(frame, len(s)-len(text))
						text = s
						v[i] = s
					}
				}
				if deep && !delta && looksNested(text) {
					arg, err := w.restoreArgument(text, depth+1, false)
					if err != nil {
						return err
					}
					set(arg)
				} else if err := w.restoreString(text, childPath, delta, false, set, func(s string) { set(text + s) }); err != nil {
					return err
				}
			} else if err := w.restore(child, frame, childPath, container, deep, delta, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Writer) restoreSchema(value any, frame *sseFrame, depth int) error {
	if depth > maxJSONDepth {
		return errBodyTooLarge
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "description" {
				if text, ok := child.(string); ok {
					if err := w.restoreString(text, "", false, false, func(s string) {
						if s != text {
							w.changedField(frame, len(s)-len(text))
							v[key] = s
						}
					}, nil); err != nil {
						return err
					}
				}
			} else if err := w.restoreSchema(child, frame, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := w.restoreSchema(child, frame, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Writer) restoreArgument(text string, depth int, strict bool) (string, error) {
	var data any
	if err := jsonDecode([]byte(text), &data); err != nil {
		if strict || errors.Is(err, errDuplicateJSON) || errors.Is(err, errBodyTooLarge) {
			return "", err
		}
		out, err := w.engine.restoreTextWithLimit(text, false, len(text)+w.budget)
		w.budget -= max(0, len(out)-len(text))
		return out, err
	}
	frame := sseFrame{}
	if s, ok := data.(string); ok {
		if err := w.restoreString(s, "", false, false, func(value string) { data = value; frame.changed = value != s }, nil); err != nil {
			return "", err
		}
	} else if err := w.restore(data, &frame, "", "", true, false, depth); err != nil {
		return "", err
	}
	if !frame.changed {
		return text, nil
	}
	out, err := json.Marshal(data)
	if err != nil {
		return "", errInvalidJSON
	}
	// Keep legal JSON whitespace around the value so an independently
	// streamed leading or trailing whitespace fragment agrees with a snapshot.
	start := len(text) - len(strings.TrimLeft(text, " \t\r\n"))
	end := len(strings.TrimRight(text, " \t\r\n"))
	w.budget -= max(0, len(out)-(end-start))
	if w.budget < 0 {
		return "", errBodyTooLarge
	}
	return text[:start] + string(out) + text[end:], nil
}

func (w *Writer) restoreString(text, path string, delta, embedded bool, set, appendSuffix func(string)) error {
	stream := delta && w.mode == "sse"
	sent := 0
	if stream {
		if path == oversizedPath {
			return errBodyTooLarge
		}
		if embedded {
			return w.acceptArgument(path, text, set)
		}
		if p, ok := w.pending[path]; ok {
			text = p.text + text
			sent = p.sent
			if sent == len(p.text) {
				w.visible--
			}
			delete(w.pending, path)
		}
	}
	restored, pending, err := w.engine.restoreTextPrefix(text, embedded, stream, len(text)+w.budget)
	if err != nil {
		return err
	}
	w.budget -= max(0, len(restored)-(len(text)-len(pending)))
	if w.budget < 0 {
		return errBodyTooLarge
	}
	if pending != "" {
		if w.waiting() >= maxPendingStreams {
			return errBodyTooLarge
		}
		if w.pending == nil {
			w.pending = make(map[string]pendingDelta)
		}
		// A delta ending in ordinary prose ("this", "looking", …) can
		// end in the beginning of a provider prefix. Those bytes cannot
		// change when restored. Retain lookbehind, not the frame or queue.
		p := pendingDelta{text: strings.Clone(pending), sent: max(0, sent-len(restored))}
		if publicKeyPrefix(pending) {
			w.visible++
			p.sent = len(pending)
			if restored == text[:len(text)-len(pending)] {
				restored = text
			} else {
				restored += pending
			}
		} else {
			p.set = appendSuffix
		}
		w.pending[path] = p
	}
	set(restored[min(sent, len(restored)):])
	return nil
}

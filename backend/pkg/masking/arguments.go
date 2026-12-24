package masking

import (
	"strings"
	"unicode/utf8"
)

// An encoded argument may contain JSON encoded again inside one of its
// string values. We cannot decide how many escaping layers a placeholder
// needs from a single fragment. Collect only this call's argument until it
// is complete, then use exactly the same restoration as the final snapshot.
type argumentDelta struct {
	pieces []argumentPiece
	size   int
	depth  int

	started, quoted, escape, scalar bool
}

type argumentPiece struct {
	text string
	set  func(string)
}

// complete scans each argument byte at most once. This only finds the end of
// the candidate JSON value; the actual JSON decoder still validates it.
func (a *argumentDelta) complete(text string) bool {
	if a.scalar {
		return false // scalars without a delimiter are parsed at stream end
	}
	for i := range len(text) {
		b := text[i]
		if !a.started {
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				continue
			}
			a.started = true
			if b != '{' && b != '[' && b != '"' {
				a.scalar = true
				return false
			}
		}
		if a.quoted {
			switch {
			case a.escape:
				a.escape = false
			case b == '\\':
				a.escape = true
			case b == '"':
				a.quoted = false
				if a.depth == 0 {
					return true
				}
			}
			continue
		}
		switch b {
		case '"':
			a.quoted = true
		case '{', '[':
			a.depth++
		case '}', ']':
			a.depth--
			if a.depth == 0 {
				return true
			}
		}
	}
	return false
}

func (w *Writer) acceptArgument(path, text string, set func(string)) error {
	a := w.arguments[path]
	if a == nil {
		if strings.TrimSpace(text) == "" {
			return nil
		}
		a = new(argumentDelta)
		if a.complete(text) {
			restored, err := w.restoreArgument(text, 0, true)
			if err != nil {
				return err
			}
			set(restored)
			return nil
		}
		if w.waiting() >= maxPendingStreams {
			return errBodyTooLarge
		}
		if w.arguments == nil {
			w.arguments = make(map[string]*argumentDelta)
		}
		w.arguments[path] = a
	} else if text == "" {
		return nil
	} else if a.complete(text) {
		delete(w.arguments, path)
		if err := a.add(text, set); err != nil {
			return err
		}
		return w.finishArgument(a)
	}
	return a.add(text, set)
}

func (a *argumentDelta) add(text string, set func(string)) error {
	if len(a.pieces) >= maxPendingFrames || a.size+len(text) > maxPendingBytes/2 {
		return errBodyTooLarge
	}
	a.size += len(text)
	a.pieces = append(a.pieces, argumentPiece{text, set})
	return nil
}

func (w *Writer) finishArgument(a *argumentDelta) error {
	var original strings.Builder
	original.Grow(a.size)
	for _, piece := range a.pieces {
		_, _ = original.WriteString(piece.text)
	}
	restored, err := w.restoreArgument(original.String(), 0, true)
	if err != nil || restored == original.String() {
		return err
	}
	// Preserve all event metadata and the concatenated argument. Individual
	// pieces need not be valid argument JSON, but each event string must be
	// valid UTF-8, including on boundaries moved by replacing a placeholder.
	for i, piece := range a.pieces {
		n := len(restored)
		if i+1 < len(a.pieces) && n > len(piece.text) {
			n = len(piece.text)
			for n > 0 && !utf8.RuneStart(restored[n]) {
				n--
			}
		}
		piece.set(restored[:n])
		restored = restored[n:]
	}
	return nil
}

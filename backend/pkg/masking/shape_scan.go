package masking

// scanPlaceholders reads input once, never scans emitted originals, and leaves
// a possible stream prefix untouched for the caller to combine with the next
// delta. Unverified candidates can contain a real placeholder, so only a
// consumed match advances all the way to its end.
func scanPlaceholders(text string, stream bool, visit func(start, end int, kind placeholderKind) (bool, error)) (int, error) {
	for start := 0; start < len(text); {
		c := text[start]
		kind := aliasPlaceholder
		var n int
		var pending bool
		if c == '_' {
			var p ordinaryPlaceholder
			p, pending = ordinaryPlaceholderPrefix(text[start:])
			n, kind = p.length(), p.kind
		} else if c < byte(len(keyForms)) && len(keyForms[c]) != 0 {
			n, pending = keyAliasPrefix(text[start:], stream)
		}
		if stream && pending {
			return start, nil
		}
		next := start + 1
		if n != 0 {
			end := start + n
			consumed, err := visit(start, end, kind)
			if err != nil {
				return 0, err
			}
			if consumed {
				next = end
			}
		}
		start = next
	}
	return len(text), nil
}

func (r *requestMasker) protectedSpans(text string) ([][]int, error) {
	var spans [][]int
	_, err := scanPlaceholders(text, false, func(start, end int, kind placeholderKind) (bool, error) {
		if kind != legacyPlaceholder {
			key := text[start:end]
			if _, ok := r.added[key]; !ok {
				if _, known := r.engine.mappings[key]; !known {
					if r.engine.resolve == nil {
						return false, nil
					}
					value, err := r.engine.resolveValue(key, false)
					if value == key || err != nil {
						return false, err
					}
				}
			}
		}
		if len(spans) == maxMatches {
			return false, errBodyTooLarge
		}
		spans = append(spans, []int{start, end})
		return true, nil
	})
	return spans, err
}

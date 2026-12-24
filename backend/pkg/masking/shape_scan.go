package masking

// scanPlaceholders reads input once, never scans emitted originals, and leaves
// a possible stream prefix untouched for the caller to combine with the next
// delta. Unverified aliases can contain a real placeholder, so only a
// consumed match advances all the way to its end.
func scanPlaceholders(text string, stream bool, visit func(start, end int, shaped bool) (bool, error)) (int, error) {
	for start := 0; start < len(text); {
		c := text[start]
		shaped := c != '_'
		if shaped && (c >= byte(len(keyForms)) || len(keyForms[c]) == 0) {
			start++
			continue
		}
		var n int
		var pending bool
		if shaped {
			n, pending = keyAliasPrefix(text[start:], stream)
		} else {
			n, pending = regularPrefix(text[start:], stream)
		}
		if pending {
			return start, nil
		}
		next := start + 1
		if n != 0 {
			end := start + n
			consumed, err := visit(start, end, shaped)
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

func regularPrefix(text string, stream bool) (n int, pending bool) {
	if len(text) == 1 {
		return 0, stream
	}
	if text[1] != '_' {
		return 0, false
	}
	rest := text[2:]
	const digestLen = 64
	const maxTagLen = 32
	for i := 0; i < len(rest) && i <= maxTagLen; i++ {
		c := rest[i]
		if c == '_' && i != 0 {
			body := rest[i+1:]
			j := 0
			for j < min(len(body), digestLen) && hexByte(body[j]) {
				j++
			}
			if j == digestLen {
				for j < min(len(body), digestLen+2) && body[j] == '_' {
					j++
				}
			}
			if j == digestLen+2 {
				return 2 + i + 1 + j, false
			}
			pending = pending || stream && j == len(body)
		}
		if !alnumByte(c) && c != '_' && c != '-' {
			return 0, pending
		}
	}
	return 0, pending || stream && len(rest) <= maxTagLen
}

func (r *requestMasker) protectedSpans(text string) ([][]int, error) {
	var spans [][]int
	_, err := scanPlaceholders(text, false, func(start, end int, shaped bool) (bool, error) {
		if shaped {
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

package masking

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

// Deferred nodes keep each occurrence attached to its original JSON location,
// including decoded argument strings, independently of map iteration order.
type modelText struct {
	original     string
	candidates   []span
	placeholders [][]int
	masked       string
}

type modelArgument struct {
	original string
	value    any
}

func (f *modelText) input() string {
	var protected []span
	for _, s := range f.candidates {
		if s.action == "mask" {
			if s.start == 0 && s.end == len(f.original) {
				return ""
			}
			protected = append(protected, s)
		}
	}
	for _, p := range f.placeholders {
		if p[0] == 0 && p[1] == len(f.original) {
			return ""
		}
		protected = append(protected, span{start: p[0], end: p[1]})
	}
	if len(protected) == 0 {
		return f.original
	}
	sort.Slice(protected, func(i, j int) bool { return protected[i].start < protected[j].start })
	merged := protected[:0]
	for _, s := range protected {
		if len(merged) != 0 && s.start <= merged[len(merged)-1].end {
			merged[len(merged)-1].end = max(merged[len(merged)-1].end, s.end)
		} else {
			merged = append(merged, s)
		}
	}
	if len(merged) == 1 && merged[0].start == 0 && merged[0].end == len(f.original) {
		return ""
	}
	var neutral strings.Builder
	neutral.Grow(len(f.original))
	cursor := 0
	for _, s := range merged {
		_, _ = neutral.WriteString(f.original[cursor:s.start])
		for range s.end - s.start {
			_ = neutral.WriteByte(' ')
		}
		cursor = s.end
	}
	_, _ = neutral.WriteString(f.original[cursor:])
	return neutral.String()
}

func (r *requestMasker) detect(value any) (any, error) {
	if !r.blocked {
		var inputs []string
		var fields []*modelText
		for _, field := range r.fields {
			input := field.input()
			if strings.TrimSpace(input) == "" {
				continue
			}
			inputs = append(inputs, input)
			fields = append(fields, field)
		}
		if len(inputs) != 0 {
			outputs, err := r.engine.detect(inputs)
			if err != nil || len(outputs) != len(fields) {
				return nil, ErrDetection
			}
			// Validate the complete response before applying any model output.
			// Diagnostics deliberately exclude provider errors and request text.
			for i, detections := range outputs {
				field := fields[i]
				if len(detections) > maxMatches-len(field.candidates) {
					return nil, ErrDetection
				}
				for _, d := range detections {
					if d.Start < 0 || d.End <= d.Start || d.End > len(field.original) ||
						len(d.Kind) > 32 || !kindPattern.MatchString(d.Kind) || !textBoundary(field.original, d.Start) || !textBoundary(field.original, d.End) {
						return nil, ErrDetection
					}
					if enabled, specified := r.policy.Kinds[d.Kind]; specified && !enabled {
						continue
					}
					if excluded, err := r.excluded(field.original[d.Start:d.End], d.Kind); err != nil {
						return nil, err
					} else if excluded {
						continue
					}
					// A detection confined to an existing placeholder is inert.
					p := sort.Search(len(field.placeholders), func(i int) bool { return field.placeholders[i][1] > d.Start })
					if p < len(field.placeholders) && field.placeholders[p][0] <= d.Start && field.placeholders[p][1] >= d.End {
						continue
					}
					action := r.policy.actions[d.Kind]
					if action == "" {
						action = "mask"
					}
					field.candidates = append(field.candidates, span{start: d.Start, end: d.End, kind: d.Kind, action: action})
					if action == "block" {
						r.blocked = true
					}
				}
			}
		}
	}
	for _, field := range r.fields {
		masked, err := r.applyText(field.original, field.candidates, field.placeholders)
		if err != nil {
			return nil, err
		}
		field.masked = masked
	}
	if r.blocked {
		return value, nil
	}
	resolved, changed, err := resolveModelValue(value)
	r.changed = changed
	return resolved, err
}

func textBoundary(text string, offset int) bool {
	return offset == len(text) || utf8.RuneStart(text[offset])
}

func resolveModelValue(value any) (any, bool, error) {
	switch v := value.(type) {
	case *modelText:
		return v.masked, v.masked != v.original, nil
	case *modelArgument:
		resolved, changed, err := resolveModelValue(v.value)
		if err != nil || !changed {
			return v.original, false, err
		}
		encoded, err := json.Marshal(resolved)
		if err != nil {
			return nil, false, errInvalidJSON
		}
		if len(encoded) > maxRequestBytes {
			return nil, false, errBodyTooLarge
		}
		return string(encoded), true, nil
	case map[string]any:
		changed := false
		for key, child := range v {
			resolved, edited, err := resolveModelValue(child)
			if err != nil {
				return nil, false, err
			}
			if edited {
				changed = true
			}
			// Deferred nodes must also be replaced when their text is unchanged.
			v[key] = resolved
		}
		return v, changed, nil
	case []any:
		changed := false
		for i, child := range v {
			resolved, edited, err := resolveModelValue(child)
			if err != nil {
				return nil, false, err
			}
			changed = changed || edited
			v[i] = resolved
		}
		return v, changed, nil
	}
	return value, false, nil
}

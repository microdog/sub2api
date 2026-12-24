package masking

// Consume the entire token-shaped value after a recognized prefix. Fixed-size
// formats are validated separately, so an overlong value receives one ordinary
// placeholder instead of leaving its suffix visible.
func scanAPIKeys(text string, _ int, emit func(int, int) error) error {
	for position, matches := 0, 0; position < len(text); matches++ {
		match := apiKeyRE.FindStringIndex(text[position:])
		if match == nil {
			return nil
		}
		if matches == maxMatches {
			return errBodyTooLarge
		}
		start, end := position+match[0], position+match[1]
		for end < len(text) && (alnumByte(text[end]) || text[end] == '-' || text[end] == '_') {
			end++
		}
		if err := emit(start, end); err != nil {
			return err
		}
		position = end
	}
	return nil
}

package masking

func injectPlaceholderNote(value any, protocol, note string) (any, error) {
	instruction := func(current string) string {
		if current == "" {
			return note
		}
		return current + "\n\n" + note
	}
	switch protocol {
	case "text":
		text, ok := value.(string)
		if !ok {
			return nil, errUnsupportedInput
		}
		if text == "" {
			return note, nil
		}
		return note + "\n\n" + text, nil
	case "anthropic":
		root, ok := value.(map[string]any)
		if !ok {
			return nil, errUnsupportedInput
		}
		switch system := root["system"].(type) {
		case nil:
			root["system"] = note
		case string:
			root["system"] = instruction(system)
		case []any:
			root["system"] = append(system, map[string]any{"type": "text", "text": note})
		default:
			return nil, errUnsupportedInput
		}
		return root, nil
	case "chat":
		return injectChatNote(value, note, instruction)
	case "responses":
		root, ok := value.(map[string]any)
		if !ok {
			return nil, errUnsupportedInput
		}
		if current, ok := root["instructions"].(string); ok {
			root["instructions"] = instruction(current)
		} else if root["instructions"] == nil {
			root["instructions"] = note
		} else {
			return nil, errUnsupportedInput
		}
		return root, nil
	case "gemini":
		return injectGeminiNote(value, note, instruction)
	default:
		return nil, errUnsupportedInput
	}
}

func injectChatNote(value any, note string, instruction func(string) string) (any, error) {
	root, ok := value.(map[string]any)
	if !ok {
		return nil, errUnsupportedInput
	}
	messages, ok := root["messages"].([]any)
	if !ok {
		return nil, errUnsupportedInput
	}
	for _, value := range messages {
		message, ok := value.(map[string]any)
		if !ok {
			continue
		}
		role, _ := message["role"].(string)
		if role != "system" {
			continue
		}
		switch content := message["content"].(type) {
		case nil:
			message["content"] = note
		case string:
			message["content"] = instruction(content)
		case []any:
			message["content"] = append(content, map[string]any{"type": "text", "text": note})
		default:
			return nil, errUnsupportedInput
		}
		return root, nil
	}
	root["messages"] = append([]any{map[string]any{"role": "system", "content": note}}, messages...)
	return root, nil
}

func injectGeminiNote(value any, note string, instruction func(string) string) (any, error) {
	root, ok := value.(map[string]any)
	if !ok {
		return nil, errUnsupportedInput
	}
	key := "systemInstruction"
	if root[key] == nil {
		key = "system_instruction"
	}
	if root[key] == nil {
		root[key] = map[string]any{"parts": []any{map[string]any{"text": note}}}
		return root, nil
	}
	instructionValue, ok := root[key].(map[string]any)
	if !ok {
		return nil, errUnsupportedInput
	}
	parts, ok := instructionValue["parts"].([]any)
	if !ok {
		return nil, errUnsupportedInput
	}
	for _, value := range parts {
		part, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if text, ok := part["text"].(string); ok {
			part["text"] = instruction(text)
			return root, nil
		}
	}
	instructionValue["parts"] = append(parts, map[string]any{"text": note})
	return root, nil
}

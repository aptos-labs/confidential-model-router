package main

// structuredOutputParam returns the request parameter that asks the engine
// for structured output, or "" when the request asks for none. vLLM turns
// structured output on for a response_format other than "text", for
// structured_outputs, for a tool_choice that forces a tool call ("required"
// or a named function), and for a tool whose function sets strict. vLLM's
// request validation reads values such as "true" or 1 as a true strict, so
// any strict other than false or null counts. A null value asks for nothing.
func structuredOutputParam(body map[string]any) string {
	if format, ok := body["response_format"]; ok && format != nil {
		if object, isObject := format.(map[string]any); !isObject || object["type"] != "text" {
			return "response_format"
		}
	}
	if value, ok := body["structured_outputs"]; ok && value != nil {
		return "structured_outputs"
	}
	switch choice := body["tool_choice"].(type) {
	case nil:
	case string:
		if choice == "required" {
			return "tool_choice"
		}
	default:
		return "tool_choice"
	}
	if tools, ok := body["tools"].([]any); ok {
		for _, tool := range tools {
			entry, _ := tool.(map[string]any)
			function, _ := entry["function"].(map[string]any)
			if strict, set := function["strict"]; set && strict != nil && strict != false {
				return "tools"
			}
		}
	}
	return ""
}

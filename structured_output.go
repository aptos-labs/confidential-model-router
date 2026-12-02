package main

// structuredOutputPaths are the routes whose fields structuredOutputParam
// reads. A model that refuses structured output is served on these routes
// only, so that a route with other fields cannot reach it.
var structuredOutputPaths = map[string]bool{
	"/v1/chat/completions": true,
	"/v1/completions":      true,
}

// structuredOutputParam returns the request parameter that asks the engine
// for structured output, or "" when the request asks for none. vLLM turns
// structured output on for a response_format other than "text", for
// structured_outputs, and for a tool_choice that forces a tool call
// ("required" or a named function). A null value asks for nothing.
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
	return ""
}

// stripToolStrict removes "strict" from the function of each tool. It reports
// whether a removed value was other than false or null. vLLM also turns
// structured output on for a tool whose function sets strict, and its request
// validation reads values such as "true" or 1 as true. Without strict, the
// tool call still works, but the engine does not enforce the argument schema.
func stripToolStrict(body map[string]any) bool {
	tools, _ := body["tools"].([]any)
	stripped := false
	for _, tool := range tools {
		entry, _ := tool.(map[string]any)
		function, _ := entry["function"].(map[string]any)
		if strict, set := function["strict"]; set {
			delete(function, "strict")
			if strict != nil && strict != false {
				stripped = true
			}
		}
	}
	return stripped
}

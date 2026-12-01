package main

import "testing"

func TestStructuredOutputParam(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"plain chat", `{"model":"m","messages":[]}`, ""},
		{"text format", `{"response_format":{"type":"text"}}`, ""},
		{"null format", `{"response_format":null}`, ""},
		{"json object", `{"response_format":{"type":"json_object"}}`, "response_format"},
		{"json schema", `{"response_format":{"type":"json_schema","json_schema":{"name":"a","schema":{}}}}`, "response_format"},
		{"structural tag", `{"response_format":{"type":"structural_tag","format":{}}}`, "response_format"},
		{"format without type", `{"response_format":{}}`, "response_format"},
		{"format not an object", `{"response_format":"json_object"}`, "response_format"},
		{"structured outputs", `{"structured_outputs":{"regex":"a+"}}`, "structured_outputs"},
		{"empty structured outputs", `{"structured_outputs":{}}`, "structured_outputs"},
		{"null structured outputs", `{"structured_outputs":null}`, ""},
		{"tool choice auto", `{"tool_choice":"auto"}`, ""},
		{"tool choice none", `{"tool_choice":"none"}`, ""},
		{"null tool choice", `{"tool_choice":null}`, ""},
		{"tool choice required", `{"tool_choice":"required"}`, "tool_choice"},
		{"named tool", `{"tool_choice":{"type":"function","function":{"name":"f"}}}`, "tool_choice"},
		{"plain tools", `{"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"auto"}`, ""},
		{"strict false", `{"tools":[{"type":"function","function":{"name":"f","strict":false}}]}`, ""},
		{"strict null", `{"tools":[{"type":"function","function":{"name":"f","strict":null}}]}`, ""},
		{"strict tool", `{"tools":[{"type":"function","function":{"name":"f"}},{"type":"function","function":{"name":"g","strict":true}}],"tool_choice":"auto"}`, "tools"},
		{"strict as text", `{"tools":[{"type":"function","function":{"name":"f","strict":"true"}}]}`, "tools"},
		{"strict as number", `{"tools":[{"type":"function","function":{"name":"f","strict":1}}]}`, "tools"},
		{"malformed tools", `{"tools":["f",{"function":"g"}]}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := decodeJSONBody([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if got := structuredOutputParam(body); got != tc.want {
				t.Fatalf("structuredOutputParam(%s) = %q, want %q", tc.body, got, tc.want)
			}
		})
	}
}

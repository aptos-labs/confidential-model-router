package main

import (
	"encoding/json"
	"testing"

	"github.com/tinfoilsh/confidential-model-router/config"
)

// The shipped config must keep the setting on glm-5.3. YAML ignores an
// unknown key, so a typo would turn the rule off without an error.
func TestShippedConfigRefusesStructuredOutputForGLM(t *testing.T) {
	cfg, err := config.FromBytes(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if glm, ok := cfg.Models["glm-5.3"]; !ok || !glm.RefuseStructuredOutput {
		t.Fatal("config.yml must set refuse_structured_output on glm-5.3; remove this test only with the setting")
	}
}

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
		{"strict tool", `{"tools":[{"type":"function","function":{"name":"f","strict":true}}],"tool_choice":"auto"}`, ""},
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

func TestStripToolStrict(t *testing.T) {
	cases := []struct {
		name, body, want string
		stripped         bool
	}{
		{"no tools", `{"model":"m"}`, `{"model":"m"}`, false},
		{"tools without strict", `{"tools":[{"type":"function","function":{"name":"f"}}]}`, `{"tools":[{"function":{"name":"f"},"type":"function"}]}`, false},
		{"strict true", `{"tools":[{"type":"function","function":{"name":"f","strict":true}}]}`, `{"tools":[{"function":{"name":"f"},"type":"function"}]}`, true},
		{"strict as text and number", `{"tools":[{"function":{"name":"f","strict":"true"}},{"function":{"name":"g","strict":1}}]}`, `{"tools":[{"function":{"name":"f"}},{"function":{"name":"g"}}]}`, true},
		{"strict false", `{"tools":[{"function":{"name":"f","strict":false}}]}`, `{"tools":[{"function":{"name":"f"}}]}`, false},
		{"strict null", `{"tools":[{"function":{"name":"f","strict":null}}]}`, `{"tools":[{"function":{"name":"f"}}]}`, false},
		{"strict outside function", `{"tools":[{"strict":true,"function":{"name":"f"}}]}`, `{"tools":[{"function":{"name":"f"},"strict":true}]}`, false},
		{"malformed tools", `{"tools":["f",{"function":"g"}]}`, `{"tools":["f",{"function":"g"}]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := decodeJSONBody([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if got := stripToolStrict(body); got != tc.stripped {
				t.Fatalf("stripToolStrict = %v, want %v", got, tc.stripped)
			}
			out, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != tc.want {
				t.Fatalf("body = %s, want %s", out, tc.want)
			}
		})
	}
}

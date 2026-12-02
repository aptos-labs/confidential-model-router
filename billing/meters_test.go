package billing

import "testing"

func TestEventMeters(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		event                      Event
		input, cachedInput, output int64
	}{
		{"split", Event{PromptTokens: 120, CachedPromptTokens: 100, CompletionTokens: 30, TotalTokens: 150}, 120, 100, 30},
		{"total only", Event{TotalTokens: 42}, 42, 0, 0},
		{"cached above prompt", Event{PromptTokens: 10, CachedPromptTokens: 25}, 10, 10, 0},
		{"negative cached", Event{PromptTokens: 10, CachedPromptTokens: -3}, 10, 0, 0},
		{"no tokens", Event{}, 0, 0, 0},
	} {
		input, cachedInput, output := tc.event.Meters()
		if input != tc.input || cachedInput != tc.cachedInput || output != tc.output {
			t.Fatalf("%s: Meters = %d, %d, %d; want %d, %d, %d", tc.name, input, cachedInput, output, tc.input, tc.cachedInput, tc.output)
		}
	}
}

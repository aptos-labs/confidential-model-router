package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const mediaPartsJSON = `[` +
	`{"type":"text","text":"what is this?"},` +
	`{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="},"uuid":"img-1"},` +
	`{"type":"image_url","image_url":null,"uuid":"img-1"},` +
	`{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}},` +
	`{"type":"video_url","video_url":{"url":"data:video/mp4;base64,AA=="},"uuid":null},` +
	`{"type":"input_audio","input_audio":{"data":"AA==","format":"wav"},"uuid":7},` +
	`"plain text"]`

// scopedParts runs scopeMediaIDs on a body and returns the content parts
// that it holds in list[0][field].
func scopedParts(t *testing.T, bodyJSON, apiKey, list, field string) []any {
	t.Helper()
	body, err := decodeJSONBody([]byte(bodyJSON))
	if err != nil {
		t.Fatal(err)
	}
	scopeMediaIDs(body, apiKey)
	return body[list].([]any)[0].(map[string]any)[field].([]any)
}

func partUUID(t *testing.T, part any) (any, bool) {
	t.Helper()
	id, ok := part.(map[string]any)["uuid"]
	return id, ok
}

func TestScopeMediaIDsBindsTheIDToTheCaller(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":` + mediaPartsJSON + `}]}`
	first := scopedParts(t, body, "key-a", "messages", "content")
	again := scopedParts(t, body, "key-a", "messages", "content")
	other := scopedParts(t, body, "key-b", "messages", "content")

	// The construction is pinned: this value comes from an independent
	// implementation of SHA-256("tinfoil/media-id/v1" ‖ lp("key-a") ‖ lp("")
	// ‖ lp("img-1")). A change gives every caller new ids.
	const want = "pJqnfz064DSPNEghkFeNP65alMimrkQXbbELfDhq6lU"
	if id, _ := partUUID(t, first[1]); id != want {
		t.Fatalf("scoped uuid = %v, want %s", id, want)
	}
	// A part with a uuid and no media gets the same id as the part that
	// carried the media, so the caller's own reference still resolves.
	if id, _ := partUUID(t, first[2]); id != want {
		t.Fatalf("uuid of the media-less part = %v, want %s", id, want)
	}
	if id, _ := partUUID(t, again[1]); id != want {
		t.Fatalf("the same caller got a different id: %v", id)
	}
	if id, _ := partUUID(t, other[1]); id == want || id == "img-1" {
		t.Fatalf("another caller got id %v", id)
	}

	if _, ok := partUUID(t, first[3]); ok {
		t.Fatal("a part with no uuid got one")
	}
	if id, ok := partUUID(t, first[4]); !ok || id != nil {
		t.Fatalf("a null uuid changed: %v", id)
	}
	number, _ := partUUID(t, first[5])
	if id, ok := number.(string); !ok || len(id) != 43 {
		t.Fatalf("a numeric uuid was not scoped: %v", number)
	}
	if first[0].(map[string]any)["text"] != "what is this?" || first[6] != "plain text" {
		t.Fatalf("text parts changed: %v", first)
	}
	if url := first[2].(map[string]any)["image_url"]; url != nil {
		t.Fatalf("media of a part changed: %v", url)
	}
}

func TestScopeMediaIDsCoversEachRequestShape(t *testing.T) {
	const scoped = "pJqnfz064DSPNEghkFeNP65alMimrkQXbbELfDhq6lU"
	part := `{"type":"input_image","image_url":"data:image/png;base64,AA==","uuid":"img-1"}`
	// vLLM parses "reasoning" as a content part when it is an object of this
	// type, and a part with a uuid and a media key becomes that media.
	reasoning := `{"type":"prompt_embeds","image_url":null,"uuid":"img-1"}`
	message := `{"role":"user","content":[` + part + `]}`
	for name, body := range map[string]string{
		"chat content":            `{"messages":[` + message + `]}`,
		"chat reasoning":          `{"messages":[{"role":"user","content":"x","reasoning":` + reasoning + `}]}`,
		"chat reasoning_content":  `{"messages":[{"role":"user","content":"x","reasoning_content":` + reasoning + `}]}`,
		"chat field of any name":  `{"messages":[{"role":"user","content":"x","later_field":[` + part + `]}]}`,
		"chat content as object":  `{"messages":[{"role":"user","content":` + part + `}]}`,
		"chat batch":              `{"messages":[[` + message + `],[` + message + `]]}`,
		"responses content":       `{"input":[` + message + `]}`,
		"responses reasoning":     `{"input":[{"role":"assistant","content":"x","reasoning":` + reasoning + `}]}`,
		"responses tool output":   `{"input":[{"type":"function_call_output","call_id":"c","output":[` + part + `]}]}`,
		"responses custom output": `{"input":[{"type":"custom_tool_call_output","call_id":"c","output":[` + part + `]}]}`,
		"embeddings batch":        `{"input":[[` + message + `]]}`,
	} {
		t.Run(name, func(t *testing.T) {
			decoded, err := decodeJSONBody([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			scopeMediaIDs(decoded, "key-a")
			sent, err := json.Marshal(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(sent), "img-1") {
				t.Fatalf("the client's media id is still in the body: %s", sent)
			}
			if got, want := strings.Count(string(sent), scoped), strings.Count(body, "img-1"); got != want {
				t.Fatalf("%d scoped ids, want %d: %s", got, want, sent)
			}
		})
	}
}

func TestScopeMediaIDsFollowsTheUserCacheSecret(t *testing.T) {
	part := `[{"type":"image_url","image_url":null,"uuid":"img-1"}]`
	body := func(secret string) string {
		return `{"user_cache_secret":` + secret + `,"messages":[{"role":"user","content":` + part + `}]}`
	}
	user1, _ := partUUID(t, scopedParts(t, body(`"user-1"`), "key-a", "messages", "content")[0])
	user2, _ := partUUID(t, scopedParts(t, body(`"user-2"`), "key-a", "messages", "content")[0])
	tenant, _ := partUUID(t, scopedParts(t, body(`7`), "key-a", "messages", "content")[0])
	if user1 != "xn_iBdi0qWcADXOfQEQNHv-i-p-1kUY9TSNd6pygWLw" {
		t.Fatalf("uuid for user-1 = %v", user1)
	}
	if user2 == user1 {
		t.Fatal("two user cache secrets share a media id")
	}
	// A secret that is not a string counts as absent, as for cache_salt.
	if tenant != "pJqnfz064DSPNEghkFeNP65alMimrkQXbbELfDhq6lU" {
		t.Fatalf("uuid with no usable secret = %v", tenant)
	}

	// applyCacheSalt removes the secret, so the ids must be scoped first.
	decoded, err := decodeJSONBody([]byte(body(`"user-1"`)))
	if err != nil {
		t.Fatal(err)
	}
	scopeMediaIDs(decoded, "key-a")
	if _, ok := decoded["user_cache_secret"]; !ok {
		t.Fatal("scopeMediaIDs removed user_cache_secret before applyCacheSalt read it")
	}
}

func TestScopeMediaIDsRemovesTheIDWithNoCaller(t *testing.T) {
	body := `{"messages":[{"role":"user","content":` + mediaPartsJSON + `}]}`
	parts := scopedParts(t, body, "", "messages", "content")
	for _, index := range []int{1, 2, 5} {
		if id, ok := partUUID(t, parts[index]); ok {
			t.Fatalf("part %d kept uuid %v with no caller identity", index, id)
		}
	}
	if parts[1].(map[string]any)["image_url"] == nil {
		t.Fatal("the media of a part was removed")
	}
}

// The rule stops at the objects that can be content parts. A uuid in tool
// call arguments, in a schema or outside the messages is the client's data.
func TestScopeMediaIDsLeavesOtherFieldsAlone(t *testing.T) {
	const bodyJSON = `{"uuid":"top","metadata":{"uuid":"meta"},` +
		`"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"uuid":{"type":"string"}}}}}],` +
		`"response_format":{"type":"json_schema","json_schema":{"name":"n","schema":{"properties":{"uuid":{"type":"string"}}}}},` +
		`"messages":[` +
		`{"role":"assistant","uuid":"message","content":"text",` +
		`"tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":{"uuid":"argument"}}}]},` +
		`{"role":"user","content":[{"type":"text","text":"t","nested":{"uuid":"nested"}}]},` +
		`"not an object"],` +
		`"input":"text"}`
	body, err := decodeJSONBody([]byte(bodyJSON))
	if err != nil {
		t.Fatal(err)
	}
	scopeMediaIDs(body, "key-a")
	got, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var want, have any
	if err := json.Unmarshal([]byte(bodyJSON), &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &have); err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(want)
	haveJSON, _ := json.Marshal(have)
	if string(wantJSON) != string(haveJSON) {
		t.Fatalf("body changed:\n got %s\nwant %s", haveJSON, wantJSON)
	}
	scopeMediaIDs(nil, "key-a")
}

func TestInputTokensScopeMediaIDs(t *testing.T) {
	const scoped = "pJqnfz064DSPNEghkFeNP65alMimrkQXbbELfDhq6lU"
	for path, tc := range map[string]struct {
		fields string
		// The Responses builder copies allowlisted part fields only, so
		// it sends no uuid at all.
		wantScoped bool
	}{
		chatInputTokensPath: {
			fields:     `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="},"uuid":"img-1"}]}]`,
			wantScoped: true,
		},
		chatInputTokensPath + " reasoning": {
			fields:     `"messages":[{"role":"user","content":"x","reasoning":{"type":"prompt_embeds","image_url":null,"uuid":"img-1"}}]`,
			wantScoped: true,
		},
		responsesInputTokensPath: {
			fields: `"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AA==","uuid":"img-1"}]}]`,
		},
	} {
		t.Run(path, func(t *testing.T) {
			var dispatched string
			dispatch := func(_ context.Context, _, _ string, body []byte, _ http.Header) (*http.Response, error) {
				dispatched = string(body)
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"count":1}`))}, nil
			}
			path, _, _ := strings.Cut(path, " ")
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"model":"m",`+tc.fields+`}`))
			rec := httptest.NewRecorder()
			handleInputTokens(rec, req, "key-a", nil, dispatch)
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if strings.Contains(dispatched, `"img-1"`) {
				t.Fatalf("/tokenize body carries the client's media id: %s", dispatched)
			}
			if strings.Contains(dispatched, scoped) != tc.wantScoped {
				t.Fatalf("/tokenize body: scoped id present = %v, want %v: %s", !tc.wantScoped, tc.wantScoped, dispatched)
			}
		})
	}
}

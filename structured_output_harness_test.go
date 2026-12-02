//go:build localharness

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/tinfoilsh/confidential-model-router/manager"
)

// A refused request gets a 400 that names the field. It reaches neither
// admission nor a backend. Other requests for the model and the same request
// for another model are forwarded. Tools reach the model without strict.
// Other routes answer 404 for the model. Input tokens are counted only for
// the routes that serve the model.
func TestAdmissionHandlerRefusesStructuredOutput(t *testing.T) {
	var admissions atomic.Int64
	forwarded := make(chan []byte, 8)
	cfg := fmt.Sprintf("models:\n  %s: {repo: org/test, refuse_structured_output: true}\n  open-model: {repo: org/test}\n", admissionTestModel)
	_, handler := newAdmissionHarnessWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admissions.Add(1)
		io.WriteString(w, `{"rate_limit":{"decision":"allowed","retry_after_seconds":0}}`)
	}), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		forwarded <- data
		if r.URL.Path == tokenizePath {
			io.WriteString(w, `{"count":3}`)
			return
		}
		io.WriteString(w, `{}`)
	}), "", false, []byte(cfg))

	refused := []struct {
		path, body, param string
	}{
		{"/v1/chat/completions", `{"model":%q,"messages":[],"response_format":{"type":"json_object"}}`, "response_format"},
		{"/v1/chat/completions", `{"model":%q,"messages":[],"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"required"}`, "tool_choice"},
		{"/v1/completions", `{"model":%q,"prompt":"a","structured_outputs":{"regex":"a+"}}`, "structured_outputs"},
	}
	for _, tc := range refused {
		counter := manager.StructuredOutputRefusalsTotal.WithLabelValues(admissionTestModel, tc.param)
		before := testutil.ToFloat64(counter)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, admissionRequest(tc.path, fmt.Sprintf(tc.body, admissionTestModel), "tk_test"))
		handler.client.refreshes.Wait()
		var envelope manager.ErrorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || envelope.Error.Param == nil || *envelope.Error.Param != tc.param {
			t.Fatalf("%s: HTTP %d: %s", tc.param, rec.Code, rec.Body.String())
		}
		if got := testutil.ToFloat64(counter) - before; got != 1 {
			t.Fatalf("%s: refusal counter grew by %v, want 1", tc.param, got)
		}
	}
	routes := manager.StructuredOutputRefusalsTotal.WithLabelValues(admissionTestModel, "route")
	routesBefore := testutil.ToFloat64(routes)
	for _, tc := range []struct{ path, body string }{
		{"/v1/responses", `{"model":%q,"input":"a","text":{"format":{"type":"json_schema","name":"a","schema":{}}}}`},
		{"/v1/audio/speech", `{"model":%q,"input":"a"}`},
		{responsesInputTokensPath, `{"model":%q,"input":"a"}`},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, admissionRequest(tc.path, fmt.Sprintf(tc.body, admissionTestModel), "tk_test"))
		handler.client.refreshes.Wait()
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: HTTP %d: %s", tc.path, rec.Code, rec.Body.String())
		}
	}
	if got := testutil.ToFloat64(routes) - routesBefore; got != 3 {
		t.Fatalf("route refusals counted %v, want 3", got)
	}
	if admissions.Load() != 0 || len(forwarded) != 0 {
		t.Fatalf("refused requests reached admission/backend: %d/%d", admissions.Load(), len(forwarded))
	}

	allowed := []struct{ model, body string }{
		{admissionTestModel, `{"model":%q,"messages":[],"response_format":{"type":"text"},"tool_choice":"auto"}`},
		{"open-model", `{"model":%q,"messages":[],"response_format":{"type":"json_object"}}`},
	}
	for _, tc := range allowed {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, admissionRequest("/v1/chat/completions", fmt.Sprintf(tc.body, tc.model), "tk_test"))
		handler.client.refreshes.Wait()
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d: %s", tc.model, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(<-forwarded, &body); err != nil {
			t.Fatal(err)
		}
		if body["response_format"] == nil {
			t.Fatalf("%s: response_format was not forwarded: %v", tc.model, body)
		}
	}

	strictTools := `{"model":%q,"messages":[],"tools":[{"type":"function","function":{"name":"f","strict":true}}]}`
	stripped := manager.ToolStrictStrippedTotal.WithLabelValues(admissionTestModel)
	before := testutil.ToFloat64(stripped)
	for _, tc := range []struct {
		model string
		keeps bool
	}{{admissionTestModel, false}, {"open-model", true}} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, admissionRequest("/v1/chat/completions", fmt.Sprintf(strictTools, tc.model), "tk_test"))
		handler.client.refreshes.Wait()
		if rec.Code != http.StatusOK {
			t.Fatalf("%s strict tools: HTTP %d: %s", tc.model, rec.Code, rec.Body.String())
		}
		var body struct {
			Tools []struct {
				Function map[string]any `json:"function"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(<-forwarded, &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Tools) != 1 || body.Tools[0].Function["name"] != "f" {
			t.Fatalf("%s: forwarded tools %+v", tc.model, body.Tools)
		}
		if _, kept := body.Tools[0].Function["strict"]; kept != tc.keeps {
			t.Fatalf("%s: forwarded tools %+v, strict kept = %v, want %v", tc.model, body.Tools, kept, tc.keeps)
		}
	}
	if got := testutil.ToFloat64(stripped) - before; got != 1 {
		t.Fatalf("strip counter grew by %v, want 1", got)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, admissionRequest(chatInputTokensPath, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"a"}]}`, admissionTestModel), "tk_test"))
	handler.client.refreshes.Wait()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"input_tokens":3`) {
		t.Fatalf("chat input tokens: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	<-forwarded
}

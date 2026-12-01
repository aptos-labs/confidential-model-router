//go:build localharness

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/tinfoilsh/confidential-model-router/manager"
)

// A refused request gets a 400 that names the field. It reaches neither
// admission nor a backend. Other requests for the model and the same request
// for another model are forwarded.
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
}

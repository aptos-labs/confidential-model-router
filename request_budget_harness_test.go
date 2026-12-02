//go:build localharness

// Copyright 2026 Aptos Labs. Added to tinfoilsh/confidential-model-router on 2026-12-01.
// Licensed under the GNU Affero General Public License v3, like the rest of this program.

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tinfoilsh/confidential-model-router/manager"
)

// bodyBudgetHarness counts control-plane and backend calls. The backend
// sends each forwarded body to forwarded, when it is set, and then waits
// for hold, when it is set.
type bodyBudgetHarness struct {
	*admissionHarness
	cpCalls, backendCalls atomic.Int64
	forwarded             chan []byte
	hold                  chan struct{}
}

func newBodyBudgetHarness(t *testing.T) *bodyBudgetHarness {
	t.Helper()
	h := &bodyBudgetHarness{}
	_, h.admissionHarness = newAdmissionHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.cpCalls.Add(1)
		io.WriteString(w, `{"rate_limit":{"decision":"allowed","retry_after_seconds":0}}`)
	}), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.backendCalls.Add(1)
		data, _ := io.ReadAll(r.Body)
		if h.forwarded != nil {
			h.forwarded <- data
		}
		if h.hold != nil {
			<-h.hold
		}
		io.WriteString(w, `{}`)
	}), "", false)
	return h
}

func (h *bodyBudgetHarness) assertNoCalls(t *testing.T) {
	t.Helper()
	h.client.refreshes.Wait()
	if h.cpCalls.Load() != 0 || h.backendCalls.Load() != 0 {
		t.Fatalf("refused request reached the control plane or a backend: %d/%d", h.cpCalls.Load(), h.backendCalls.Load())
	}
}

func transcriptionRequest(t *testing.T) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("model", "voxtral-small-24b")
	part, err := mw.CreateFormFile("file", "audio.wav")
	if err != nil {
		t.Fatal(err)
	}
	part.Write([]byte("\x00\xffaudio"))
	mw.Close()
	r := admissionRequest("/v1/audio/transcriptions", body.String(), "tk_test")
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

func chunked(r *http.Request) *http.Request {
	r.Body = io.NopCloser(io.MultiReader(r.Body))
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	return r
}

func TestBodyBudgetHandlerValueCap(t *testing.T) {
	budget := withRequestBodyBudget(t, 1<<30)
	h := newBodyBudgetHarness(t)
	over := valueCapBody(t, maxJSONValues+1)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/audio/speech", chatInputTokensPath} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, admissionRequest(path, over, "tk_test"))
			var envelope manager.ErrorEnvelope
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusRequestEntityTooLarge || envelope.Error.Code == nil ||
				*envelope.Error.Code != manager.ErrCodeRequestTooLarge ||
				!strings.Contains(envelope.Error.Message, "too many JSON values") {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if !budgetFree(budget, 1<<30) {
				t.Fatal("budget not returned")
			}
		})
	}
	h.assertNoCalls(t)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, admissionRequest("/v1/chat/completions", valueCapBody(t, maxJSONValues), "tk_test"))
	if rec.Code != http.StatusOK || h.backendCalls.Load() != 1 {
		t.Fatalf("body at the cap: HTTP %d, backend calls %d: %s", rec.Code, h.backendCalls.Load(), rec.Body.String())
	}
	if !budgetFree(budget, 1<<30) {
		t.Fatal("budget not returned")
	}
}

func TestBodyBudgetHandlerFullBudget(t *testing.T) {
	const chat = `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}`
	cases := []struct {
		name    string
		budget  int64
		request func(t *testing.T) *http.Request
	}{
		{"chat", 16, func(*testing.T) *http.Request { return admissionRequest("/v1/chat/completions", chat, "tk_test") }},
		{"chat chunked", 16, func(*testing.T) *http.Request {
			return chunked(admissionRequest("/v1/chat/completions", chat, "tk_test"))
		}},
		{"chat read fits but decode does not", bodyReadCostPerByte*int64(len(chat)) + 1, func(*testing.T) *http.Request {
			return admissionRequest("/v1/chat/completions", chat, "tk_test")
		}},
		{"speech", 16, func(*testing.T) *http.Request {
			return admissionRequest("/v1/audio/speech", `{"model":"qwen3-tts","input":"hi"}`, "tk_test")
		}},
		{"input tokens", 16, func(*testing.T) *http.Request { return admissionRequest(chatInputTokensPath, chat, "tk_test") }},
		{"transcription", 16, transcriptionRequest},
		{"transcription chunked", 16, func(t *testing.T) *http.Request { return chunked(transcriptionRequest(t)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			budget := withRequestBodyBudget(t, tc.budget)
			h := newBodyBudgetHarness(t)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tc.request(t))
			assertBodyBudgetResponse(t, rec)
			h.assertNoCalls(t)
			if !budgetFree(budget, tc.budget) {
				t.Fatal("budget not returned")
			}
		})
	}
}

// While the backend serves a request, the router holds only the bytes it
// forwards. Afterwards it holds nothing.
func TestBodyBudgetHandlerServesAndShrinks(t *testing.T) {
	const size = 1 << 30
	for _, tc := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hello"}]}`},
		{"/v1/audio/speech", `{"model":"qwen3-tts","input":"hello"}`},
		{"/v1/audio/transcriptions", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			budget := withRequestBodyBudget(t, size)
			h := newBodyBudgetHarness(t)
			h.forwarded = make(chan []byte, 1)
			h.hold = make(chan struct{})
			r := admissionRequest(tc.path, tc.body, "tk_test")
			if tc.body == "" {
				r = transcriptionRequest(t)
			}
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.ServeHTTP(rec, r)
			}()
			forwarded := <-h.forwarded
			if !budgetFree(budget, size-int64(len(forwarded))) {
				close(h.hold)
				<-done
				t.Fatalf("while serving, the router must hold the %d forwarded bytes only", len(forwarded))
			}
			close(h.hold)
			<-done
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if !budgetFree(budget, size) {
				t.Fatal("budget not returned")
			}
		})
	}
}

// pausingBodyReader serves data and blocks once after pauseAt bytes.
type pausingBodyReader struct {
	data           []byte
	pos, pauseAt   int
	paused, resume chan struct{}
}

func (r *pausingBodyReader) Read(p []byte) (int, error) {
	if r.pos == r.pauseAt && r.paused != nil {
		close(r.paused)
		r.paused = nil
		<-r.resume
	}
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	end := len(r.data)
	if r.pos < r.pauseAt {
		end = r.pauseAt
	}
	n := copy(p, r.data[r.pos:end])
	r.pos += n
	return n, nil
}

func TestBodyBudgetHandlerChargesChunkedBodyAsRead(t *testing.T) {
	const size = 1 << 30
	budget := withRequestBodyBudget(t, size)
	h := newBodyBudgetHarness(t)
	h.forwarded = make(chan []byte, 1)
	prefix := `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"`
	data := []byte(prefix + strings.Repeat("a", 3<<20) + `"}]}`)
	pauseAt := len(prefix) + 2<<20
	paused := make(chan struct{})
	src := &pausingBodyReader{data: data, pauseAt: pauseAt, paused: paused, resume: make(chan struct{})}
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", src)
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer tk_test")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(rec, r)
	}()
	<-paused
	if !budgetFree(budget, size-bodyReadCostPerByte*int64(pauseAt)) {
		close(src.resume)
		<-done
		t.Fatalf("after %d bytes the router must hold %d", pauseAt, bodyReadCostPerByte*pauseAt)
	}
	close(src.resume)
	<-h.forwarded
	<-done
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !budgetFree(budget, size) {
		t.Fatal("budget not returned")
	}
}

func TestBodyBudgetHandlerRefusesChunkedBodyOverBudget(t *testing.T) {
	data := []byte(`{"model":"gpt-oss-120b","messages":[{"role":"user","content":"` + strings.Repeat("a", 3<<20) + `"}]}`)
	limit := int64(bodyReadCostPerByte * 2 << 20)
	budget := withRequestBodyBudget(t, limit)
	h := newBodyBudgetHarness(t)
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", &pausingBodyReader{data: data, pauseAt: -1})
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer tk_test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	assertBodyBudgetResponse(t, rec)
	h.assertNoCalls(t)
	if !budgetFree(budget, limit) {
		t.Fatal("budget not returned")
	}
}

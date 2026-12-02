// Copyright 2026 Aptos Labs. Added to tinfoilsh/confidential-model-router on 2026-12-01.
// Licensed under the GNU Affero General Public License v3, like the rest of this program.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sync/semaphore"

	"github.com/tinfoilsh/confidential-model-router/manager"
)

// withRequestBodyBudget replaces the shared budget for one test.
func withRequestBodyBudget(t *testing.T, size int64) *semaphore.Weighted {
	t.Helper()
	old := requestBodyBudget
	requestBodyBudget = semaphore.NewWeighted(size)
	t.Cleanup(func() { requestBodyBudget = old })
	return requestBodyBudget
}

// budgetFree reports whether exactly free bytes of budget are available.
func budgetFree(budget *semaphore.Weighted, free int64) bool {
	if free > 0 {
		if !budget.TryAcquire(free) {
			return false
		}
		budget.Release(free)
	}
	if budget.TryAcquire(free + 1) {
		budget.Release(free + 1)
		return false
	}
	return true
}

// valueCapBody returns a chat body whose scan count is values.
func valueCapBody(t *testing.T, values int64) string {
	t.Helper()
	const prefix = `{"model":"gpt-oss-120b","messages":[],"pad":[0`
	scan, _ := scanJSONBody([]byte(prefix+`]}`), maxJSONValues*10)
	base := scan.values
	if values < base {
		t.Fatalf("values %d below the base count %d", values, base)
	}
	body := prefix + strings.Repeat(",0", int(values-base)) + `]}`
	if scan, _ := scanJSONBody([]byte(body), maxJSONValues*10); scan.values != values {
		t.Fatalf("built body counts %d values, want %d", scan.values, values)
	}
	return body
}

func TestScanJSONBodyCountsValues(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int64
	}{
		{"empty input", ``, 1},
		{"empty object", `{}`, 1},
		{"one member", `{"a":1}`, 2},
		{"members and array", `{"a":1,"b":[1,2,3]}`, 7},
		{"numbers", `[1.5e3,-2,0,true,null]`, 6},
		{"separators inside a string", `{"s":"a,b:c,,::"}`, 2},
		{"escaped quote inside a string", `{"s":"x\",\":1,"}`, 2},
		{"escaped backslash ends before the quote", `{"s":"x\\","t":1}`, 4},
		{"escaped backslash then escaped quote", `{"s":"\\\",:","t":2}`, 4},
		{"unicode escape of a comma", `{"s":"\u002c\u003a"}`, 2},
		{"key with separators", `{"a,b:c":1}`, 2},
		{"nested", `[[0],[0],{"a":{"b":[]}}]`, 8},
		{"whitespace", "{ \"a\" : [ 1 , 2 ] }", 4},
		{"empty array", `[]`, 1},
		{"array with empty array", `[[]]`, 2},
		{"array with nested value", `[[0]]`, 3},
		{"array with whitespace", "[ \n\t [0] ]", 3},
		{"brackets inside string", `{"a":"[[]]"}`, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scan, ok := scanJSONBody([]byte(tc.body), maxJSONValues)
			if !ok || scan.values != tc.want {
				t.Fatalf("scanJSONBody(%s) = %d, %v; want %d, true", tc.body, scan.values, ok, tc.want)
			}
		})
	}
}

func TestScanJSONBodyStopsAtTheLimit(t *testing.T) {
	body := []byte(`[0,0,0,0]`)
	if scan, ok := scanJSONBody(body, 5); !ok || scan.values != 5 {
		t.Fatalf("at the limit: %d, %v", scan.values, ok)
	}
	if scan, ok := scanJSONBody(body, 4); ok || scan.values != 5 {
		t.Fatalf("over the limit: %d, %v; want 5, false", scan.values, ok)
	}
	if scan, ok := scanJSONBody([]byte(`[[0]]`), 2); ok || scan.values != 3 {
		t.Fatalf("nested values over the limit: %d, %v; want 3, false", scan.values, ok)
	}
}

func TestScanJSONBodyCountsObjects(t *testing.T) {
	cases := []struct {
		body string
		want int64
	}{
		{`[1,2]`, 0},
		{`{}`, 1},
		{`{"a":{"b":{}},"c":[{},{"d":1}]}`, 5},
		{`{"s":"{{{","t":"\\{"}`, 1},
	}
	for _, tc := range cases {
		if scan, _ := scanJSONBody([]byte(tc.body), maxJSONValues); scan.objects != tc.want {
			t.Fatalf("objects in %s = %d, want %d", tc.body, scan.objects, tc.want)
		}
	}
}

func TestScanJSONBodyEncodeGrowth(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int64
	}{
		{"plain ASCII", `{"a":"hello"}`, 0},
		{"HTML characters", `{"a":"<>&"}`, 15},
		{"HTML characters in a key", `{"<":1}`, 5},
		{"HTML escapes are already escaped", `{"a":"\u003c\u0026"}`, 0},
		{"valid multibyte text", "{\"a\":\"\u00e9\u4e2d\U0001F600\"}", 0},
		{"line and paragraph separators", "{\"a\":\"\u2028\u2029\"}", 6},
		{"invalid UTF-8", "{\"a\":\"\xff\xfe\"}", 10},
		{"truncated UTF-8 sequence", "{\"a\":\"\xe4\xb8\"}", 10},
		{"outside strings", `[1,2]`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if scan, _ := scanJSONBody([]byte(tc.body), maxJSONValues); scan.growth != tc.want {
				t.Fatalf("growth = %d, want %d", scan.growth, tc.want)
			}
		})
	}
}

// The growth bound covers what the router's re-encoding adds.
func TestScanJSONBodyGrowthBoundsReencoding(t *testing.T) {
	for _, body := range []string{
		`{"a":"` + strings.Repeat("<", 1000) + `"}`,
		`{"a":"` + strings.Repeat("&>", 500) + `","b":["<",">"]}`,
		"{\"a\":\"" + strings.Repeat("\xff", 1000) + "\"}",
		"{\"a\":\"" + strings.Repeat("\u2028", 300) + "\"}",
		`{"a":"` + strings.Repeat("\u00e9", 300) + `"}`,
		"{\"<&>\":\"x\xc3\"}",
	} {
		scan, ok := scanJSONBody([]byte(body), maxJSONValues)
		growth := scan.growth
		if !ok {
			t.Fatal("scan refused a small body")
		}
		decoded, err := decodeJSONBody([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(decoded)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(encoded)) > int64(len(body))+growth {
			t.Fatalf("re-encoded %d bytes from %d with growth %d", len(encoded), len(body), growth)
		}
	}
}

func TestBodyReservationGrowShrinkRelease(t *testing.T) {
	budget := withRequestBodyBudget(t, 100)
	res := newBodyReservation()
	if !res.grow(60) || res.size() != 60 {
		t.Fatalf("grow(60): size %d", res.size())
	}
	if res.grow(50) || res.size() != 60 || !budgetFree(budget, 40) {
		t.Fatalf("grow over the budget must fail and keep 60: size %d", res.size())
	}
	if !res.resize(80) || res.size() != 80 || !budgetFree(budget, 20) {
		t.Fatalf("resize(80): size %d", res.size())
	}
	if res.resize(101) || res.size() != 80 {
		t.Fatalf("resize over the budget must fail and keep 80: size %d", res.size())
	}
	if !res.resize(30) || res.size() != 30 || !budgetFree(budget, 70) {
		t.Fatalf("resize(30): size %d", res.size())
	}
	res.shrink(50)
	if res.size() != 30 {
		t.Fatalf("shrink must not take more: size %d", res.size())
	}
	res.shrink(10)
	if res.size() != 10 || !budgetFree(budget, 90) {
		t.Fatalf("shrink(10): size %d", res.size())
	}
	if !res.fits(90) || res.fits(91) || res.size() != 10 || !budgetFree(budget, 90) {
		t.Fatal("fits must test the free budget and hold nothing")
	}
	res.release()
	if res.size() != 0 || !budgetFree(budget, 100) {
		t.Fatalf("release: size %d", res.size())
	}
	if !res.grow(1000) || !res.resize(1000) || !res.fits(1000) || res.size() != 0 || !budgetFree(budget, 100) {
		t.Fatal("a released reservation must charge nothing")
	}
	res.release()
	if !budgetFree(budget, 100) {
		t.Fatal("a second release must return nothing")
	}
}

func TestBodyReservationExhaustion(t *testing.T) {
	budget := withRequestBodyBudget(t, 100)
	first, second := newBodyReservation(), newBodyReservation()
	if !first.grow(70) {
		t.Fatal("first grow failed")
	}
	if second.grow(31) || second.size() != 0 {
		t.Fatal("the second reservation must not exceed the budget")
	}
	if !second.grow(30) || !budgetFree(budget, 0) {
		t.Fatal("the second reservation must fit the rest")
	}
	first.release()
	if !second.grow(70) || !budgetFree(budget, 0) {
		t.Fatal("a release must free the budget for others")
	}
	second.release()
	if !budgetFree(budget, 100) {
		t.Fatal("budget not returned")
	}
}

func TestBodyReservationNil(t *testing.T) {
	var res *bodyReservation
	if !res.grow(1) || !res.resize(1) || !res.fits(1) || res.size() != 0 {
		t.Fatal("a nil reservation must charge nothing")
	}
	res.shrink(0)
	res.release()
	if _, apiErr := res.chargeJSON([]byte(valueCapBody(t, maxJSONValues+1))); apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge {
		t.Fatal("the value cap must hold without a reservation")
	}
}

func TestBodyReservationChargeJSON(t *testing.T) {
	budget := withRequestBodyBudget(t, 1<<20)
	body := []byte(`{"a":"<x>","b":[1,2]}`)
	scan, _ := scanJSONBody(body, maxJSONValues)
	if scan != (jsonScan{values: 6, objects: 1, growth: 10}) {
		t.Fatalf("scan = %+v", scan)
	}
	want := bodyDecodeCostPerByte*int64(len(body)) + bodyDecodeCostPerValue*scan.values +
		bodyDecodeCostPerObject*scan.objects + bodyEncodeGrowthCost*scan.growth
	res := newBodyReservation()
	defer res.release()
	got, apiErr := res.chargeJSON(body)
	if apiErr != nil || got != scan || res.size() != want || !budgetFree(budget, 1<<20-want) {
		t.Fatalf("chargeJSON: scan %+v, error %v, size %d, want size %d", got, apiErr, res.size(), want)
	}

	small := withRequestBodyBudget(t, want-1)
	tight := newBodyReservation()
	before := testutil.ToFloat64(manager.RequestBodyRejectionsTotal.WithLabelValues("budget"))
	if _, apiErr := tight.chargeJSON(body); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.RetryAfter != "1" {
		t.Fatalf("chargeJSON over the budget: %v", apiErr)
	}
	if tight.size() != 0 || !budgetFree(small, want-1) {
		t.Fatal("a failed charge must hold nothing")
	}
	if got := testutil.ToFloat64(manager.RequestBodyRejectionsTotal.WithLabelValues("budget")) - before; got != 1 {
		t.Fatalf("budget rejections counted %v, want 1", got)
	}

	before = testutil.ToFloat64(manager.RequestBodyRejectionsTotal.WithLabelValues("json_values"))
	_, apiErr = tight.chargeJSON([]byte(valueCapBody(t, maxJSONValues+1)))
	if apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge || apiErr.Code != manager.ErrCodeRequestTooLarge {
		t.Fatalf("chargeJSON over the value cap: %v", apiErr)
	}
	if got := testutil.ToFloat64(manager.RequestBodyRejectionsTotal.WithLabelValues("json_values")) - before; got != 1 {
		t.Fatalf("value cap rejections counted %v, want 1", got)
	}
}

// pausingReader serves size bytes and blocks once at pauseAt until resumed.
type pausingReader struct {
	size, pos, pauseAt int64
	paused, resume     chan struct{}
}

func (r *pausingReader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	if r.pos == r.pauseAt && r.paused != nil {
		close(r.paused)
		r.paused = nil
		<-r.resume
	}
	end := r.size
	if r.pos < r.pauseAt {
		end = r.pauseAt
	}
	n := int64(len(p))
	if n > end-r.pos {
		n = end - r.pos
	}
	clear(p[:n])
	r.pos += n
	return int(n), nil
}

func TestBudgetedBodyChargesUnknownLengthAsRead(t *testing.T) {
	const size = 3*bodyReadStep + 12345
	const pauseAt = bodyReadStep + 7
	budget := withRequestBodyBudget(t, 1<<30)
	paused := make(chan struct{})
	src := &pausingReader{size: size, pauseAt: pauseAt, paused: paused, resume: make(chan struct{})}
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", src)
	r.ContentLength = -1
	r, res := reserveRequestBody(r)
	if requestBodyReservation(r) != res {
		t.Fatal("the reservation is not in the request context")
	}
	done := make(chan error, 1)
	go func() {
		data, err := io.ReadAll(r.Body)
		if err == nil && len(data) != size {
			err = fmt.Errorf("read %d bytes, want %d", len(data), size)
		}
		done <- err
	}()
	<-paused
	if got := res.size(); got != bodyReadCostPerByte*pauseAt {
		t.Fatalf("held %d after %d bytes, want %d", got, pauseAt, bodyReadCostPerByte*pauseAt)
	}
	close(src.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := res.size(); got != bodyReadCostPerByte*size {
		t.Fatalf("held %d after the body, want %d", got, bodyReadCostPerByte*size)
	}
	res.release()
	if !budgetFree(budget, 1<<30) {
		t.Fatal("budget not returned")
	}
}

func TestBudgetedBodyBoundsEachRead(t *testing.T) {
	withRequestBodyBudget(t, 1<<30)
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 5*bodyReadStep)))
	r.ContentLength = -1
	r, res := reserveRequestBody(r)
	defer res.release()
	n, err := r.Body.Read(make([]byte, 5*bodyReadStep))
	if err != nil || n != bodyReadStep || res.size() != bodyReadCostPerByte*bodyReadStep {
		t.Fatalf("read %d bytes (%v), held %d", n, err, res.size())
	}
}

func TestBudgetedBodyUnknownLengthExhaustion(t *testing.T) {
	const limit = 3 * bodyReadStep
	budget := withRequestBodyBudget(t, bodyReadCostPerByte*limit)
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, limit+1)))
	r.ContentLength = -1
	r, res := reserveRequestBody(r)
	_, err := io.ReadAll(r.Body)
	if !errors.Is(err, errBodyBudgetExhausted) {
		t.Fatalf("err = %v, want the budget error", err)
	}
	// The read that did not fit charged nothing. It was at most one step.
	if held := res.size(); held > bodyReadCostPerByte*limit || held <= bodyReadCostPerByte*(limit-bodyReadStep) {
		t.Fatalf("held %d of a budget of %d", held, bodyReadCostPerByte*limit)
	}
	res.release()
	if !budgetFree(budget, bodyReadCostPerByte*limit) {
		t.Fatal("budget not returned")
	}
}

func TestBudgetedBodyKnownLengthFailsBeforeReading(t *testing.T) {
	const length = 1000
	budget := withRequestBodyBudget(t, bodyReadCostPerByte*length-1)
	src := &pausingReader{size: length, pauseAt: -1}
	r := httptest.NewRequest(http.MethodPost, "/", src)
	r.ContentLength = length
	r, res := reserveRequestBody(r)
	defer res.release()
	if _, err := r.Body.Read(make([]byte, length)); !errors.Is(err, errBodyBudgetExhausted) {
		t.Fatalf("err = %v, want the budget error", err)
	}
	if src.pos != 0 || res.size() != 0 || !budgetFree(budget, bodyReadCostPerByte*length-1) {
		t.Fatalf("read %d bytes and held %d before refusing", src.pos, res.size())
	}
}

func TestBudgetedBodyKnownLengthFits(t *testing.T) {
	const length = 1000
	withRequestBodyBudget(t, bodyReadCostPerByte*length)
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, length)))
	r, res := reserveRequestBody(r)
	defer res.release()
	data, err := io.ReadAll(r.Body)
	if err != nil || len(data) != length || res.size() != bodyReadCostPerByte*length {
		t.Fatalf("read %d bytes (%v), held %d", len(data), err, res.size())
	}
}

func TestBudgetedBodyReleasedChargesNothing(t *testing.T) {
	budget := withRequestBodyBudget(t, 16)
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 1000)))
	r, res := reserveRequestBody(r)
	res.release()
	data, err := io.ReadAll(r.Body)
	if err != nil || len(data) != 1000 || !budgetFree(budget, 16) {
		t.Fatalf("read %d bytes (%v) after release", len(data), err)
	}
}

func TestReserveRequestBodyWithoutBody(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r, res := reserveRequestBody(r)
	defer res.release()
	if r.Body != http.NoBody || requestBodyReservation(r) != res {
		t.Fatal("a request without a body must keep http.NoBody")
	}
}

func assertBodyBudgetResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("HTTP %d, Retry-After %q: %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	var envelope manager.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("body is not an error envelope: %s", rec.Body.String())
	}
	if envelope.Error.Code == nil || *envelope.Error.Code != manager.ErrCodeServerOverloaded ||
		envelope.Error.Message != "The router is busy. Retry after 1 seconds." {
		t.Fatalf("unexpected budget error: %s", rec.Body.String())
	}
}

func TestBodyBudgetErrorMapping(t *testing.T) {
	wrapped := fmt.Errorf("read video form: %w", errBodyBudgetExhausted)
	for name, write := range map[string]func(http.ResponseWriter){
		"writeRequestBodyError": func(w http.ResponseWriter) { writeRequestBodyError(w, errBodyBudgetExhausted) },
		"writeVideoSyncError":   func(w http.ResponseWriter) { writeVideoSyncError(w, wrapped) },
		"invalidJSONError":      func(w http.ResponseWriter) { writeError(w, invalidJSONError(wrapped)) },
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			write(rec)
			assertBodyBudgetResponse(t, rec)
		})
	}
}

func TestHandleInputTokensBodyLimits(t *testing.T) {
	dispatch := func(context.Context, string, string, []byte, http.Header) (*http.Response, error) {
		t.Error("dispatch called")
		return nil, errors.New("unexpected dispatch")
	}
	t.Run("value cap", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, chatInputTokensPath, strings.NewReader(valueCapBody(t, maxJSONValues+1)))
		rec := httptest.NewRecorder()
		handleInputTokens(rec, req, "secret-key", nil, dispatch)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("budget", func(t *testing.T) {
		body := `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hello"}]}`
		withRequestBodyBudget(t, bodyReadCostPerByte*int64(len(body)))
		req := httptest.NewRequest(http.MethodPost, chatInputTokensPath, strings.NewReader(body))
		req, res := reserveRequestBody(req)
		defer res.release()
		rec := httptest.NewRecorder()
		handleInputTokens(rec, req, "secret-key", nil, dispatch)
		assertBodyBudgetResponse(t, rec)
	})
}

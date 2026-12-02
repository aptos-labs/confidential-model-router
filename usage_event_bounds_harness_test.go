//go:build localharness

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode"

	"github.com/tinfoilsh/confidential-model-router/manager"
	usagereporting "github.com/tinfoilsh/usage-reporting-go"
)

// usageBodyLimit is the control plane's limit for one usage delivery.
const usageBodyLimit = 2 << 20

type usageDelivery struct {
	status int
	bytes  int
	events []usagereporting.Event
}

// usageReceiver stands in for the control plane's usage endpoint, for the
// fields the router sets. It accepts a delivery of at most usageBodyLimit
// bytes whose events carry the fields the control plane requires. Router
// configuration supplies model and enclave, so they are not checked here.
// Each delivery records the events as the router sent them.
func usageReceiver(t *testing.T) (http.HandlerFunc, func() []usageDelivery) {
	t.Helper()
	var mu sync.Mutex
	var deliveries []usageDelivery
	usableRoute := func(route string) bool {
		return route != "" && len(route) <= 256 && strings.HasPrefix(route, "/") &&
			!strings.ContainsFunc(route, unicode.IsControl)
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read usage delivery: %v", err)
		}
		var batch usagereporting.Batch
		decodeErr := json.Unmarshal(body, &batch)
		status := http.StatusNoContent
		switch {
		case len(body) > usageBodyLimit:
			status = http.StatusRequestEntityTooLarge
		case decodeErr != nil || len(batch.Events) == 0 || len(batch.Events) > 1000:
			status = http.StatusBadRequest
		}
		for _, event := range batch.Events {
			if status == http.StatusNoContent && (event.CustomerRequests != 1 || event.APIKey == "" ||
				len(event.APIKey) > 512 || !usableRoute(event.Attributes["route"])) {
				status = http.StatusBadRequest
			}
		}
		mu.Lock()
		deliveries = append(deliveries, usageDelivery{status: status, bytes: len(body), events: batch.Events})
		mu.Unlock()
		w.WriteHeader(status)
	}
	return handler, func() []usageDelivery {
		mu.Lock()
		defer mu.Unlock()
		return append([]usageDelivery(nil), deliveries...)
	}
}

// The router sends only a request ID that the control plane would keep, and
// the control plane stores every event.
func TestUsageDeliveryStoresEveryEvent(t *testing.T) {
	const (
		normalKey  = "tk_normal_ids"
		normalID   = "normal-request-1"
		droppedKey = "tk_dropped_ids"
	)
	droppedIDs := []string{strings.Repeat("a", 257), "id\twith-tab"}
	responseIDs := make(chan string, 2*len(droppedIDs)+1)
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case id := <-responseIDs:
			w.Header().Set("X-Request-Id", id)
		default:
			t.Error("unexpected backend request")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"up_1","choices":[{"index":0,"message":{"role":"assistant","content":"final answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`)
	})
	receiver, deliveries := usageReceiver(t)
	em, handler := newAdmissionHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == routeContextPath {
			io.WriteString(w, `{"rate_limit":{"decision":"allowed","retry_after_seconds":0}}`)
			return
		}
		if r.URL.Path != usagereporting.IngestionPath {
			t.Errorf("unexpected control-plane path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		receiver(w, r)
	}), backend, "", false)
	stopBilling := manager.EnableBillingForTest(em)

	send := func(key, requestID string) {
		t.Helper()
		responseIDs <- requestID
		r := admissionRequest("/v1/chat/completions", `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}`, key)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
		}
	}
	// Requests whose IDs the router drops come before and after the normal
	// request, so a delivery holds both kinds even if a flush falls between
	// requests.
	for _, id := range droppedIDs {
		send(droppedKey, id)
	}
	send(normalKey, normalID)
	for _, id := range droppedIDs {
		send(droppedKey, id)
	}
	handler.client.refreshes.Wait()
	stopBilling()

	var summary strings.Builder
	stored := map[string][]usagereporting.Event{}
	for _, d := range deliveries() {
		fmt.Fprintf(&summary, "\n  HTTP %d, %d bytes, %d events", d.status, d.bytes, len(d.events))
		if d.status != http.StatusNoContent {
			continue
		}
		for _, event := range d.events {
			stored[event.APIKey] = append(stored[event.APIKey], event)
		}
	}
	t.Logf("deliveries:%s", summary.String())

	normal := stored[normalKey]
	if len(normal) != 1 || normal[0].RequestID != normalID {
		t.Fatalf("the normal request's event was not stored with its request ID: %+v; deliveries:%s", normal, summary.String())
	}
	dropped := stored[droppedKey]
	if len(dropped) != 2*len(droppedIDs) {
		t.Fatalf("stored %d of %d events with dropped request IDs; deliveries:%s", len(dropped), 2*len(droppedIDs), summary.String())
	}
	for _, event := range dropped {
		if event.RequestID != "" {
			t.Fatalf("sent a request ID the control plane would not keep (%d bytes)", len(event.RequestID))
		}
	}
}

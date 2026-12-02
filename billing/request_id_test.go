package billing

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	usagereporting "github.com/tinfoilsh/usage-reporting-go"
)

// usageDeliveryLimit is the control plane's limit for one usage delivery.
const usageDeliveryLimit = 2 << 20

func TestReportableRequestIDKeepsOnlyWhatTheControlPlaneStores(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   string
		kept bool
	}{
		{name: "normal", id: "req-1", kept: true},
		{name: "longest", id: strings.Repeat("a", maxReportedRequestIDBytes), kept: true},
		{name: "longest multibyte", id: strings.Repeat("é", maxReportedRequestIDBytes/2), kept: true},
		{name: "longest with characters JSON escapes", id: strings.Repeat("<", maxReportedRequestIDBytes), kept: true},
		{name: "empty", id: ""},
		{name: "one byte too long", id: strings.Repeat("a", maxReportedRequestIDBytes+1)},
		{name: "multibyte one byte too long", id: strings.Repeat("é", maxReportedRequestIDBytes/2) + "a"},
		{name: "tab", id: "req\t1"},
		{name: "delete", id: "req\x7f1"},
		{name: "C1 control", id: "req\u00851"},
		{name: "invalid UTF-8", id: "req\xff1"},
	} {
		want := ""
		if tc.kept {
			want = tc.id
		}
		if got := reportableRequestID(tc.id); got != want {
			t.Errorf("%s: kept %q, want %q", tc.name, got, want)
		}
	}
}

// sizeLimitedReceiver stands in for the control plane's usage endpoint. It
// rejects a delivery over the limit and returns the accepted events.
func sizeLimitedReceiver(t *testing.T) (url string, accepted func() []usagereporting.Event, rejected func() int) {
	t.Helper()
	var mu sync.Mutex
	var events []usagereporting.Event
	var tooLarge int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read delivery: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(body) > usageDeliveryLimit {
			tooLarge++
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var batch usagereporting.Batch
		if err := json.Unmarshal(body, &batch); err != nil {
			t.Errorf("decode delivery: %v", err)
		}
		events = append(events, batch.Events...)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() []usagereporting.Event {
			mu.Lock()
			defer mu.Unlock()
			return append([]usagereporting.Event(nil), events...)
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			return tooLarge
		}
}

func TestCollectorDropsUnusableRequestID(t *testing.T) {
	url, accepted, rejected := sizeLimitedReceiver(t)
	c := NewCollector(url, "router-test", "test-secret")
	for _, id := range []string{"req-1", strings.Repeat("a", maxReportedRequestIDBytes+1)} {
		c.AddEvent(Event{Timestamp: time.Now(), Model: "glm-5.3", PromptTokens: 3, RequestID: id, Enclave: "host0.example.com", RequestPath: "/v1/chat/completions", APIKey: "tk_test", CustomerRequests: 1})
	}
	c.Stop()

	events := accepted()
	if rejected() != 0 || len(events) != 2 {
		t.Fatalf("accepted %d events, rejected %d deliveries", len(events), rejected())
	}
	if events[0].RequestID != "req-1" || events[1].RequestID != "" {
		t.Fatalf("request IDs sent: %q and %d bytes, want req-1 and none", events[0].RequestID, len(events[1].RequestID))
	}
}

// Each event uses the largest field lengths the control plane accepts,
// including characters with the longest JSON encoding.
func TestLargestBatchFitsTheDeliveryLimit(t *testing.T) {
	url, accepted, rejected := sizeLimitedReceiver(t)
	c := NewCollector(url, "router-test", "test-secret")
	const events = 2*maxReportedBatchEvents + 1
	host := strings.Repeat(strings.Repeat("h", 62)+".", 5)[:253]
	for range events {
		c.AddEvent(Event{
			Timestamp:          time.Now(),
			Model:              strings.Repeat("&", 128),
			PromptTokens:       1 << 62,
			CachedPromptTokens: 1 << 62,
			CompletionTokens:   1 << 62,
			RequestID:          strings.Repeat("<", maxReportedRequestIDBytes),
			Enclave:            host,
			RequestPath:        "/" + strings.Repeat("<", 255),
			APIKey:             strings.Repeat("<", 512),
			CustomerRequests:   1,
		})
	}
	c.Stop()

	if got := len(accepted()); rejected() != 0 || got != events {
		t.Fatalf("accepted %d of %d events, rejected %d deliveries", got, events, rejected())
	}
}

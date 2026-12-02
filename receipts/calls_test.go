package receipts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sha(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// forwardCall builds a backend request for body under ctx, tracks it, and
// reads n bytes of it the way a transport does. n < 0 reads all of it.
func forwardCall(t *testing.T, ctx context.Context, body string, n int64) *http.Request {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	out, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://backend.test/v1/chat/completions", reader)
	if err != nil {
		t.Fatal(err)
	}
	TrackForward(out)
	if out.Body != nil && out.Body != http.NoBody {
		if n < 0 {
			_, _ = io.Copy(io.Discard, out.Body)
		} else {
			_, _ = io.CopyN(io.Discard, out.Body, n)
		}
	}
	return out
}

func TestForwardedDigestOfEachCall(t *testing.T) {
	const fullBody = `{"model":"glm-5-3","stream":true,"stream_options":{"include_usage":true}}`
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		full := forwardCall(t, r.Context(), fullBody, -1)
		RecordBackend(full.Context(), testBackend)
		partial := forwardCall(t, r.Context(), "0123456789", 4)
		RecordBackend(partial.Context(), testBackend)
		empty := forwardCall(t, r.Context(), "", -1)
		RecordBackend(empty.Context(), testBackend)
		// The transport sends the body again on a new connection. Only that
		// last sending counts, also when the first reading goes on.
		resent := forwardCall(t, r.Context(), "resent body", 3)
		again, err := resent.GetBody()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(io.Discard, again)
		_, _ = io.CopyN(io.Discard, resent.Body, 2)
		RecordBackend(resent.Context(), testBackend)
		// A call that the router did not track has no forwarded digest.
		RecordBackend(r.Context(), testBackend)
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))

	digest := func(bytes int64, complete bool, covered string) *RequestDigest {
		return &RequestDigest{Method: http.MethodPost, Path: "/v1/chat/completions", Bytes: bytes, Complete: complete, SHA256: sha(covered)}
	}
	want := []*RequestDigest{
		digest(int64(len(fullBody)), true, fullBody),
		digest(4, false, "0123"),
		digest(0, true, ""),
		digest(11, true, "resent body"),
		nil,
	}
	if len(receipt.Backends) != len(want) {
		t.Fatalf("%d backends, want %d", len(receipt.Backends), len(want))
	}
	for i, backend := range receipt.Backends {
		got := backend.Forwarded
		if (got == nil) != (want[i] == nil) || (got != nil && *got != *want[i]) {
			t.Fatalf("call %d forwarded = %+v, want %+v", i, got, want[i])
		}
	}

	for _, tc := range []struct {
		body string
		call int
	}{{fullBody, 0}, {"0123 and the rest", 1}, {"resent body", 3}} {
		matches, err := CheckForwarded(receipt, []byte(tc.body))
		if err != nil || len(matches) != 1 || matches[0] != tc.call {
			t.Fatalf("CheckForwarded(%q) = %v, %v; want call %d", tc.body, matches, err, tc.call)
		}
	}
	if _, err := CheckForwarded(receipt, []byte("a body the router never sent")); err == nil {
		t.Fatal("CheckForwarded accepted a body that matches no call")
	}
}

func TestNoRecorderLeavesRequestsAlone(t *testing.T) {
	out, err := http.NewRequest(http.MethodPost, "https://backend.test/v1/chat/completions", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	body, ctx := out.Body, out.Context()
	TrackForward(out)
	if out.Body != body || out.Context() != ctx {
		t.Fatal("TrackForward changed a request that has no receipt")
	}
	upstream := io.NopCloser(strings.NewReader("data"))
	if HoldBilling(context.Background(), upstream) != upstream {
		t.Fatal("HoldBilling wrapped a body that has no receipt")
	}
	RecordBilling(context.Background(), Billing{Model: "m"})
}

func TestBackendCallsAreListedInOrder(t *testing.T) {
	issuer := newTestIssuer(t)
	docUpload := Backend{Model: "doc-upload", Repo: "aptos-labs/doc", ReleaseTag: "v1", ReleaseDigest: testDigest, TLSKeyFP: testBackendFP}
	retry := testBackend
	retry.TLSKeyFP = strings.Repeat("bb", 32)
	calls := []Backend{docUpload, testBackend, retry, testBackend}
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, backend := range calls {
			RecordBackend(r.Context(), backend)
		}
		for i := 0; i < MaxBackends; i++ {
			RecordBackend(r.Context(), testBackend)
		}
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if len(receipt.Backends) != MaxBackends || !receipt.BackendsTruncated {
		t.Fatalf("%d backends, truncated %v", len(receipt.Backends), receipt.BackendsTruncated)
	}
	for i, backend := range calls {
		if receipt.Backends[i] != backend {
			t.Fatalf("call %d = %+v, want %+v", i, receipt.Backends[i], backend)
		}
	}
	if receipt.Model != testBackend.Model {
		t.Fatalf("model = %q", receipt.Model)
	}
}

func TestBillingRecords(t *testing.T) {
	records := []Billing{
		{Model: "glm-5-3", RequestID: "req-1", InputTokens: 120, CachedInputTokens: 100, OutputTokens: 30, CustomerRequests: 1},
		{Model: "websearch", CustomerRequests: 1},
	}
	for _, tc := range []struct {
		name     string
		count    int
		complete bool
	}{{"none", 0, true}, {"two", 2, true}, {"too many", MaxBilling + 2, false}} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := newTestIssuer(t)
			handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for i := 0; i < tc.count; i++ {
					RecordBilling(r.Context(), records[i%len(records)])
				}
				_, _ = io.WriteString(w, "{}")
			}))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
			receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
			if receipt.BillingComplete != tc.complete || len(receipt.Billing) != min(tc.count, MaxBilling) {
				t.Fatalf("billing complete %v with %d records", receipt.BillingComplete, len(receipt.Billing))
			}
			for i, record := range receipt.Billing {
				if record != records[i%len(records)] {
					t.Fatalf("record %d = %+v", i, record)
				}
			}
		})
	}
}

func TestReceiptWaitsForHeldBilling(t *testing.T) {
	issuer := newTestIssuer(t)
	late := Billing{Model: "glm-5-3", RequestID: "req-late", InputTokens: 50, OutputTokens: 7, CustomerRequests: 1}
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		body := HoldBilling(ctx, io.NopCloser(strings.NewReader("")))
		// The stream reader bills and closes its body after the reply ended.
		go func() {
			time.Sleep(50 * time.Millisecond)
			RecordBilling(ctx, late)
			_ = body.Close()
			_ = body.Close()
		}()
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if !receipt.BillingComplete || len(receipt.Billing) != 1 || receipt.Billing[0] != late {
		t.Fatalf("billing complete %v, records %+v", receipt.BillingComplete, receipt.Billing)
	}
}

func TestBillingWaitIsBounded(t *testing.T) {
	issuer := newTestIssuer(t)
	issuer.billingWait = 30 * time.Millisecond
	early := Billing{Model: "glm-5-3", InputTokens: 9, CustomerRequests: 1}
	var ctx context.Context
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx = r.Context()
		RecordBilling(ctx, early)
		HoldBilling(ctx, io.NopCloser(strings.NewReader(""))) // never closed
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	start := time.Now()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	if waited := time.Since(start); waited < issuer.billingWait {
		t.Fatalf("the receipt waited %v, less than the billing wait", waited)
	}
	// A record after signing does not change the signed receipt.
	RecordBilling(ctx, Billing{Model: "glm-5-3", InputTokens: 1000})
	RecordBackend(ctx, testBackend)
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if receipt.BillingComplete || len(receipt.Billing) != 1 || receipt.Billing[0] != early || len(receipt.Backends) != 0 {
		t.Fatalf("billing complete %v, records %+v, backends %+v", receipt.BillingComplete, receipt.Billing, receipt.Backends)
	}
}

func TestParseReceiptChecksCallsAndBilling(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		RecordBackend(forwardCall(t, r.Context(), "{}", -1).Context(), testBackend)
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	parse := func(r Receipt) error {
		payload, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseReceipt(payload)
		return err
	}
	if err := parse(*receipt); err != nil {
		t.Fatalf("a signed receipt does not parse again: %v", err)
	}
	badHash := *receipt
	badHash.Backends = []Backend{testBackend}
	badHash.Backends[0].Forwarded = &RequestDigest{Method: http.MethodPost, Path: "/v1/x", SHA256: "abc"}
	noBilling := *receipt
	noBilling.Billing = nil
	tooMuchBilling := *receipt
	tooMuchBilling.Billing = make([]Billing, MaxBilling+1)
	for name, bad := range map[string]Receipt{"forwarded hash": badHash, "no billing list": noBilling, "billing too long": tooMuchBilling} {
		if err := parse(bad); err == nil {
			t.Fatalf("%s: ParseReceipt accepted it", name)
		}
	}
}

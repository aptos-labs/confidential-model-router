package manager

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-model-router/billing"
	"github.com/tinfoilsh/confidential-model-router/receipts"
)

const (
	receiptTestRepo   = "aptos-labs/receipt-test-model"
	receiptTestTag    = "v0.0.19"
	receiptTestDigest = "8ef0401600000000000000000000000000000000000000000000000000000001"
	receiptTestFP     = "cc00000000000000000000000000000000000000000000000000000000000003"
)

func newReceiptTestIssuer(t *testing.T) *receipts.Issuer {
	t.Helper()
	issuer, err := receipts.NewIssuer(receipts.Config{
		KeySource:     receipts.KeySourceEphemeral,
		StoreMaxBytes: 1 << 20,
		StoreTTL:      time.Hour,
		RouterVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// receiptFor fetches and verifies the receipt of a reply that handler served.
func receiptFor(t *testing.T, issuer *receipts.Issuer, handler http.Handler, reply *httptest.ResponseRecorder, token string) *receipts.Receipt {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"receipt_id": reply.Header().Get(receipts.HeaderReceiptID)})
	r := httptest.NewRequest(http.MethodPost, receipts.PathReceipts, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	var fetched struct {
		Receipt receipts.Envelope `json:"receipt"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &fetched) != nil {
		t.Fatalf("fetch: status %d body %s", w.Code, w.Body.String())
	}
	doc, public, err := receipts.ParseKeyDocument(issuer.KeyDocument())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := receipts.OpenReceipt(fetched.Receipt, public, doc.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestVerificationCarriesPinnedDigest(t *testing.T) {
	f := newLegacyFixture()
	v, err := f.verifier.verifyWithin(context.Background(), "host.example", legacyTestRepo)
	if err != nil {
		t.Fatal(err)
	}
	if v.CodeDigest != f.digest || v.CodeTag != f.tag || v.ConfigRepo != legacyTestRepo {
		t.Fatalf("verification names %s %s@%s", v.ConfigRepo, v.CodeTag, v.CodeDigest)
	}
}

func TestReceiptBackendCarriesVerifiedRelease(t *testing.T) {
	state := newReleaseAttestationState(time.Now().Add(time.Hour), time.Now(), receiptTestRepo, receiptTestTag, receiptTestDigest)
	header := http.Header{"X-Request-Id": {"chatcmpl-abc"}}
	got := receiptBackend("glm-5-3", receiptTestFP, state, header)
	want := receipts.Backend{
		Model: "glm-5-3", Repo: receiptTestRepo, ReleaseTag: receiptTestTag, ReleaseDigest: receiptTestDigest,
		TLSKeyFP: receiptTestFP, BackendRequestID: "chatcmpl-abc",
	}
	if got != want {
		t.Fatalf("backend = %+v", got)
	}
	// A renewal replaces the snapshot; the receipt follows it.
	state.current.Store(&verifiedAttestation{expiresAt: time.Now().Add(time.Hour), repo: receiptTestRepo, codeTag: "v0.0.20", codeDigest: strings.Repeat("d", 64)})
	if renewed := receiptBackend("glm-5-3", receiptTestFP, state, nil); renewed.ReleaseTag != "v0.0.20" || renewed.ReleaseDigest != strings.Repeat("d", 64) {
		t.Fatalf("renewed backend = %+v", renewed)
	}
	if bare := receiptBackend("m", receiptTestFP, nil, nil); bare.Repo != "" || bare.ReleaseDigest != "" || bare.Model != "m" {
		t.Fatalf("backend without attestation = %+v", bare)
	}
	for _, id := range []string{strings.Repeat("x", maxBackendRequestID+1), "has space", "tab\tid", "nul\x00", "ü"} {
		if got := backendRequestID(http.Header{"X-Request-Id": {id}}); got != "" {
			t.Fatalf("backendRequestID(%q) = %q", id, got)
		}
	}
}

func TestPostToEnclaveRecordsBackend(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "backend-req-7")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(ts.Close)
	e := &Enclave{
		host:        strings.TrimPrefix(ts.URL, "https://"),
		modelName:   "glm-5-3",
		tlsKeyFP:    receiptTestFP,
		cb:          newCircuitBreaker(),
		attestation: newReleaseAttestationState(time.Now().Add(time.Hour), time.Now(), receiptTestRepo, receiptTestTag, receiptTestDigest),
	}
	issuer := newReceiptTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reserveTestDispatch(t, e)
		resp, err := postToEnclave(r.Context(), ts.Client(), e, "/v1/chat/completions", []byte("{}"), nil, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(w, resp.Body)
	}))
	reply := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"glm-5-3"}`))
	request.Header.Set("Authorization", "Bearer sk-1")
	handler.ServeHTTP(reply, request)

	receipt := receiptFor(t, issuer, handler, reply, "sk-1")
	want := receipts.Backend{
		Model: "glm-5-3", Repo: receiptTestRepo, ReleaseTag: receiptTestTag, ReleaseDigest: receiptTestDigest,
		TLSKeyFP: receiptTestFP, BackendRequestID: "backend-req-7",
	}
	emptyObject := sha256.Sum256([]byte("{}"))
	forwarded := receipts.RequestDigest{
		Method: http.MethodPost, Path: "/v1/chat/completions", Bytes: 2, Complete: true, SHA256: hex.EncodeToString(emptyObject[:]),
	}
	if receipt.Model != "glm-5-3" || len(receipt.Backends) != 1 {
		t.Fatalf("model %q backends %+v", receipt.Model, receipt.Backends)
	}
	got := receipt.Backends[0]
	if got.Forwarded == nil || *got.Forwarded != forwarded {
		t.Fatalf("forwarded = %+v, want %+v", got.Forwarded, forwarded)
	}
	got.Forwarded = nil
	if got != want {
		t.Fatalf("backend = %+v", got)
	}
}

// plainProxy returns the proxy of newProxy for a plain HTTP test backend. It
// keeps the proxy's own Director, which tracks the forwarded body.
func plainProxy(backendURL *url.URL, collector *billing.Collector) *httputil.ReverseProxy {
	state := newReleaseAttestationState(time.Now().Add(time.Hour), time.Now(), receiptTestRepo, receiptTestTag, receiptTestDigest)
	proxy := newProxy(backendURL.Host, receiptTestFP, "glm-5-3", collector, newCircuitBreaker(), state)
	director := proxy.Director
	proxy.Director = func(req *http.Request) {
		director(req)
		req.URL.Scheme = backendURL.Scheme
	}
	proxy.Transport = http.DefaultTransport
	return proxy
}

func TestProxyRecordsAnsweringBackend(t *testing.T) {
	received := make(chan []byte, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- body
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "proxied-req-1")
		_, _ = io.WriteString(w, `{"choices":[]}`)
	}))
	t.Cleanup(backend.Close)
	backendURL, _ := url.Parse(backend.URL)
	collector := billing.NewCollector("", "", "")
	t.Cleanup(collector.Stop)

	issuer := newReceiptTestIssuer(t)
	handler := issuer.Middleware(plainProxy(backendURL, collector))
	reply := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"glm-5-3"}`))
	request.Header.Set("Authorization", "Bearer sk-2")
	handler.ServeHTTP(reply, request)
	if reply.Code != http.StatusOK {
		t.Fatalf("status %d", reply.Code)
	}
	receipt := receiptFor(t, issuer, handler, reply, "sk-2")
	if len(receipt.Backends) != 1 || receipt.Backends[0].ReleaseDigest != receiptTestDigest ||
		receipt.Backends[0].TLSKeyFP != receiptTestFP || receipt.Backends[0].BackendRequestID != "proxied-req-1" {
		t.Fatalf("backends = %+v", receipt.Backends)
	}
	if _, _, err := receipts.CheckResponse(receipt, reply.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := receipts.CheckForwarded(receipt, <-received); err != nil {
		t.Fatal(err)
	}
	// The reply carries no usage, so the router bills one request and no tokens.
	wantBilling := receipts.Billing{Model: "glm-5-3", RequestID: "proxied-req-1", CustomerRequests: 1}
	if !receipt.BillingComplete || len(receipt.Billing) != 1 || receipt.Billing[0] != wantBilling {
		t.Fatalf("billing complete %v, records %+v", receipt.BillingComplete, receipt.Billing)
	}
}

func TestReceiptBillingMeters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event billing.Event
		want  receipts.Billing
	}{
		{
			"tokens",
			billing.Event{Model: "glm-5-3", RequestID: "chatcmpl-1", PromptTokens: 120, CachedPromptTokens: 100, CompletionTokens: 30, TotalTokens: 150, CustomerRequests: 1},
			receipts.Billing{Model: "glm-5-3", RequestID: "chatcmpl-1", InputTokens: 120, CachedInputTokens: 100, OutputTokens: 30, CustomerRequests: 1},
		},
		{
			"total only",
			billing.Event{Model: "embed", TotalTokens: 42, CustomerRequests: 1},
			receipts.Billing{Model: "embed", InputTokens: 42, CustomerRequests: 1},
		},
		{
			"cached above prompt",
			billing.Event{Model: "m", PromptTokens: 10, CachedPromptTokens: 25, CustomerRequests: 1},
			receipts.Billing{Model: "m", InputTokens: 10, CachedInputTokens: 10, CustomerRequests: 1},
		},
		{
			"harness turn with an unusable request ID",
			billing.Event{Model: "m", PromptTokens: 5, CompletionTokens: 2, RequestID: strings.Repeat("x", maxBackendRequestID+1)},
			receipts.Billing{Model: "m", InputTokens: 5, OutputTokens: 2},
		},
	} {
		if got := receiptBilling(tc.event); got != tc.want {
			t.Fatalf("%s: receiptBilling = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// leavingClient is a ResponseWriter whose client leaves after the first write:
// later writes fail and the request context is cancelled.
type leavingClient struct {
	header http.Header
	cancel context.CancelFunc
	mu     sync.Mutex
	writes int
}

func (c *leavingClient) Header() http.Header { return c.header }
func (c *leavingClient) WriteHeader(int)     {}
func (c *leavingClient) Flush()              {}

func (c *leavingClient) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes++
	if c.writes > 1 {
		c.cancel()
		return 0, errors.New("client left")
	}
	return len(p), nil
}

// lateEndTransport makes a backend stream report its end 300 ms after the
// request context is cancelled, as a backend does that notices a gone client
// late.
type lateEndTransport struct{ base http.RoundTripper }

func (t lateEndTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err == nil {
		resp.Body = &lateEndBody{ReadCloser: resp.Body, ctx: req.Context()}
	}
	return resp, err
}

type lateEndBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b *lateEndBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && b.ctx.Err() != nil {
		time.Sleep(300 * time.Millisecond)
	}
	return n, err
}

// streamWithRunningUsage is a backend that streams chunks with continuous
// usage stats until its request ends.
func streamWithRunningUsage(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Request-Id", "stream-req-1")
	for i := 1; ; i++ {
		chunk := fmt.Sprintf("data: {\"choices\":[{\"delta\":{\"content\":\"t%d\"}}],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":%d,\"total_tokens\":%d}}\n\n", i, i, 11+i)
		if _, err := io.WriteString(w, chunk); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestReceiptWaitsForStreamBillingAfterTheProxyEnds(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(streamWithRunningUsage))
	t.Cleanup(backend.Close)
	backendURL, _ := url.Parse(backend.URL)
	collector := billing.NewCollector("", "", "")
	t.Cleanup(collector.Stop)
	proxy := plainProxy(backendURL, collector)
	proxy.Transport = lateEndTransport{base: http.DefaultTransport}
	issuer := newReceiptTestIssuer(t)
	handler := issuer.Middleware(proxy)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &leavingClient{header: http.Header{}, cancel: cancel}
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"glm-5-3","stream":true}`)).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer sk-4")
	func() {
		// The proxy unwinds with http.ErrAbortHandler when the client write fails.
		defer func() {
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}()
		handler.ServeHTTP(client, request)
	}()

	reply := httptest.NewRecorder()
	reply.Header().Set(receipts.HeaderReceiptID, client.header.Get(receipts.HeaderReceiptID))
	receipt := receiptFor(t, issuer, handler, reply, "sk-4")
	if receipt.End != receipts.EndClientDisconnected {
		t.Fatalf("end = %s", receipt.End)
	}
	if !receipt.BillingComplete || len(receipt.Billing) != 1 || receipt.Billing[0].InputTokens != 11 ||
		receipt.Billing[0].OutputTokens < 1 || receipt.Billing[0].RequestID != "stream-req-1" {
		t.Fatalf("billing complete %v, records %+v", receipt.BillingComplete, receipt.Billing)
	}
}

func TestReceiptListsBillingOfAStreamTheClientLeft(t *testing.T) {
	const requestBody = `{"model":"glm-5-3","stream":true}`
	backend := httptest.NewServer(http.HandlerFunc(streamWithRunningUsage))
	t.Cleanup(backend.Close)
	backendURL, _ := url.Parse(backend.URL)
	collector := billing.NewCollector("", "", "")
	t.Cleanup(collector.Stop)
	issuer := newReceiptTestIssuer(t)
	router := httptest.NewServer(issuer.Middleware(plainProxy(backendURL, collector)))
	t.Cleanup(router.Close)
	client := &http.Client{Transport: &http.Transport{}}

	ctx, cancel := context.WithCancel(context.Background())
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, router.URL+"/v1/chat/completions", strings.NewReader(requestBody))
	request.Header.Set("Authorization", "Bearer sk-3")
	resp, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Header.Get(receipts.HeaderReceiptID)
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first line %q, %v", line, err)
	}
	cancel()
	_ = resp.Body.Close()

	// The receipt is stored once the stream reader has billed what the
	// client got.
	var envelope receipts.Envelope
	deadline := time.Now().Add(5 * time.Second)
	for {
		fetchBody, _ := json.Marshal(map[string]string{"receipt_id": id})
		fetchRequest, _ := http.NewRequest(http.MethodPost, router.URL+receipts.PathReceipts, bytes.NewReader(fetchBody))
		fetchRequest.Header.Set("Authorization", "Bearer sk-3")
		fetched, err := client.Do(fetchRequest)
		if err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Receipt receipts.Envelope `json:"receipt"`
		}
		decodeErr := json.NewDecoder(fetched.Body).Decode(&reply)
		_ = fetched.Body.Close()
		if fetched.StatusCode == http.StatusOK && decodeErr == nil {
			envelope = reply.Receipt
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no receipt: status %d", fetched.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
	doc, public, err := receipts.ParseKeyDocument(issuer.KeyDocument())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := receipts.OpenReceipt(envelope, public, doc.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.End != receipts.EndClientDisconnected {
		t.Fatalf("end = %s", receipt.End)
	}
	if !receipt.BillingComplete || len(receipt.Billing) != 1 {
		t.Fatalf("billing complete %v, records %+v", receipt.BillingComplete, receipt.Billing)
	}
	record := receipt.Billing[0]
	if record.Model != "glm-5-3" || record.RequestID != "stream-req-1" || record.InputTokens != 11 ||
		record.OutputTokens < 1 || record.CustomerRequests != 1 {
		t.Fatalf("billing record = %+v", record)
	}
	if _, err := receipts.CheckForwarded(receipt, []byte(requestBody)); err != nil {
		t.Fatal(err)
	}
}

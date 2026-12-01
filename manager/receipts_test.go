package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	if receipt.Model != "glm-5-3" || len(receipt.Backends) != 1 || receipt.Backends[0] != want {
		t.Fatalf("model %q backends %+v", receipt.Model, receipt.Backends)
	}
}

func TestProxyRecordsAnsweringBackend(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "proxied-req-1")
		_, _ = io.WriteString(w, `{"choices":[]}`)
	}))
	t.Cleanup(backend.Close)
	backendURL, _ := url.Parse(backend.URL)
	collector := billing.NewCollector("", "", "")
	t.Cleanup(collector.Stop)
	state := newReleaseAttestationState(time.Now().Add(time.Hour), time.Now(), receiptTestRepo, receiptTestTag, receiptTestDigest)
	proxy := newProxy(backendURL.Host, receiptTestFP, "glm-5-3", collector, newCircuitBreaker(), state)
	proxy.Director = func(req *http.Request) {
		req.URL.Scheme = backendURL.Scheme
		req.URL.Host = backendURL.Host
	}
	proxy.Transport = http.DefaultTransport

	issuer := newReceiptTestIssuer(t)
	handler := issuer.Middleware(proxy)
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
}

package receipts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testToken     = "sk-test-caller"
	testDigest    = "8ef0401600000000000000000000000000000000000000000000000000000001"
	testBackendFP = "aa00000000000000000000000000000000000000000000000000000000000002"
)

var testBackend = Backend{
	Model:            "glm-5-3",
	Repo:             "aptos-labs/test-model",
	ReleaseTag:       "v0.0.19",
	ReleaseDigest:    testDigest,
	TLSKeyFP:         testBackendFP,
	BackendRequestID: "req-1",
}

func newTestIssuer(t *testing.T) *Issuer {
	t.Helper()
	issuer, err := NewIssuer(Config{
		KeySource:     KeySourceEphemeral,
		StoreMaxBytes: 1 << 20,
		StoreTTL:      time.Hour,
		RouterVersion: "v0.0.175-aptos.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// testKey returns the verifying key from the issuer's key document, the way
// a client gets it.
func testKey(t *testing.T, issuer *Issuer) (ed25519.PublicKey, string) {
	t.Helper()
	doc, public, err := ParseKeyDocument(issuer.KeyDocument())
	if err != nil {
		t.Fatal(err)
	}
	return public, doc.KeyID
}

func inferenceRequest(body, token string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

type fetchReply struct {
	Receipt Envelope        `json:"receipt"`
	Key     json.RawMessage `json:"key"`
}

// fetch asks the middleware for a stored receipt.
func fetch(t *testing.T, handler http.Handler, id, token string) (int, fetchReply) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"receipt_id": id})
	r := httptest.NewRequest(http.MethodPost, PathReceipts, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	var reply fetchReply
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatalf("decoding the fetch reply: %v", err)
		}
	}
	return w.Code, reply
}

// fetchVerified fetches a receipt and checks its signature.
func fetchVerified(t *testing.T, issuer *Issuer, handler http.Handler, id string) *Receipt {
	t.Helper()
	status, reply := fetch(t, handler, id, testToken)
	if status != http.StatusOK {
		t.Fatalf("fetch status = %d", status)
	}
	if !bytes.Equal(reply.Key, issuer.KeyDocument()) {
		t.Fatalf("fetch reply carries another key document")
	}
	public, keyID := testKey(t, issuer)
	receipt, err := OpenReceipt(reply.Receipt, public, keyID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ReceiptID != id {
		t.Fatalf("receipt_id = %s, want %s", receipt.ReceiptID, id)
	}
	return receipt
}

// sseEvents returns n chat completion chunk events and the final event.
func sseEvents(n int) []string {
	events := make([]string, 0, n+1)
	for i := 0; i < n; i++ {
		events = append(events, `data: {"choices":[{"delta":{"content":"token `+strings.Repeat("x", i%7)+`"}}]}`+"\n\n")
	}
	return append(events, "data: [DONE]\n\n")
}

// streamHandler writes events one by one and flushes after each, as a backend
// stream does. It records testBackend first.
func streamHandler(events []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		RecordBackend(r.Context(), testBackend)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, event := range events {
			if _, err := w.Write([]byte(event)); err != nil {
				panic(http.ErrAbortHandler)
			}
			w.(http.Flusher).Flush()
		}
	})
}

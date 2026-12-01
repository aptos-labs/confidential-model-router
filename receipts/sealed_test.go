package receipts

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	ehbpclient "github.com/tinfoilsh/encrypted-http-body-protocol/client"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
)

// wire keeps what leaves the server after the EHBP middleware, as a party
// in front of the enclave would see it.
type wire struct {
	mu      sync.Mutex
	body    bytes.Buffer
	headers []http.Header
}

type wireWriter struct {
	http.ResponseWriter
	wire *wire
}

func (w *wireWriter) Write(p []byte) (int, error) {
	w.wire.mu.Lock()
	w.wire.body.Write(p)
	w.wire.mu.Unlock()
	return w.ResponseWriter.Write(p)
}

func (w *wireWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (o *wire) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&wireWriter{ResponseWriter: w, wire: o}, r)
		o.mu.Lock()
		o.headers = append(o.headers, w.Header().Clone())
		o.mu.Unlock()
	})
}

func (o *wire) shows(text string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if bytes.Contains(o.body.Bytes(), []byte(text)) {
		return true
	}
	for _, header := range o.headers {
		for _, values := range header {
			for _, value := range values {
				if strings.Contains(value, text) {
					return true
				}
			}
		}
	}
	return false
}

// TestSealedModeReceipt runs the EHBP middleware of the shim in front of the
// router, as in the CVM. The router hashes the plaintext, the receipt travels
// inside the sealed body, and no hash crosses the wire in clear.
func TestSealedModeReceipt(t *testing.T) {
	issuer := newTestIssuer(t)
	server, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	events := sseEvents(4)
	var routerSaw []byte
	router := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routerSaw, _ = io.ReadAll(r.Body)
		streamHandler(events).ServeHTTP(w, r)
	}))
	observed := &wire{}
	ts := httptest.NewServer(observed.wrap(server.Middleware()(router)))
	defer ts.Close()

	attested, err := identity.FromPublicKeyBytes(server.MarshalPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	transport, err := ehbpclient.NewTransportWithIdentity(attested, ehbpclient.WithHTTPClient(ts.Client()))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}

	const requestBody = `{"model":"glm-5-3","stream":true,"messages":[{"role":"user","content":"sealed prompt"}]}`
	request, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", strings.NewReader(requestBody))
	request.Header.Set("Authorization", "Bearer "+testToken)
	request.Header.Set(HeaderReceiptRequest, InlineValue)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(routerSaw) != requestBody {
		t.Fatalf("router read %q, not the plaintext", routerSaw)
	}

	reply, envelope, found, err := SplitInlineReceipt(plain)
	if err != nil || !found {
		t.Fatalf("inline receipt: found %v, err %v", found, err)
	}
	public, keyID := testKey(t, issuer)
	receipt, err := OpenReceipt(envelope, public, keyID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ReceiptID != response.Header.Get(HeaderReceiptID) {
		t.Fatal("receipt_id differs from the header")
	}
	if err := CheckRequest(receipt, []byte(requestBody)); err != nil {
		t.Fatal(err)
	}
	if check, _, err := CheckResponse(receipt, reply); err != nil || check != ResponseCheckFull {
		t.Fatalf("CheckResponse = %q, %v", check, err)
	}

	// A sealed fetch: POST carries a body, so EHBP seals the reply too.
	fetchRequest, _ := http.NewRequest(http.MethodPost, ts.URL+PathReceipts, strings.NewReader(`{"receipt_id":"`+receipt.ReceiptID+`"}`))
	fetchRequest.Header.Set("Authorization", "Bearer "+testToken)
	fetchResponse, err := client.Do(fetchRequest)
	if err != nil {
		t.Fatal(err)
	}
	fetched, _ := io.ReadAll(fetchResponse.Body)
	fetchResponse.Body.Close()
	var stored fetchReply
	if fetchResponse.StatusCode != http.StatusOK || json.Unmarshal(fetched, &stored) != nil {
		t.Fatalf("sealed fetch: status %d body %q", fetchResponse.StatusCode, fetched)
	}
	if again, err := OpenReceipt(stored.Receipt, public, keyID); err != nil || again.Response.SHA256 != receipt.Response.SHA256 {
		t.Fatalf("fetched receipt: %v", err)
	}

	// Nothing of the receipt or the content crossed the wire in clear. The
	// receipt ID is the only receipt value in the open, in its header.
	for _, secret := range []string{
		receipt.Request.SHA256,
		receipt.Response.SHA256,
		receipt.Response.SSE.Chain,
		envelope.Payload[:40],
		envelope.Signatures[0].Sig[:40],
		stored.Receipt.Payload[:40],
		"sealed prompt",
		"data: [DONE]",
	} {
		if observed.shows(secret) {
			t.Fatalf("%.40q crossed the wire in clear", secret)
		}
	}
	if !observed.shows(receipt.ReceiptID) {
		t.Fatal("test cannot see the open header: the wire capture is broken")
	}
}

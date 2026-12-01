//go:build localharness

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-model-router/manager"
	"github.com/tinfoilsh/confidential-model-router/receipts"
)

const (
	receiptHarnessRepo   = "aptos-labs/receipt-harness-model"
	receiptHarnessTag    = "v0.0.19"
	receiptHarnessDigest = "8ef0401600000000000000000000000000000000000000000000000000000009"
)

func newReceiptHarnessIssuer(t *testing.T) *receipts.Issuer {
	t.Helper()
	issuer, err := receipts.NewIssuer(receipts.Config{
		KeySource:     receipts.KeySourceEphemeral,
		StoreMaxBytes: 1 << 20,
		StoreTTL:      time.Hour,
		RouterVersion: "harness",
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func allowAdmission(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, `{"org_id":%q,"rate_limit":{"decision":"allowed","retry_after_seconds":0}}`, admissionTestOrg)
}

// harnessReceipt fetches the receipt of reply through the full router handler
// and verifies it with the key document from the key path.
func harnessReceipt(t *testing.T, handler http.Handler, reply *httptest.ResponseRecorder) *receipts.Receipt {
	t.Helper()
	keyReply := httptest.NewRecorder()
	handler.ServeHTTP(keyReply, httptest.NewRequest(http.MethodGet, receipts.PathReceiptKey, nil))
	if keyReply.Code != http.StatusOK || keyReply.Header().Get(sourceOfferHeader) == "" {
		t.Fatalf("key path: status %d, source header %q", keyReply.Code, keyReply.Header().Get(sourceOfferHeader))
	}
	doc, public, err := receipts.ParseKeyDocument(keyReply.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"receipt_id": reply.Header().Get(receipts.HeaderReceiptID)})
	fetchRequest := httptest.NewRequest(http.MethodPost, receipts.PathReceipts, bytes.NewReader(body))
	fetchRequest.Header.Set("Authorization", "Bearer "+usageContextTestKey)
	fetched := httptest.NewRecorder()
	handler.ServeHTTP(fetched, fetchRequest)
	var decoded struct {
		Receipt receipts.Envelope `json:"receipt"`
	}
	if fetched.Code != http.StatusOK || json.Unmarshal(fetched.Body.Bytes(), &decoded) != nil {
		t.Fatalf("fetch: status %d body %s", fetched.Code, fetched.Body.String())
	}
	receipt, err := receipts.OpenReceipt(decoded.Receipt, public, doc.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestRouterReceiptsThroughProxy(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", streaming), func(t *testing.T) {
			em, harness := newAdmissionHarness(t, http.HandlerFunc(allowAdmission), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(receipts.HeaderReceiptRequest) != "" {
					t.Error("the receipt opt-in header reached the backend")
				}
				w.Header().Set("X-Request-Id", "backend-req-1")
				w.Header().Set(receipts.HeaderReceiptID, strings.Repeat("0", 32))
				if streaming {
					w.Header().Set("Content-Type", "text/event-stream")
					io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
					w.(http.Flusher).Flush()
					io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}\n\ndata: [DONE]\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`)
			}), admissionTestOrg, false)
			if err := manager.SetFakeEnclaveReleaseForTest(em, admissionTestModel, receiptHarnessRepo, receiptHarnessTag, receiptHarnessDigest); err != nil {
				t.Fatal(err)
			}
			issuer := newReceiptHarnessIssuer(t)
			handler := routerHTTPHandler(issuer, harness)

			requestBody := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hello"}],"stream":%t}`, admissionTestModel, streaming)
			request := admissionRequest("/v1/chat/completions", requestBody, usageContextTestKey)
			request.Header.Set(receipts.HeaderReceiptRequest, receipts.InlineValue)
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, request)
			harness.client.refreshes.Wait()
			if reply.Code != http.StatusOK || reply.Header().Get(sourceOfferHeader) == "" {
				t.Fatalf("status %d headers %v body %s", reply.Code, reply.Header(), reply.Body.String())
			}
			id := reply.Header().Get(receipts.HeaderReceiptID)
			if id == strings.Repeat("0", 32) || id == "" {
				t.Fatalf("receipt ID header = %q", id)
			}

			body := reply.Body.Bytes()
			if streaming {
				var envelope receipts.Envelope
				var found bool
				var err error
				body, envelope, found, err = receipts.SplitInlineReceipt(body)
				if err != nil || !found || envelope.Payload == "" {
					t.Fatalf("inline receipt: found %v, err %v", found, err)
				}
			}
			receipt := harnessReceipt(t, handler, reply)
			if receipt.ReceiptID != id || receipt.End != receipts.EndComplete || receipt.Model != admissionTestModel {
				t.Fatalf("receipt id %s end %s model %s", receipt.ReceiptID, receipt.End, receipt.Model)
			}
			if err := receipts.CheckRequest(receipt, []byte(requestBody)); err != nil {
				t.Fatal(err)
			}
			if check, _, err := receipts.CheckResponse(receipt, body); err != nil || check != receipts.ResponseCheckFull {
				t.Fatalf("CheckResponse = %q, %v", check, err)
			}
			if len(receipt.Backends) != 1 {
				t.Fatalf("backends = %+v", receipt.Backends)
			}
			backend := receipt.Backends[0]
			if backend.Model != admissionTestModel || backend.Repo != receiptHarnessRepo || backend.ReleaseTag != receiptHarnessTag ||
				backend.ReleaseDigest != receiptHarnessDigest || len(backend.TLSKeyFP) != 64 || backend.BackendRequestID != "backend-req-1" {
				t.Fatalf("backend = %+v", backend)
			}
			if (receipt.Response.SSE != nil) != streaming {
				t.Fatalf("sse digest = %+v", receipt.Response.SSE)
			}
		})
	}
}

func TestRouterReceiptListsFailedOverReplica(t *testing.T) {
	em, harness := newAdmissionHarness(t, http.HandlerFunc(allowAdmission), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		http.Error(w, "engine unavailable", http.StatusBadGateway)
	}), admissionTestOrg, false)
	model, _ := em.GetModel(admissionTestModel)
	var firstHost string
	for host := range model.Enclaves {
		firstHost = host
	}
	secondHost := addAdmissionBackend(t, em, admissionTestModel, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"content":"recovered"}}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`)
	}))
	if err := manager.ConfigureReservationsForTest(em, admissionTestModel, model.Reservations, []string{firstHost, secondHost}); err != nil {
		t.Fatal(err)
	}
	if err := manager.SetFakeEnclaveReleaseForTest(em, admissionTestModel, receiptHarnessRepo, receiptHarnessTag, receiptHarnessDigest); err != nil {
		t.Fatal(err)
	}
	issuer := newReceiptHarnessIssuer(t)
	handler := routerHTTPHandler(issuer, harness)
	requestBody := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hello"}]}`, admissionTestModel)
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, admissionRequest("/v1/chat/completions", requestBody, usageContextTestKey))
	harness.client.refreshes.Wait()
	if reply.Code != http.StatusOK || !strings.Contains(reply.Body.String(), "recovered") {
		t.Fatalf("status %d body %s", reply.Code, reply.Body.String())
	}
	receipt := harnessReceipt(t, handler, reply)
	if len(receipt.Backends) != 2 || receipt.Backends[0].TLSKeyFP == receipt.Backends[1].TLSKeyFP {
		t.Fatalf("backends = %+v", receipt.Backends)
	}
	for _, backend := range receipt.Backends {
		if backend.Model != admissionTestModel || backend.ReleaseDigest != receiptHarnessDigest {
			t.Fatalf("backend = %+v", backend)
		}
	}
	if _, _, err := receipts.CheckResponse(receipt, reply.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
}

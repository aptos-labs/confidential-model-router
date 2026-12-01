package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/enclave"

	"github.com/tinfoilsh/confidential-model-router/receipts"
)

const (
	cliToken  = "sk-cli"
	cliDigest = "8ef0401600000000000000000000000000000000000000000000000000000001"
	// cliForwarded is the request after the router's changes, as the backend gets it.
	cliForwarded = `{"model":"glm-5-3","messages":[{"role":"user","content":"hi"}],"stream_options":{"include_usage":true}}`
)

var cliBilling = receipts.Billing{Model: "glm-5-3", RequestID: "chatcmpl-cli", InputTokens: 12, CachedInputTokens: 4, OutputTokens: 3, CustomerRequests: 1}

type served struct {
	issuer  *receipts.Issuer
	handler http.Handler
	request []byte
	reply   []byte
	id      string
}

// serve runs one request through the receipt middleware in front of a
// handler that writes the given reply.
func serve(t *testing.T, contentType string, chunks []string, inline bool) served {
	return serveAborting(t, contentType, chunks, inline, false)
}

// serveAborting is serve, but when abort is true the handler then unwinds as
// the proxy does after a backend stream breaks.
func serveAborting(t *testing.T, contentType string, chunks []string, inline, abort bool) served {
	t.Helper()
	issuer, err := receipts.NewIssuer(receipts.Config{KeySource: receipts.KeySourceEphemeral, StoreMaxBytes: 1 << 20, StoreTTL: time.Hour, RouterVersion: "cli-test"})
	if err != nil {
		t.Fatal(err)
	}
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		out, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "https://backend.test/v1/chat/completions", strings.NewReader(cliForwarded))
		if err != nil {
			t.Error(err)
			return
		}
		receipts.TrackForward(out)
		_, _ = io.ReadAll(out.Body)
		receipts.RecordBackend(out.Context(), receipts.Backend{Model: "glm-5-3", Repo: "aptos-labs/m", ReleaseTag: "v1", ReleaseDigest: cliDigest, TLSKeyFP: strings.Repeat("a", 64)})
		receipts.RecordBilling(r.Context(), cliBilling)
		w.Header().Set("Content-Type", contentType)
		for _, chunk := range chunks {
			_, _ = io.WriteString(w, chunk)
		}
		if abort {
			panic(http.ErrAbortHandler)
		}
	}))
	request := []byte(`{"model":"glm-5-3","messages":[{"role":"user","content":"hi"}]}`)
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(request))
	r.Header.Set("Authorization", "Bearer "+cliToken)
	if inline {
		r.Header.Set(receipts.HeaderReceiptRequest, receipts.InlineValue)
	}
	w := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}()
		handler.ServeHTTP(w, r)
	}()
	return served{issuer: issuer, handler: handler, request: request, reply: w.Body.Bytes(), id: w.Header().Get(receipts.HeaderReceiptID)}
}

func (s served) fetchReply(t *testing.T) []byte {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"receipt_id": s.id})
	r := httptest.NewRequest(http.MethodPost, receipts.PathReceipts, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+cliToken)
	w := httptest.NewRecorder()
	s.handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("fetch status %d", w.Code)
	}
	return w.Body.Bytes()
}

func writeFiles(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, http.DefaultTransport.(*http.Transport))
	return code, stdout.String(), stderr.String()
}

func TestCheckNormalReply(t *testing.T) {
	s := serve(t, "application/json", []string{`{"choices":[]}`}, false)
	dir := writeFiles(t, map[string][]byte{
		"key.json":       s.issuer.KeyDocument(),
		"receipt.json":   s.fetchReply(t),
		"request.body":   s.request,
		"reply.body":     s.reply,
		"forwarded.body": []byte(cliForwarded),
	})
	code, out, errOut := runCLI("check", "-key", filepath.Join(dir, "key.json"), "-receipt", filepath.Join(dir, "receipt.json"),
		"-request", filepath.Join(dir, "request.body"), "-response", filepath.Join(dir, "reply.body"),
		"-forwarded", filepath.Join(dir, "forwarded.body"),
		"-receipt-id", s.id, "-model", "glm-5-3", "-release-digest", cliDigest)
	for _, line := range []string{
		"response: ok", "request: ok", "forwarded: ok, matches backend call 1",
		"billing: glm-5-3, request chatcmpl-cli, input 12 tokens (4 cached), output 3 tokens, 1 customer requests",
		"billing: complete, 1 records",
	} {
		if code != 0 || !strings.Contains(out, line) {
			t.Fatalf("missing %q: exit %d\n%s%s", line, code, out, errOut)
		}
	}

	for name, args := range map[string][]string{
		"changed reply":   {"-response", filepath.Join(dir, "request.body")},
		"wrong id":        {"-receipt-id", strings.Repeat("0", 32)},
		"wrong model":     {"-model", "other"},
		"wrong digest":    {"-release-digest", strings.Repeat("f", 64)},
		"changed request": {"-request", filepath.Join(dir, "reply.body")},
		// The client's own request is not what the router forwarded.
		"wrong forwarded": {"-forwarded", filepath.Join(dir, "request.body")},
	} {
		full := append([]string{"check", "-key", filepath.Join(dir, "key.json"), "-receipt", filepath.Join(dir, "receipt.json")}, args...)
		if code, out, errOut := runCLI(full...); code != 1 || !strings.Contains(errOut, "FAIL") {
			t.Fatalf("%s: exit %d\n%s%s", name, code, out, errOut)
		}
	}
}

func TestCheckRefusesAnotherKey(t *testing.T) {
	s := serve(t, "application/json", []string{`{}`}, false)
	other := serve(t, "application/json", []string{`{}`}, false)
	dir := writeFiles(t, map[string][]byte{
		"other-key.json": other.issuer.KeyDocument(),
		"receipt.json":   s.fetchReply(t),
	})
	code, _, errOut := runCLI("check", "-key", filepath.Join(dir, "other-key.json"), "-receipt", filepath.Join(dir, "receipt.json"))
	if code != 1 || !strings.Contains(errOut, "another key") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if code, _, _ := runCLI("check", "-receipt", filepath.Join(dir, "receipt.json")); code != 1 {
		t.Fatalf("a check without -key passed: exit %d", code)
	}
}

func TestCheckInlineAndCutStreams(t *testing.T) {
	events := []string{"data: one\n\n", "data: two\n\n", "data: [DONE]\n\n"}
	s := serve(t, "text/event-stream", events, true)
	dir := writeFiles(t, map[string][]byte{"key.json": s.issuer.KeyDocument(), "stream.body": s.reply})
	code, out, errOut := runCLI("check", "-key", filepath.Join(dir, "key.json"), "-response", filepath.Join(dir, "stream.body"), "-receipt-id", s.id)
	if code != 0 || !strings.Contains(out, "response: ok") {
		t.Fatalf("inline: exit %d\n%s%s", code, out, errOut)
	}

	// A cut stream: the receipt comes from the store, and the client kept
	// the first segment only.
	cut := serveAborting(t, "text/event-stream", []string{"data: one\n\ndata: two\n\ndata: thr"}, false, true)
	dir = writeFiles(t, map[string][]byte{
		"key.json":     cut.issuer.KeyDocument(),
		"receipt.json": cut.fetchReply(t),
		"prefix.body":  []byte("data: one\n\nda"),
		"forged.body":  []byte("data: one\n\ndata: TWO\n\n"),
	})
	code, out, errOut = runCLI("check", "-key", filepath.Join(dir, "key.json"), "-receipt", filepath.Join(dir, "receipt.json"), "-response", filepath.Join(dir, "prefix.body"))
	if code != 0 || !strings.Contains(out, "the 1 complete SSE segments received are the start of the signed reply (3 segments)") {
		t.Fatalf("prefix: exit %d\n%s%s", code, out, errOut)
	}
	if code, _, _ := runCLI("check", "-key", filepath.Join(dir, "key.json"), "-receipt", filepath.Join(dir, "receipt.json"), "-response", filepath.Join(dir, "forged.body")); code != 1 {
		t.Fatalf("a forged prefix passed: exit %d", code)
	}

	// The same bytes that end normally give a complete receipt, and then a
	// prefix is not enough.
	whole := serve(t, "text/event-stream", []string{"data: one\n\ndata: two\n\ndata: thr"}, false)
	dir = writeFiles(t, map[string][]byte{
		"key.json":     whole.issuer.KeyDocument(),
		"receipt.json": whole.fetchReply(t),
		"prefix.body":  []byte("data: one\n\n"),
	})
	if code, _, _ := runCLI("check", "-key", filepath.Join(dir, "key.json"), "-receipt", filepath.Join(dir, "receipt.json"), "-response", filepath.Join(dir, "prefix.body")); code != 1 {
		t.Fatalf("a prefix passed for a complete receipt: exit %d", code)
	}
}

func TestKeyFetchIsPinned(t *testing.T) {
	s := serve(t, "application/json", []string{`{}`}, false)
	server := httptest.NewTLSServer(s.handler)
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{RootCAs: pool}
	fp, err := enclave.CertPubkeyFP(server.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "key.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"key", "-router", server.URL, "-tls-fp", fp, "-out", out}, &stdout, &stderr, base); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	doc, _, err := loadKey(data)
	if err != nil || doc.KeyID != s.issuer.Signer().KeyID() {
		t.Fatalf("saved key %+v, %v", doc, err)
	}
	var record keyRecord
	if err := json.Unmarshal(data, &record); err != nil || record.TLSKeyFP != fp {
		t.Fatalf("record = %+v, %v", record, err)
	}

	// The saved record verifies a receipt of that router.
	dir := writeFiles(t, map[string][]byte{"receipt.json": s.fetchReply(t)})
	if code, out, errOut := runCLI("check", "-key", out, "-receipt", filepath.Join(dir, "receipt.json")); code != 0 {
		t.Fatalf("check with the fetched key: exit %d\n%s%s", code, out, errOut)
	}

	for name, args := range map[string][]string{
		"other TLS key": {"key", "-router", server.URL, "-tls-fp", strings.Repeat("0", 64)},
		"plain http":    {"key", "-router", strings.Replace(server.URL, "https://", "http://", 1), "-tls-fp", fp},
		"bad fp":        {"key", "-router", server.URL, "-tls-fp", "ABC"},
	} {
		stderr.Reset()
		if code := run(args, io.Discard, &stderr, base); code != 1 {
			t.Fatalf("%s: exit %d", name, code)
		}
	}
}

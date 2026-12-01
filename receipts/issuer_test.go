package receipts

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNormalReplyReceipt(t *testing.T) {
	issuer := newTestIssuer(t)
	const requestBody = `{"model":"glm-5-3","messages":[{"role":"user","content":"hello"}]}`
	const replyBody = `{"id":"chatcmpl-1","choices":[{"message":{"content":"hi"}}]}`
	var innerSawBody string
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		innerSawBody = string(body)
		RecordBackend(r.Context(), testBackend)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, replyBody)
	}))

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(requestBody, testToken))
	if innerSawBody != requestBody || w.Body.String() != replyBody {
		t.Fatalf("the middleware changed a body: request %q, reply %q", innerSawBody, w.Body.String())
	}
	id := w.Header().Get(HeaderReceiptID)
	if !isLowerHex(id, 16) {
		t.Fatalf("%s header = %q", HeaderReceiptID, id)
	}
	if got := w.Header().Get("Access-Control-Expose-Headers"); got != HeaderReceiptID {
		t.Fatalf("Access-Control-Expose-Headers = %q", got)
	}

	receipt := fetchVerified(t, issuer, handler, id)
	if err := CheckRequest(receipt, []byte(requestBody)); err != nil {
		t.Fatal(err)
	}
	check, _, err := CheckResponse(receipt, w.Body.Bytes())
	if err != nil || check != ResponseCheckFull {
		t.Fatalf("CheckResponse = %q, %v", check, err)
	}
	if receipt.End != EndComplete || receipt.Response.Status != http.StatusOK ||
		receipt.Response.ContentType != "application/json" || receipt.Response.SSE != nil {
		t.Fatalf("response digest = %+v, end %q", receipt.Response, receipt.End)
	}
	if receipt.Request.Method != http.MethodPost || receipt.Request.Path != "/v1/chat/completions" || !receipt.Request.Complete {
		t.Fatalf("request digest = %+v", receipt.Request)
	}
	if receipt.Model != testBackend.Model || len(receipt.Backends) != 1 || receipt.Backends[0] != testBackend {
		t.Fatalf("model %q backends %+v", receipt.Model, receipt.Backends)
	}
	if receipt.RouterVersion != "v0.0.175-aptos.test" || receipt.KeyID != issuer.Signer().KeyID() {
		t.Fatalf("router_version %q key_id %q", receipt.RouterVersion, receipt.KeyID)
	}
	received, _ := time.Parse(timeLayout, receipt.ReceivedAt)
	finished, _ := time.Parse(timeLayout, receipt.FinishedAt)
	if finished.Before(received) || time.Since(received) > time.Minute {
		t.Fatalf("times %s .. %s", receipt.ReceivedAt, receipt.FinishedAt)
	}
}

func TestReceiptHoldsNoContent(t *testing.T) {
	issuer := newTestIssuer(t)
	const secret = "the-secret-prompt-text"
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"reply":"the-secret-reply-text"}`)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{"prompt":"`+secret+`"}`, testToken))
	envelope, ok := issuer.Store().Get(w.Header().Get(HeaderReceiptID), issuer.tokenTag(testToken))
	if !ok {
		t.Fatal("receipt not stored")
	}
	var decoded Envelope
	if err := json.Unmarshal(envelope, &decoded); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(decoded.Payload)
	for _, text := range []string{secret, "the-secret-reply-text"} {
		if bytes.Contains(payload, []byte(text)) || bytes.Contains(envelope, []byte(text)) {
			t.Fatalf("receipt holds content %q", text)
		}
	}
}

func TestStreamReceiptInline(t *testing.T) {
	issuer := newTestIssuer(t)
	events := sseEvents(5)
	sawOptIn := false
	inner := streamHandler(events)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawOptIn = r.Header.Get(HeaderReceiptRequest) != ""
		inner.ServeHTTP(w, r)
	}))

	r := inferenceRequest(`{"model":"glm-5-3","stream":true}`, testToken)
	r.Header.Set(HeaderReceiptRequest, "Inline")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if sawOptIn {
		t.Fatal("the opt-in header reached the inner handler")
	}

	reply, envelope, found, err := SplitInlineReceipt(w.Body.Bytes())
	if err != nil || !found {
		t.Fatalf("inline receipt: found %v, err %v", found, err)
	}
	if string(reply) != strings.Join(events, "") {
		t.Fatalf("reply before the frame = %q", reply)
	}
	public, keyID := testKey(t, issuer)
	receipt, err := OpenReceipt(envelope, public, keyID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ReceiptID != w.Header().Get(HeaderReceiptID) {
		t.Fatal("inline receipt_id differs from the header")
	}
	if check, _, err := CheckResponse(receipt, reply); err != nil || check != ResponseCheckFull {
		t.Fatalf("CheckResponse = %q, %v", check, err)
	}
	segments, rest := SplitSSESegments(reply)
	chain := SSEChain(segments)
	sse := receipt.Response.SSE
	if sse == nil || len(rest) != 0 || sse.Segments != int64(len(events)) ||
		sse.Chain != hex.EncodeToString(chain[:]) || len(sse.Tail) != 0 {
		t.Fatalf("sse digest = %+v", sse)
	}
	stored := fetchVerified(t, issuer, handler, receipt.ReceiptID)
	if stored.Response.SHA256 != receipt.Response.SHA256 || stored.Response.SSE.Chain != receipt.Response.SSE.Chain {
		t.Fatal("stored receipt differs from the inline one")
	}
}

func TestStreamWithoutOptInHasNoFrame(t *testing.T) {
	issuer := newTestIssuer(t)
	events := sseEvents(3)
	handler := issuer.Middleware(streamHandler(events))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{"stream":true}`, testToken))
	if w.Body.String() != strings.Join(events, "") {
		t.Fatalf("a client that did not opt in got another stream: %q", w.Body.String())
	}
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if check, _, err := CheckResponse(receipt, w.Body.Bytes()); err != nil || check != ResponseCheckFull {
		t.Fatalf("CheckResponse = %q, %v", check, err)
	}
}

// brokenWriter accepts budget bytes, then fails like a closed connection.
type brokenWriter struct {
	*httptest.ResponseRecorder
	budget int
}

func (b *brokenWriter) Write(p []byte) (int, error) {
	if len(p) <= b.budget {
		b.budget -= len(p)
		return b.ResponseRecorder.Write(p)
	}
	n, _ := b.ResponseRecorder.Write(p[:b.budget])
	b.budget = 0
	return n, errors.New("write: broken pipe")
}

func serveRecovering(handler http.Handler, w http.ResponseWriter, r *http.Request) (panicked any) {
	defer func() { panicked = recover() }()
	handler.ServeHTTP(w, r)
	return nil
}

func TestCancelledStreamReceipt(t *testing.T) {
	issuer := newTestIssuer(t)
	events := sseEvents(40)
	handler := issuer.Middleware(streamHandler(events))

	// The connection breaks in the middle of event 31.
	budget := len(strings.Join(events[:30], "")) + 17
	w := &brokenWriter{ResponseRecorder: httptest.NewRecorder(), budget: budget}
	r := inferenceRequest(`{"stream":true}`, testToken)
	r.Header.Set(HeaderReceiptRequest, InlineValue)
	if p := serveRecovering(handler, w, r); p != http.ErrAbortHandler {
		t.Fatalf("panic = %v", p)
	}
	written := w.Body.Bytes()
	if len(written) != budget {
		t.Fatalf("server accepted %d bytes, want %d", len(written), budget)
	}
	if _, _, found, _ := SplitInlineReceipt(written); found {
		t.Fatal("a cut stream got an inline receipt")
	}

	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if receipt.End != EndClientDisconnected {
		t.Fatalf("end = %q", receipt.End)
	}
	if receipt.Response.Bytes != int64(budget) {
		t.Fatalf("receipt covers %d bytes, the server accepted %d", receipt.Response.Bytes, budget)
	}
	sse := receipt.Response.SSE
	if sse == nil || sse.Segments != 31 || len(sse.Tail) != 31 {
		t.Fatalf("sse digest = %+v", sse)
	}

	// The client received everything that the server accepted.
	if check, _, err := CheckResponse(receipt, written); err != nil || check != ResponseCheckFull {
		t.Fatalf("full check = %q, %v", check, err)
	}
	// The client lost the last bytes in flight: 26 whole events and a part
	// of the next one arrived.
	received := append([]byte(strings.Join(events[:26], "")), events[26][:9]...)
	check, segments, err := CheckResponse(receipt, received)
	if err != nil || check != ResponseCheckPrefix || segments != 26 {
		t.Fatalf("prefix check = %q, %d, %v", check, segments, err)
	}
	// A changed byte in the received prefix fails.
	tampered := bytes.Clone(received)
	tampered[20] ^= 1
	if _, _, err := CheckResponse(receipt, tampered); err == nil || !strings.Contains(err.Error(), "segment 1 does not match") {
		t.Fatalf("a changed prefix: %v", err)
	}
	// Bytes that the router never wrote fail.
	extended := append([]byte(strings.Join(events[:30], "")), "data: forged\n\n"...)
	if _, _, err := CheckResponse(receipt, extended); err == nil {
		t.Fatal("a reply with a forged segment passed")
	}
}

func TestCancelledByClientContext(t *testing.T) {
	issuer := newTestIssuer(t)
	ctx, cancel := context.WithCancel(context.Background())
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		cancel() // the client goes away; the handler returns normally
	}))
	w := httptest.NewRecorder()
	r := inferenceRequest(`{"stream":true}`, testToken).WithContext(ctx)
	r.Header.Set(HeaderReceiptRequest, InlineValue)
	handler.ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), inlineFramePrefix) {
		t.Fatal("an inline receipt was written after the client left")
	}
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if receipt.End != EndClientDisconnected || len(receipt.Response.SSE.Tail) != 1 {
		t.Fatalf("end %q, sse %+v", receipt.End, receipt.Response.SSE)
	}
}

func TestCutStreamReceipt(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		RecordBackend(r.Context(), testBackend)
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = io.WriteString(w, "data: one\n\ndata: two\n\ndata: thr")
		// The backend stream broke: the proxy aborts the reply.
		panic(http.ErrAbortHandler)
	}))
	w := httptest.NewRecorder()
	r := inferenceRequest(`{"stream":true}`, testToken)
	r.Header.Set(HeaderReceiptRequest, InlineValue)
	if p := serveRecovering(handler, w, r); p != http.ErrAbortHandler {
		t.Fatalf("panic = %v", p)
	}
	if strings.Contains(w.Body.String(), inlineFramePrefix) {
		t.Fatal("an aborted stream got an inline receipt")
	}
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if receipt.End != EndUpstreamAborted || receipt.Response.SSE.Segments != 3 || len(receipt.Response.SSE.Tail) != 3 {
		t.Fatalf("end %q, sse %+v", receipt.End, receipt.Response.SSE)
	}
	if check, _, err := CheckResponse(receipt, w.Body.Bytes()); err != nil || check != ResponseCheckFull {
		t.Fatalf("CheckResponse = %q, %v", check, err)
	}
	// The open last segment is not checked, but the two complete ones are.
	if _, segments, err := CheckResponse(receipt, []byte("data: one\n\ndata: two\n\n")); err != nil || segments != 2 {
		t.Fatalf("prefix check = %d, %v", segments, err)
	}
}

func TestWrongKeyIsRejected(t *testing.T) {
	issuer := newTestIssuer(t)
	other := newTestIssuer(t)
	handler := issuer.Middleware(streamHandler(sseEvents(2)))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	status, reply := fetch(t, handler, w.Header().Get(HeaderReceiptID), testToken)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	otherKey, otherID := testKey(t, other)
	if _, err := OpenReceipt(reply.Receipt, otherKey, otherID); err == nil {
		t.Fatal("a receipt verified with another router's key")
	}
	public, _ := testKey(t, issuer)
	if _, err := OpenReceipt(reply.Receipt, public, otherID); err == nil {
		t.Fatal("a receipt verified under another key ID")
	}
	// A receipt signed by another key that names this key ID fails too.
	forged := other.Signer().seal(mustDecode(t, reply.Receipt.Payload))
	if _, err := forged.Open(public); err == nil {
		t.Fatal("a receipt signed by another key verified")
	}
}

func TestChangedReplyIsRejected(t *testing.T) {
	issuer := newTestIssuer(t)
	const requestBody = `{"messages":[{"role":"user","content":"pay 10"}]}`
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"answer":"yes"}`)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(requestBody, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))

	if _, _, err := CheckResponse(receipt, []byte(`{"answer":"no!"}`)); err == nil {
		t.Fatal("a changed reply passed")
	}
	if _, _, err := CheckResponse(receipt, append(w.Body.Bytes(), ' ')); err == nil {
		t.Fatal("a longer reply passed")
	}
	if err := CheckRequest(receipt, []byte(`{"messages":[{"role":"user","content":"pay 99"}]}`)); err == nil {
		t.Fatal("a changed request passed")
	}

	// A changed payload under the original signature fails.
	_, reply := fetch(t, handler, receipt.ReceiptID, testToken)
	payload := mustDecode(t, reply.Receipt.Payload)
	changed := bytes.Replace(payload, []byte(`"status":200`), []byte(`"status":201`), 1)
	if bytes.Equal(changed, payload) {
		t.Fatal("test did not change the payload")
	}
	reply.Receipt.Payload = base64.StdEncoding.EncodeToString(changed)
	public, keyID := testKey(t, issuer)
	if _, err := OpenReceipt(reply.Receipt, public, keyID); err == nil {
		t.Fatal("a changed payload verified")
	}
}

func mustDecode(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestFetchRules(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	id := w.Header().Get(HeaderReceiptID)

	if status, _ := fetch(t, handler, id, "sk-another-caller"); status != http.StatusNotFound {
		t.Fatalf("another token: status %d", status)
	}
	if status, _ := fetch(t, handler, id, ""); status != http.StatusUnauthorized {
		t.Fatalf("no token: status %d", status)
	}
	if status, _ := fetch(t, handler, strings.Repeat("0", 32), testToken); status != http.StatusNotFound {
		t.Fatalf("unknown id: status %d", status)
	}
	if status, _ := fetch(t, handler, strings.ToUpper(id), testToken); status != http.StatusBadRequest {
		t.Fatalf("uppercase id: status %d", status)
	}
	for _, body := range []string{`{"receipt_id":"` + id + `","x":1}`, `[]`, strings.Repeat(" ", maxFetchBody+1)} {
		r := httptest.NewRequest(http.MethodPost, PathReceipts, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+testToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %.20q: status %d", body, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodGet, PathReceipts, nil)
	r.Header.Set("Authorization", "Bearer "+testToken)
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, r)
	if get.Code != http.StatusMethodNotAllowed || get.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET: status %d, Allow %q", get.Code, get.Header().Get("Allow"))
	}

	// A request without a token gets a receipt ID but no stored receipt.
	anonymous := httptest.NewRecorder()
	handler.ServeHTTP(anonymous, inferenceRequest(`{}`, ""))
	if anonymous.Header().Get(HeaderReceiptID) == "" || issuer.Store().Len() != 1 {
		t.Fatalf("anonymous request: header %q, store %d", anonymous.Header().Get(HeaderReceiptID), issuer.Store().Len())
	}
}

func TestKeyEndpoint(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.NotFoundHandler())
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, PathReceiptKey, strings.NewReader("{}")))
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), issuer.KeyDocument()) {
			t.Fatalf("%s: status %d body %s", method, w.Code, w.Body.String())
		}
		doc, _, err := ParseKeyDocument(w.Body.Bytes())
		if err != nil || doc.Source != KeySourceEphemeral || doc.KeyID != issuer.Signer().KeyID() {
			t.Fatalf("%s: doc %+v, err %v", method, doc, err)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, PathReceiptKey, nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: status %d", w.Code)
	}
}

func TestBackendCannotReplaceReceiptID(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderReceiptID, "00000000000000000000000000000000")
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	id := w.Header().Get(HeaderReceiptID)
	if id == "00000000000000000000000000000000" || issuer.Store().Len() != 1 {
		t.Fatalf("header %q", id)
	}
	fetchVerified(t, issuer, handler, id)
}

func TestIneligibleRequestsPassThrough(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	cases := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/v1/models", nil),
		httptest.NewRequest(http.MethodPost, "/health", nil),
		httptest.NewRequest(http.MethodPost, "/v1/receipts/other", nil),
	}
	upgrade := httptest.NewRequest(http.MethodPost, "/v1/realtime", nil)
	upgrade.Header.Set("Upgrade", "websocket")
	cases = append(cases, upgrade)
	for _, r := range cases {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Header().Get(HeaderReceiptID) != "" || w.Body.String() != "ok" {
			t.Fatalf("%s %s: header %q body %q", r.Method, r.URL.Path, w.Header().Get(HeaderReceiptID), w.Body.String())
		}
	}
	if issuer.Store().Len() != 0 {
		t.Fatalf("store holds %d receipts", issuer.Store().Len())
	}
}

func TestRouterOnlyReplyAndPartialRequest(t *testing.T) {
	issuer := newTestIssuer(t)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buffer := make([]byte, 5)
		_, _ = io.ReadFull(r.Body, buffer)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"message":"slow down"}}`)
	}))
	const body = `{"model":"glm-5-3"}`
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(body, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if receipt.Response.Status != http.StatusTooManyRequests || receipt.Model != "" || len(receipt.Backends) != 0 {
		t.Fatalf("status %d model %q backends %+v", receipt.Response.Status, receipt.Model, receipt.Backends)
	}
	if receipt.Request.Complete || receipt.Request.Bytes != 5 {
		t.Fatalf("request digest = %+v", receipt.Request)
	}
	if err := CheckRequest(receipt, []byte(body)); err != nil {
		t.Fatal(err)
	}
}

func TestBackendsAreListedOnceInOrder(t *testing.T) {
	issuer := newTestIssuer(t)
	docUpload := Backend{Model: "doc-upload", Repo: "aptos-labs/doc", ReleaseTag: "v1", ReleaseDigest: testDigest, TLSKeyFP: testBackendFP}
	retry := testBackend
	retry.TLSKeyFP = strings.Repeat("bb", 32)
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, backend := range []Backend{docUpload, testBackend, retry, testBackend} {
			RecordBackend(r.Context(), backend)
		}
		for i := 0; i < MaxBackends+3; i++ {
			extra := testBackend
			extra.TLSKeyFP = fmt.Sprintf("%064x", i+1000)
			RecordBackend(r.Context(), extra)
		}
		_, _ = io.WriteString(w, "{}")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, inferenceRequest(`{}`, testToken))
	receipt := fetchVerified(t, issuer, handler, w.Header().Get(HeaderReceiptID))
	if len(receipt.Backends) != MaxBackends || !receipt.BackendsTruncated {
		t.Fatalf("%d backends, truncated %v", len(receipt.Backends), receipt.BackendsTruncated)
	}
	if receipt.Backends[0] != docUpload || receipt.Backends[1] != testBackend || receipt.Backends[2] != retry {
		t.Fatalf("backends = %+v", receipt.Backends[:3])
	}
	if receipt.Model != testBackend.Model {
		t.Fatalf("model = %q", receipt.Model)
	}
}

func TestAnchoringHook(t *testing.T) {
	issuer := newTestIssuer(t)
	var seen []Envelope
	issuer.SetOnSigned(func(envelope Envelope) { seen = append(seen, envelope) })
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for i := 0; i < 3; i++ {
		handler.ServeHTTP(httptest.NewRecorder(), inferenceRequest(`{}`, testToken))
	}
	if len(seen) != 3 {
		t.Fatalf("hook saw %d receipts", len(seen))
	}
	public, keyID := testKey(t, issuer)
	for _, envelope := range seen {
		receipt, err := OpenReceipt(envelope, public, keyID)
		if err != nil {
			t.Fatal(err)
		}
		// The handler wrote nothing: the server sends an empty 200.
		if receipt.Response.Status != http.StatusOK || receipt.Response.Bytes != 0 {
			t.Fatalf("response digest = %+v", receipt.Response)
		}
	}
	issuer.SetOnSigned(nil)
	handler.ServeHTTP(httptest.NewRecorder(), inferenceRequest(`{}`, testToken))
	if len(seen) != 3 {
		t.Fatal("a removed hook still ran")
	}
}

func TestReceiptFaultDoesNotChangeReply(t *testing.T) {
	issuer := newTestIssuer(t)
	issuer.SetOnSigned(func(Envelope) { panic("hook fault") })
	handler := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "reply")
	}))
	w := httptest.NewRecorder()
	if p := serveRecovering(handler, w, inferenceRequest(`{}`, testToken)); p != nil {
		t.Fatalf("a receipt fault reached the server: %v", p)
	}
	if w.Body.String() != "reply" {
		t.Fatalf("reply = %q", w.Body.String())
	}

	// An aborted reply stays aborted when the receipt code fails too.
	aborting := issuer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "data: one\n\n")
		panic(http.ErrAbortHandler)
	}))
	if p := serveRecovering(aborting, httptest.NewRecorder(), inferenceRequest(`{}`, testToken)); p != http.ErrAbortHandler {
		t.Fatalf("panic = %v, want http.ErrAbortHandler", p)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(EnvKeySource, "")
	t.Setenv(EnvStoreMaxBytes, "")
	t.Setenv(EnvStoreTTL, "")
	cfg, err := ConfigFromEnv("v1")
	if err != nil || cfg.KeySource != KeySourceEphemeral || cfg.StoreMaxBytes != DefaultStoreMaxBytes ||
		cfg.StoreTTL != DefaultStoreTTL || cfg.AttestedKeyID != DefaultAttestedKeyID || cfg.AttestedKeyDir != DefaultAttestedKeyDir {
		t.Fatalf("defaults = %+v, %v", cfg, err)
	}
	t.Setenv(EnvStoreMaxBytes, "1024")
	t.Setenv(EnvStoreTTL, "5m")
	if cfg, err := ConfigFromEnv("v1"); err != nil || cfg.StoreMaxBytes != 1024 || cfg.StoreTTL != 5*time.Minute {
		t.Fatalf("set values = %+v, %v", cfg, err)
	}
	t.Setenv(EnvStoreTTL, "soon")
	if _, err := ConfigFromEnv("v1"); err == nil {
		t.Fatal("a bad duration passed")
	}
	t.Setenv(EnvStoreTTL, "")
	t.Setenv(EnvStoreMaxBytes, "lots")
	if _, err := ConfigFromEnv("v1"); err == nil {
		t.Fatal("a bad size passed")
	}
	for _, bad := range []Config{
		{KeySource: "remote", StoreMaxBytes: 1, StoreTTL: time.Second},
		{KeySource: KeySourceEphemeral, StoreMaxBytes: 0, StoreTTL: time.Second},
		{KeySource: KeySourceEphemeral, StoreMaxBytes: 1, StoreTTL: 0},
		{KeySource: KeySourceAttested, AttestedKeyDir: t.TempDir(), AttestedKeyID: DefaultAttestedKeyID, StoreMaxBytes: 1, StoreTTL: time.Second},
	} {
		if _, err := NewIssuer(bad); err == nil {
			t.Fatalf("config %+v made an issuer", bad)
		}
	}
}

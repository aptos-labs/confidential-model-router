package receipts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type recorderKey struct{}

// recorder collects the facts of one request for its receipt.
type recorder struct {
	issuer     *Issuer
	id         string
	receivedAt time.Time
	method     string
	path       string
	tokenTag   [sha256.Size]byte
	hasToken   bool
	inline     bool
	ctx        context.Context

	body *hashingBody
	out  *hashingWriter

	mu                sync.Mutex
	calls             []backendCall
	backendsTruncated bool
	lastModel         string
	billing           []Billing
	billingTruncated  bool
	holds             []chan struct{}
	// sealed is set when the receipt is signed. Later facts are dropped.
	sealed bool
}

// backendCall is one backend answer and the digest of what the router sent.
type backendCall struct {
	backend Backend
	forward *forwardTracker
}

func recorderFrom(ctx context.Context) *recorder {
	rec, _ := ctx.Value(recorderKey{}).(*recorder)
	return rec
}

// RecordBackend adds a backend call that answered the request of ctx. When
// ctx is the context of a request that went through TrackForward, the entry
// also gets the digest of the forwarded body. It does nothing when ctx
// carries no receipt recorder.
func RecordBackend(ctx context.Context, backend Backend) {
	rec := recorderFrom(ctx)
	if rec == nil {
		return
	}
	forward, _ := ctx.Value(forwardKey{}).(*forwardTracker)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.sealed {
		log.WithField("receipt_id", rec.id).Warn("backend answer after the receipt was signed")
		return
	}
	rec.lastModel = backend.Model
	if len(rec.calls) >= MaxBackends {
		rec.backendsTruncated = true
		return
	}
	rec.calls = append(rec.calls, backendCall{backend: backend, forward: forward})
}

// RecordBilling adds a billing record that the router reported for the
// request of ctx. It does nothing when ctx carries no receipt recorder.
func RecordBilling(ctx context.Context, record Billing) {
	rec := recorderFrom(ctx)
	if rec == nil {
		return
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.sealed {
		// The receipt says billing_complete false when a hold was still
		// open. A record without a hold cannot come this late.
		log.WithField("receipt_id", rec.id).Warn("billing record after the receipt was signed")
		return
	}
	if len(rec.billing) >= MaxBilling {
		rec.billingTruncated = true
		return
	}
	rec.billing = append(rec.billing, record)
}

// HoldBilling wraps body, whose reader can still report billing after the
// reply ends: the stream reader bills what a client got before it left. The
// receipt waits, at most the billing wait of the issuer, until body is
// closed. It returns body unchanged when ctx carries no receipt recorder.
func HoldBilling(ctx context.Context, body io.ReadCloser) io.ReadCloser {
	rec := recorderFrom(ctx)
	if rec == nil || body == nil {
		return body
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.sealed {
		return body
	}
	done := make(chan struct{})
	rec.holds = append(rec.holds, done)
	return &heldBody{ReadCloser: body, done: done}
}

// heldBody releases its billing hold when it is closed.
type heldBody struct {
	io.ReadCloser
	done chan struct{}
	once sync.Once
}

func (b *heldBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() { close(b.done) })
	return err
}

// waitHolds waits until every billing hold is released, at most the billing
// wait of the issuer.
func (rec *recorder) waitHolds() {
	rec.mu.Lock()
	holds := append([]chan struct{}(nil), rec.holds...)
	rec.mu.Unlock()
	if len(holds) == 0 {
		return
	}
	timer := time.NewTimer(rec.issuer.billingWait)
	defer timer.Stop()
	for _, hold := range holds {
		select {
		case <-hold:
		case <-timer.C:
			return
		}
	}
}

// seal ends the collection of facts and returns them. It runs once.
func (rec *recorder) seal() (backends []Backend, backendsTruncated bool, model string, billing []Billing, billingComplete bool) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.sealed = true
	backends = make([]Backend, len(rec.calls))
	for i, call := range rec.calls {
		backends[i] = call.backend
		if call.forward != nil {
			forwarded := call.forward.digest()
			backends[i].Forwarded = &forwarded
		}
	}
	billingComplete = !rec.billingTruncated
	for _, hold := range rec.holds {
		select {
		case <-hold:
		default:
			billingComplete = false
		}
	}
	billing = append([]Billing{}, rec.billing...)
	return backends, rec.backendsTruncated, rec.lastModel, billing, billingComplete
}

// hashingBody hashes the request body bytes that the router reads.
type hashingBody struct {
	io.ReadCloser
	mu    sync.Mutex
	hash  hash.Hash
	bytes int64
	eof   bool
}

func (b *hashingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	if n > 0 {
		b.hash.Write(p[:n])
		b.bytes += int64(n)
	}
	if err == io.EOF {
		b.eof = true
	}
	b.mu.Unlock()
	return n, err
}

func (b *hashingBody) digest() (int64, bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bytes, b.eof, hex.EncodeToString(b.hash.Sum(nil))
}

// hashingWriter hashes the reply bytes that the HTTP server accepts. It sets
// the receipt ID header itself, so a backend cannot replace it.
type hashingWriter struct {
	w   http.ResponseWriter
	rec *recorder

	mu          sync.Mutex
	wroteHeader bool
	status      int
	contentType string
	hash        hash.Hash
	bytes       int64
	sse         *sseChain
	writeErr    error
}

func (w *hashingWriter) Header() http.Header { return w.w.Header() }

func (w *hashingWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writeHeaderLocked(code)
}

func (w *hashingWriter) writeHeaderLocked(code int) {
	if w.wroteHeader || (code >= 100 && code < 200 && code != http.StatusSwitchingProtocols) {
		// A second call is passed on unchanged; an informational status
		// precedes the final one.
		w.w.WriteHeader(code)
		return
	}
	header := w.w.Header()
	header.Set(HeaderReceiptID, w.rec.id)
	w.status = code
	w.contentType = header.Get("Content-Type")
	if isEventStream(w.contentType) {
		w.sse = newSSEChain()
	}
	w.wroteHeader = true
	w.w.WriteHeader(code)
}

func (w *hashingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.wroteHeader {
		w.writeHeaderLocked(http.StatusOK)
	}
	n, err := w.w.Write(p)
	if n > 0 {
		w.hash.Write(p[:n])
		w.bytes += int64(n)
		if w.sse != nil {
			w.sse.Write(p[:n])
		}
	}
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	return n, err
}

func (w *hashingWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.wroteHeader {
		w.writeHeaderLocked(http.StatusOK)
	}
	if flusher, ok := w.w.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Unwrap lets http.ResponseController reach the server's writer for
// deadlines. Writes always pass through this writer.
func (w *hashingWriter) Unwrap() http.ResponseWriter { return w.w }

// finishSafely runs finish and contains a panic that finish itself raises: a
// fault in the receipt code must not change the reply. It does not recover a
// panic of the handler that is unwinding when it runs.
func (rec *recorder) finishSafely(aborted bool) {
	defer func() {
		if p := recover(); p != nil {
			log.WithField("panic", fmt.Sprint(p)).Error("signing a receipt failed")
		}
	}()
	rec.finish(aborted)
}

// finish signs the receipt of the request. aborted is true when the handler
// unwound with a panic, such as http.ErrAbortHandler after a backend stream
// broke. It runs before the handler returns to the server.
func (rec *recorder) finish(aborted bool) {
	finishedAt := rec.issuer.now()
	out := rec.out
	out.mu.Lock()
	end := EndComplete
	switch {
	case out.writeErr != nil || rec.ctx.Err() != nil:
		end = EndClientDisconnected
	case aborted:
		end = EndUpstreamAborted
	}
	out.mu.Unlock()

	// A stream reader can bill after the reply ends. The writer is not
	// locked while the receipt waits for it.
	rec.waitHolds()

	out.mu.Lock()
	defer out.mu.Unlock()
	status, contentType := out.status, out.contentType
	if !out.wroteHeader {
		contentType = out.w.Header().Get("Content-Type")
		if aborted {
			status = 0 // nothing reached the client
		} else {
			status = http.StatusOK // the server sends an empty 200
		}
	}
	requestBytes, requestComplete, requestHash := rec.requestDigest()
	backends, truncated, model, billing, billingComplete := rec.seal()

	receipt := Receipt{
		Type:          ReceiptType,
		ReceiptID:     rec.id,
		KeyID:         rec.issuer.signer.keyID,
		RouterVersion: rec.issuer.routerVersion,
		ReceivedAt:    formatTime(rec.receivedAt),
		FinishedAt:    formatTime(finishedAt),
		Request: RequestDigest{
			Method:   rec.method,
			Path:     rec.path,
			Bytes:    requestBytes,
			Complete: requestComplete,
			SHA256:   requestHash,
		},
		Response: ResponseDigest{
			Status:      status,
			ContentType: contentType,
			Bytes:       out.bytes,
			SHA256:      hex.EncodeToString(out.hash.Sum(nil)),
		},
		End:               end,
		Model:             model,
		Backends:          backends,
		BackendsTruncated: truncated,
		Billing:           billing,
		BillingComplete:   billingComplete,
	}
	// The inline frame must be a segment of its own, so it follows only a
	// stream whose last segment is closed.
	inline := rec.inline && out.sse != nil && !out.sse.open && end == EndComplete
	if out.sse != nil {
		receipt.Response.SSE = out.sse.finish(end != EndComplete)
	}
	payload, err := json.Marshal(receipt)
	if err != nil {
		log.WithError(err).Error("encoding a receipt")
		return
	}
	envelope := rec.issuer.signer.seal(payload)
	encoded, err := json.Marshal(envelope)
	if err != nil {
		log.WithError(err).Error("encoding a receipt envelope")
		return
	}
	if rec.hasToken {
		rec.issuer.store.Put(rec.id, rec.tokenTag, encoded)
	}
	rec.issuer.signed(envelope)

	if inline {
		frame := make([]byte, 0, len(inlineFramePrefix)+len(encoded)+2)
		frame = append(frame, inlineFramePrefix...)
		frame = append(frame, encoded...)
		frame = append(frame, '\n', '\n')
		if _, err := out.w.Write(frame); err == nil {
			if flusher, ok := out.w.(http.Flusher); ok {
				flusher.Flush()
			}
		}
	}
}

func (rec *recorder) requestDigest() (int64, bool, string) {
	if rec.body == nil {
		empty := sha256.Sum256(nil)
		return 0, true, hex.EncodeToString(empty[:])
	}
	return rec.body.digest()
}

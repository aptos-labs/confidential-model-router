package receipts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"net/http"
	"sync"
)

type forwardKey struct{}

// TrackForward makes the router hash the body that req sends to a backend.
// Call it after the last change to the body and before the request is sent.
// RecordBackend finds the digest through the context of req. It does nothing
// when the context carries no receipt recorder.
func TrackForward(req *http.Request) {
	if recorderFrom(req.Context()) == nil {
		return
	}
	tracker := &forwardTracker{method: req.Method, path: req.URL.Path}
	req.Body = tracker.wrap(req.Body)
	if getBody := req.GetBody; getBody != nil {
		// The transport calls GetBody to send the body again on a new
		// connection. The digest then describes that last sending.
		req.GetBody = func() (io.ReadCloser, error) {
			body, err := getBody()
			if err != nil {
				return nil, err
			}
			return tracker.wrap(body), nil
		}
	}
	*req = *req.WithContext(context.WithValue(req.Context(), forwardKey{}, tracker))
}

// forwardTracker hashes the request body of one backend call. Each reading
// of the body starts the digest over; bytes of an earlier reading no longer
// count.
type forwardTracker struct {
	method string
	path   string

	mu    sync.Mutex
	gen   uint64
	hash  hash.Hash
	bytes int64
	eof   bool
}

// wrap starts a new reading of body. An empty body is complete at once.
func (t *forwardTracker) wrap(body io.ReadCloser) io.ReadCloser {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gen++
	t.hash = sha256.New()
	t.bytes = 0
	t.eof = body == nil || body == http.NoBody
	if t.eof {
		return body
	}
	return &forwardBody{ReadCloser: body, tracker: t, gen: t.gen}
}

func (t *forwardTracker) digest() RequestDigest {
	t.mu.Lock()
	defer t.mu.Unlock()
	return RequestDigest{
		Method:   t.method,
		Path:     t.path,
		Bytes:    t.bytes,
		Complete: t.eof,
		SHA256:   hex.EncodeToString(t.hash.Sum(nil)),
	}
}

// forwardBody hashes the bytes that the transport reads from one reading of
// a forwarded body.
type forwardBody struct {
	io.ReadCloser
	tracker *forwardTracker
	gen     uint64
}

func (b *forwardBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	t := b.tracker
	t.mu.Lock()
	if b.gen == t.gen {
		if n > 0 {
			t.hash.Write(p[:n])
			t.bytes += int64(n)
		}
		if err == io.EOF {
			t.eof = true
		}
	}
	t.mu.Unlock()
	return n, err
}

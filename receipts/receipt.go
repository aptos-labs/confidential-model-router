// Package receipts signs one receipt for each reply of the router. A receipt
// states what the router received, what it sent and which verified backends
// served the request. It holds hashes and metadata only, never prompt or reply
// text. See docs/receipts.md.
package receipts

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ReceiptType names the payload format.
const ReceiptType = "aptos-receipt/v1"

// End reasons of a reply.
const (
	EndComplete           = "complete"
	EndClientDisconnected = "client_disconnected"
	EndUpstreamAborted    = "upstream_aborted"
)

// MaxBackends caps the backend calls listed in one receipt.
const MaxBackends = 32

// MaxBilling caps the billing records listed in one receipt.
const MaxBilling = 16

const timeLayout = "2006-01-02T15:04:05.000Z"

// Receipt is the signed payload.
type Receipt struct {
	Type              string         `json:"type"`
	ReceiptID         string         `json:"receipt_id"`
	KeyID             string         `json:"key_id"`
	RouterVersion     string         `json:"router_version"`
	ReceivedAt        string         `json:"received_at"`
	FinishedAt        string         `json:"finished_at"`
	Request           RequestDigest  `json:"request"`
	Response          ResponseDigest `json:"response"`
	End               string         `json:"end"`
	Model             string         `json:"model"`
	Backends          []Backend      `json:"backends"`
	BackendsTruncated bool           `json:"backends_truncated,omitempty"`
	Billing           []Billing      `json:"billing"`
	// BillingComplete is false when the receipt may lack a billing record of
	// the request: a stream that can still bill was open when the router
	// signed, or the request had more than MaxBilling records.
	BillingComplete bool `json:"billing_complete"`
}

// RequestDigest describes the request body that the router read.
type RequestDigest struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	// Complete is false when the router did not read the body to its end.
	// SHA256 then covers the first Bytes bytes.
	Complete bool   `json:"complete"`
	SHA256   string `json:"sha256"`
}

// ResponseDigest describes the reply body that the router wrote.
type ResponseDigest struct {
	Status      int        `json:"status"`
	ContentType string     `json:"content_type"`
	Bytes       int64      `json:"bytes"`
	SHA256      string     `json:"sha256"`
	SSE         *SSEDigest `json:"sse,omitempty"`
}

// SSEDigest is the hash chain over the SSE segments of a reply.
type SSEDigest struct {
	Segments int64  `json:"segments"`
	Chain    string `json:"chain"`
	// Tail holds the segment hashes of the last segments, oldest first. Only
	// a reply that did not end normally carries it.
	Tail []string `json:"tail"`
}

// Backend is one call that the router made to a verified backend and that
// the backend answered. A retried call and each model call of a tool loop
// has an entry of its own.
type Backend struct {
	Model            string `json:"model"`
	Repo             string `json:"repo"`
	ReleaseTag       string `json:"release_tag"`
	ReleaseDigest    string `json:"release_digest"`
	TLSKeyFP         string `json:"tls_key_fp"`
	BackendRequestID string `json:"backend_request_id,omitempty"`
	// Forwarded describes the request body that the router sent in this
	// call, after its own changes to the client's request.
	Forwarded *RequestDigest `json:"forwarded,omitempty"`
}

// Billing is one billing record that the router reported for the request.
// The meters are the values that the router sent to its usage reporter.
type Billing struct {
	Model string `json:"model"`
	// RequestID is the ID under which the router reported the record. It is
	// omitted when it is not short printable ASCII.
	RequestID         string `json:"request_id,omitempty"`
	InputTokens       int64  `json:"input_tokens"`
	CachedInputTokens int64  `json:"cached_input_tokens"`
	OutputTokens      int64  `json:"output_tokens"`
	CustomerRequests  int64  `json:"customer_requests"`
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

// ParseReceipt decodes a payload strictly and checks the shape of each field.
// It does not check a signature: Envelope.Open does that first.
func ParseReceipt(payload []byte) (*Receipt, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var receipt Receipt
	if err := decoder.Decode(&receipt); err != nil {
		return nil, fmt.Errorf("decoding the receipt: %w", err)
	}
	if decoder.More() {
		return nil, errors.New("decoding the receipt: data after the receipt object")
	}
	if err := receipt.validate(); err != nil {
		return nil, err
	}
	return &receipt, nil
}

func (r *Receipt) validate() error {
	if r.Type != ReceiptType {
		return fmt.Errorf("receipt type %q is not %q", r.Type, ReceiptType)
	}
	if !isLowerHex(r.ReceiptID, 16) {
		return errors.New("receipt_id is not 32 lowercase hex characters")
	}
	if !isLowerHex(r.KeyID, 32) {
		return errors.New("key_id is not 64 lowercase hex characters")
	}
	for name, value := range map[string]string{"received_at": r.ReceivedAt, "finished_at": r.FinishedAt} {
		if _, err := time.Parse(timeLayout, value); err != nil {
			return fmt.Errorf("%s is not an RFC 3339 UTC time with milliseconds", name)
		}
	}
	if r.Request.Bytes < 0 || !isLowerHex(r.Request.SHA256, 32) {
		return errors.New("request digest is malformed")
	}
	if r.Response.Bytes < 0 || !isLowerHex(r.Response.SHA256, 32) {
		return errors.New("response digest is malformed")
	}
	switch r.End {
	case EndComplete, EndClientDisconnected, EndUpstreamAborted:
	default:
		return fmt.Errorf("unknown end reason %q", r.End)
	}
	if sse := r.Response.SSE; sse != nil {
		if sse.Segments < 0 || !isLowerHex(sse.Chain, 32) {
			return errors.New("sse digest is malformed")
		}
		if len(sse.Tail) > MaxTail || int64(len(sse.Tail)) > sse.Segments {
			return errors.New("sse tail is longer than allowed")
		}
		for _, hash := range sse.Tail {
			if !isLowerHex(hash, 32) {
				return errors.New("sse tail holds a malformed hash")
			}
		}
	}
	if r.Backends == nil || len(r.Backends) > MaxBackends {
		return errors.New("backends list is missing or too long")
	}
	for _, backend := range r.Backends {
		if forwarded := backend.Forwarded; forwarded != nil && (forwarded.Bytes < 0 || !isLowerHex(forwarded.SHA256, 32)) {
			return errors.New("forwarded digest is malformed")
		}
	}
	if r.Billing == nil || len(r.Billing) > MaxBilling {
		return errors.New("billing list is missing or too long")
	}
	return nil
}

// isLowerHex reports whether s is the lowercase hex encoding of exactly n bytes.
func isLowerHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	decoded, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(decoded) == s
}

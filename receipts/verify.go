package receipts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Ways CheckResponse checked a reply.
const (
	// ResponseCheckFull compared the SHA-256 of all reply bytes.
	ResponseCheckFull = "full"
	// ResponseCheckPrefix checked the complete SSE segments that the client
	// received against the chain and tail of a cut stream.
	ResponseCheckPrefix = "sse-prefix"
)

// OpenReceipt checks the envelope signature with public, parses the receipt
// and checks that its key_id names that key.
func OpenReceipt(envelope Envelope, public ed25519.PublicKey, keyID string) (*Receipt, error) {
	payload, err := envelope.Open(public)
	if err != nil {
		return nil, err
	}
	receipt, err := ParseReceipt(payload)
	if err != nil {
		return nil, err
	}
	if receipt.KeyID != keyID {
		return nil, errors.New("receipt key_id does not name the verifying key")
	}
	if envelope.Signatures[0].KeyID != keyID {
		return nil, errors.New("envelope keyid does not name the verifying key")
	}
	return receipt, nil
}

// CheckRequest checks the request digest against the body that the client
// sent.
func CheckRequest(receipt *Receipt, body []byte) error {
	return checkBody(receipt.Request, body)
}

// CheckForwarded checks body against the forwarded digest of each backend
// call. It returns the indexes of the calls that body matches, and an error
// when it matches none.
func CheckForwarded(receipt *Receipt, body []byte) ([]int, error) {
	var matches []int
	for i, backend := range receipt.Backends {
		if backend.Forwarded != nil && checkBody(*backend.Forwarded, body) == nil {
			matches = append(matches, i)
		}
	}
	if len(matches) == 0 {
		return nil, errors.New("body matches the forwarded digest of no backend call")
	}
	return matches, nil
}

// checkBody checks a request digest against body. An incomplete digest
// covers a prefix of body.
func checkBody(digest RequestDigest, body []byte) error {
	covered := body
	if digest.Complete {
		if int64(len(body)) != digest.Bytes {
			return fmt.Errorf("request has %d bytes, the receipt covers %d", len(body), digest.Bytes)
		}
	} else {
		if int64(len(body)) < digest.Bytes {
			return fmt.Errorf("request has %d bytes, fewer than the %d that the receipt covers", len(body), digest.Bytes)
		}
		covered = body[:digest.Bytes]
	}
	if sum := sha256.Sum256(covered); hex.EncodeToString(sum[:]) != digest.SHA256 {
		return errors.New("request hash does not match")
	}
	return nil
}

// CheckResponse checks the response digest against the reply bytes that the
// client received, without an inline receipt frame. A complete reply must
// match in full. A cut SSE reply may be a prefix: its complete segments are
// checked against the chain and the tail.
func CheckResponse(receipt *Receipt, body []byte) (check string, segments int64, err error) {
	digest := receipt.Response
	sum := sha256.Sum256(body)
	if int64(len(body)) == digest.Bytes && hex.EncodeToString(sum[:]) == digest.SHA256 {
		return ResponseCheckFull, 0, nil
	}
	if receipt.End == EndComplete {
		return "", 0, errors.New("reply does not match the receipt")
	}
	if digest.SSE == nil {
		return "", 0, errors.New("reply was cut and is not an SSE stream, so its prefix cannot be checked")
	}
	segments, err = CheckSSEPrefix(body, digest.SSE)
	if err != nil {
		return "", 0, err
	}
	return ResponseCheckPrefix, segments, nil
}

// SplitInlineReceipt splits a stream that ends with an inline receipt frame
// into the reply bytes and the envelope. found is false when the last
// segment of the stream is not a receipt frame.
func SplitInlineReceipt(stream []byte) (reply []byte, envelope Envelope, found bool, err error) {
	segments, rest := SplitSSESegments(stream)
	if len(rest) != 0 || len(segments) == 0 {
		return stream, Envelope{}, false, nil
	}
	last := segments[len(segments)-1]
	if !bytes.HasPrefix(last, []byte(inlineFramePrefix)) {
		return stream, Envelope{}, false, nil
	}
	encoded := last[len(inlineFramePrefix) : len(last)-2]
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return nil, Envelope{}, true, fmt.Errorf("decoding the inline receipt: %w", err)
	}
	return stream[:len(stream)-len(last)], envelope, true, nil
}

package receipts

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
)

// PayloadType is the DSSE payload type of a receipt.
const PayloadType = "application/vnd.aptos.receipt.v1+json"

// Envelope is a DSSE envelope (as used by in-toto and Sigstore) that holds one
// signed receipt.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// PAE is the DSSE v1 pre-authentication encoding. A signature covers these
// bytes, not the payload alone, so a receipt signature cannot pass for a
// signature over other data.
func PAE(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len("DSSEv1   ")+2*20+len(payloadType)+len(payload))
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	return append(out, payload...)
}

// seal signs payload and wraps it in an envelope.
func (s *Signer) seal(payload []byte) Envelope {
	signature := ed25519.Sign(s.private, PAE(PayloadType, payload))
	return Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: s.keyID, Sig: base64.StdEncoding.EncodeToString(signature)}},
	}
}

// Open checks the envelope signature with public and returns the payload.
// The envelope must carry exactly one signature, in standard base64.
func (e Envelope) Open(public ed25519.PublicKey) ([]byte, error) {
	if e.PayloadType != PayloadType {
		return nil, fmt.Errorf("payload type %q is not %q", e.PayloadType, PayloadType)
	}
	if len(e.Signatures) != 1 {
		return nil, fmt.Errorf("envelope has %d signatures, want 1", len(e.Signatures))
	}
	if len(public) != ed25519.PublicKeySize {
		return nil, errors.New("public key is not an Ed25519 key")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("decoding the payload: %w", err)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(e.Signatures[0].Sig)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errors.New("signature is not a base64 Ed25519 signature")
	}
	if !ed25519.Verify(public, PAE(e.PayloadType, payload), signature) {
		return nil, errors.New("signature does not verify with the key")
	}
	return payload, nil
}

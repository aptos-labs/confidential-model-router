package receipts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Key sources.
const (
	// KeySourceEphemeral makes the key in memory when the router starts.
	KeySourceEphemeral = "ephemeral"
	// KeySourceAttested loads the key that the CVM made at boot. The v3
	// attestation of the CVM endorses its public key.
	KeySourceAttested = "attested"
)

// KeyDocumentType names the key document format.
const KeyDocumentType = "aptos-receipt-key/v1"

// AlgorithmEd25519 is the only signature algorithm of receipts v1.
const AlgorithmEd25519 = "ed25519"

// DefaultAttestedKeyDir is where the CVM mounts attested keys into a container.
const DefaultAttestedKeyDir = "/run/tinfoil/keys"

// DefaultAttestedKeyID names the attested key that signs receipts.
const DefaultAttestedKeyID = "receipt-signing"

// attestedKeyIDPattern is the ID rule of attested keys in the CVM config.
var attestedKeyIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Signer holds the receipt signing key. No method returns the private key,
// and every fmt verb prints only the key ID.
type Signer struct {
	private       ed25519.PrivateKey
	spki          []byte
	keyID         string
	source        string
	attestedKeyID string
	createdAt     time.Time
}

// KeyDocument publishes the public key of a signer.
type KeyDocument struct {
	Type          string `json:"type"`
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"key_id"`
	PublicKeySPKI string `json:"public_key_spki"`
	Source        string `json:"source"`
	AttestedKeyID string `json:"attested_key_id"`
	CreatedAt     string `json:"created_at"`
	RouterVersion string `json:"router_version"`
}

// KeyID returns the key ID of a DER SubjectPublicKeyInfo: its SHA-256, hex.
func KeyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

func newSigner(private ed25519.PrivateKey, source, attestedKeyID string, createdAt time.Time) (*Signer, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("receipt key is not an Ed25519 private key")
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("receipt key has no Ed25519 public key")
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, fmt.Errorf("encoding the receipt public key: %w", err)
	}
	return &Signer{
		private:       private,
		spki:          spki,
		keyID:         KeyID(spki),
		source:        source,
		attestedKeyID: attestedKeyID,
		createdAt:     createdAt.UTC(),
	}, nil
}

// NewEphemeralSigner makes a new key pair in memory.
func NewEphemeralSigner(now time.Time) (*Signer, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating the receipt key: %w", err)
	}
	return newSigner(private, KeySourceEphemeral, "", now)
}

// LoadAttestedSigner loads the attested key id from dir. The CVM writes
// <dir>/<id>/private_key.pem (PKCS#8) and <dir>/<id>/public_key.pem (SPKI),
// and its v3 attestation endorses the SPKI of public_key.pem. The private key
// must be Ed25519 and must match that public key.
func LoadAttestedSigner(dir, id string, now time.Time) (*Signer, error) {
	if !attestedKeyIDPattern.MatchString(id) || id == "tls" || id == "hpke" {
		return nil, fmt.Errorf("attested key id %q is not valid", id)
	}
	keyDir := filepath.Join(dir, id)
	privatePEM, err := os.ReadFile(filepath.Join(keyDir, "private_key.pem"))
	if err != nil {
		return nil, fmt.Errorf("reading the attested receipt key: %w", err)
	}
	privateDER, err := singlePEMBlock(privatePEM, "PRIVATE KEY")
	if err != nil {
		return nil, fmt.Errorf("attested receipt key: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(privateDER)
	if err != nil {
		return nil, fmt.Errorf("parsing the attested receipt key: %w", err)
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("attested receipt key is %T, not Ed25519", parsed)
	}
	signer, err := newSigner(private, KeySourceAttested, id, now)
	if err != nil {
		return nil, err
	}
	publicPEM, err := os.ReadFile(filepath.Join(keyDir, "public_key.pem"))
	if err != nil {
		return nil, fmt.Errorf("reading the attested receipt public key: %w", err)
	}
	publicDER, err := singlePEMBlock(publicPEM, "PUBLIC KEY")
	if err != nil {
		return nil, fmt.Errorf("attested receipt public key: %w", err)
	}
	if !bytes.Equal(publicDER, signer.spki) {
		return nil, errors.New("attested receipt private key does not match its endorsed public key")
	}
	return signer, nil
}

func singlePEMBlock(data []byte, blockType string) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != blockType {
		return nil, fmt.Errorf("file holds no %s PEM block", blockType)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("file holds data after the PEM block")
	}
	return block.Bytes, nil
}

// KeyID returns the key ID of the signer.
func (s *Signer) KeyID() string { return s.keyID }

// Source returns the key source of the signer.
func (s *Signer) Source() string { return s.source }

// KeyDocument returns the public description of the signer.
func (s *Signer) KeyDocument(routerVersion string) KeyDocument {
	return KeyDocument{
		Type:          KeyDocumentType,
		Algorithm:     AlgorithmEd25519,
		KeyID:         s.keyID,
		PublicKeySPKI: hex.EncodeToString(s.spki),
		Source:        s.source,
		AttestedKeyID: s.attestedKeyID,
		CreatedAt:     formatTime(s.createdAt),
		RouterVersion: routerVersion,
	}
}

// String keeps the private key out of logs.
func (s *Signer) String() string {
	if s == nil {
		return "receipt signer <nil>"
	}
	return fmt.Sprintf("receipt signer %s (%s)", s.keyID, s.source)
}

// GoString keeps the private key out of %#v output.
func (s *Signer) GoString() string { return s.String() }

// Format prints only the key ID, whatever the verb.
func (s *Signer) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, s.String()) }

// ParseKeyDocument decodes a key document strictly. It checks that the key is
// Ed25519 and that key_id is the hash of public_key_spki.
func ParseKeyDocument(data []byte) (KeyDocument, ed25519.PublicKey, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var doc KeyDocument
	if err := decoder.Decode(&doc); err != nil {
		return KeyDocument{}, nil, fmt.Errorf("decoding the key document: %w", err)
	}
	if doc.Type != KeyDocumentType {
		return KeyDocument{}, nil, fmt.Errorf("key document type %q is not %q", doc.Type, KeyDocumentType)
	}
	if doc.Algorithm != AlgorithmEd25519 {
		return KeyDocument{}, nil, fmt.Errorf("key algorithm %q is not %q", doc.Algorithm, AlgorithmEd25519)
	}
	public, keyID, err := PublicKeyFromSPKIHex(doc.PublicKeySPKI)
	if err != nil {
		return KeyDocument{}, nil, err
	}
	if keyID != doc.KeyID {
		return KeyDocument{}, nil, errors.New("key_id is not the SHA-256 of public_key_spki")
	}
	return doc, public, nil
}

// PublicKeyFromSPKIHex decodes an Ed25519 SubjectPublicKeyInfo given as
// lowercase hex, as in a key document or in a v3 attestation item of format
// https://tinfoil.sh/key/spki/v1. It returns the key and its key ID.
func PublicKeyFromSPKIHex(spkiHex string) (ed25519.PublicKey, string, error) {
	spki, err := hex.DecodeString(spkiHex)
	if err != nil || spkiHex == "" || hex.EncodeToString(spki) != spkiHex {
		return nil, "", errors.New("public key is not lowercase hex")
	}
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, "", fmt.Errorf("parsing the public key: %w", err)
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, "", fmt.Errorf("public key is %T, not Ed25519", parsed)
	}
	// One key has one key ID: refuse any encoding other than the one that
	// the router publishes.
	canonical, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || !bytes.Equal(canonical, spki) {
		return nil, "", errors.New("public key is not in canonical DER")
	}
	return public, KeyID(spki), nil
}

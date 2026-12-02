package receipts

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeAttestedKey writes a key pair the way the CVM does: PKCS#8 private key
// and SPKI public key, PEM, under dir/id.
func writeAttestedKey(t *testing.T, dir, id string, private any, public any) {
	t.Helper()
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(dir, id)
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"private_key.pem": {Type: "PRIVATE KEY", Bytes: privateDER},
		"public_key.pem":  {Type: "PUBLIC KEY", Bytes: publicDER},
	} {
		if err := os.WriteFile(filepath.Join(keyDir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAttestedSigner(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeAttestedKey(t, dir, DefaultAttestedKeyID, private, public)

	issuer, err := NewIssuer(Config{
		KeySource:      KeySourceAttested,
		AttestedKeyDir: dir,
		AttestedKeyID:  DefaultAttestedKeyID,
		StoreMaxBytes:  1 << 20,
		StoreTTL:       time.Hour,
		RouterVersion:  "v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, docKey, err := ParseKeyDocument(issuer.KeyDocument())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Source != KeySourceAttested || doc.AttestedKeyID != DefaultAttestedKeyID || !docKey.Equal(public) {
		t.Fatalf("key document = %+v", doc)
	}
	// A client that reads the v3 attestation item gets the same key and ID.
	spki, _ := x509.MarshalPKIXPublicKey(public)
	itemKey, itemID, err := PublicKeyFromSPKIHex(hex.EncodeToString(spki))
	if err != nil || !itemKey.Equal(public) || itemID != doc.KeyID {
		t.Fatalf("attestation item key: %v, id %s, err %v", itemKey, itemID, err)
	}
}

func TestAttestedSignerRefusesBadKeys(t *testing.T) {
	ed25519Public, ed25519Private, _ := ed25519.GenerateKey(rand.Reader)
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := map[string]func(dir string) string{
		"missing files": func(dir string) string { return DefaultAttestedKeyID },
		"ecdsa key": func(dir string) string {
			writeAttestedKey(t, dir, DefaultAttestedKeyID, ecdsaKey, ecdsaKey.Public())
			return DefaultAttestedKeyID
		},
		"public key of another key": func(dir string) string {
			writeAttestedKey(t, dir, DefaultAttestedKeyID, ed25519Private, otherPublic)
			return DefaultAttestedKeyID
		},
		"missing public key": func(dir string) string {
			writeAttestedKey(t, dir, DefaultAttestedKeyID, ed25519Private, ed25519Public)
			_ = os.Remove(filepath.Join(dir, DefaultAttestedKeyID, "public_key.pem"))
			return DefaultAttestedKeyID
		},
		"reserved id": func(dir string) string {
			writeAttestedKey(t, dir, "tls", ed25519Private, ed25519Public)
			return "tls"
		},
		"path in id": func(dir string) string { return "../" + DefaultAttestedKeyID },
		"trailing data": func(dir string) string {
			writeAttestedKey(t, dir, DefaultAttestedKeyID, ed25519Private, ed25519Public)
			path := filepath.Join(dir, DefaultAttestedKeyID, "private_key.pem")
			data, _ := os.ReadFile(path)
			_ = os.WriteFile(path, append(data, "more"...), 0o600)
			return DefaultAttestedKeyID
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			id := setup(dir)
			if _, err := LoadAttestedSigner(dir, id, time.Now()); err == nil {
				t.Fatal("a bad attested key loaded")
			}
		})
	}
}

func TestSignerHidesPrivateKey(t *testing.T) {
	signer, err := NewEphemeralSigner(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	secretHex := hex.EncodeToString(signer.private)
	seedHex := hex.EncodeToString(signer.private.Seed())
	out := fmt.Sprintf("%v %+v %#v %s %x %X %d %q", signer, signer, signer, signer, signer, signer, signer, signer)
	type holder struct{ S *Signer }
	out += fmt.Sprintf("%v %+v %#v", holder{signer}, holder{signer}, holder{signer})
	for _, secret := range []string{secretHex, seedHex, strings.ToUpper(seedHex)} {
		if strings.Contains(out, secret) {
			t.Fatalf("formatted signer shows the private key: %s", out)
		}
	}
	if !strings.Contains(out, signer.KeyID()) {
		t.Fatalf("formatted signer does not show the key ID: %s", out)
	}
	doc, _ := json.Marshal(signer.KeyDocument("v1"))
	if strings.Contains(string(doc), seedHex) {
		t.Fatal("key document shows the private key")
	}
}

func TestKeyDocumentChecks(t *testing.T) {
	signer, _ := NewEphemeralSigner(time.Now())
	good := signer.KeyDocument("v1")
	mutations := map[string]func(*KeyDocument){
		"type":      func(d *KeyDocument) { d.Type = "other/v1" },
		"algorithm": func(d *KeyDocument) { d.Algorithm = "ecdsa-p256" },
		"key id":    func(d *KeyDocument) { d.KeyID = strings.Repeat("0", 64) },
		"uppercase": func(d *KeyDocument) { d.PublicKeySPKI = strings.ToUpper(d.PublicKeySPKI) },
		"not spki":  func(d *KeyDocument) { d.PublicKeySPKI = "00" },
	}
	for name, mutate := range mutations {
		doc := good
		mutate(&doc)
		data, _ := json.Marshal(doc)
		if _, _, err := ParseKeyDocument(data); err == nil {
			t.Fatalf("%s: a bad key document parsed", name)
		}
	}
	data, _ := json.Marshal(good)
	withExtra := strings.Replace(string(data), "{", `{"extra":1,`, 1)
	if _, _, err := ParseKeyDocument([]byte(withExtra)); err == nil {
		t.Fatal("a key document with an unknown field parsed")
	}
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsaSPKI, _ := x509.MarshalPKIXPublicKey(ecdsaKey.Public())
	if _, _, err := PublicKeyFromSPKIHex(hex.EncodeToString(ecdsaSPKI)); err == nil {
		t.Fatal("an ECDSA key passed as a receipt key")
	}
}

func TestPAEVector(t *testing.T) {
	// The example of the DSSE specification.
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
}

func TestEnvelopeChecks(t *testing.T) {
	signer, _ := NewEphemeralSigner(time.Now())
	public := signer.private.Public().(ed25519.PublicKey)
	envelope := signer.seal([]byte(`{"x":1}`))
	if payload, err := envelope.Open(public); err != nil || string(payload) != `{"x":1}` {
		t.Fatalf("Open = %q, %v", payload, err)
	}
	mutations := map[string]func(*Envelope){
		"payload type":   func(e *Envelope) { e.PayloadType = "application/json" },
		"no signature":   func(e *Envelope) { e.Signatures = nil },
		"two signatures": func(e *Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) },
		"bad base64":     func(e *Envelope) { e.Payload = "%%%" },
		"short sig":      func(e *Envelope) { e.Signatures = []Signature{{KeyID: signer.keyID, Sig: "AAAA"}} },
	}
	for name, mutate := range mutations {
		copied := envelope
		copied.Signatures = append([]Signature(nil), envelope.Signatures...)
		mutate(&copied)
		if _, err := copied.Open(public); err == nil {
			t.Fatalf("%s: a bad envelope opened", name)
		}
	}
	if _, err := envelope.Open(public[:10]); err == nil {
		t.Fatal("a short public key was accepted")
	}
}

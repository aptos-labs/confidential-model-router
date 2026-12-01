package receipts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HTTP names.
const (
	// HeaderReceiptID carries the receipt ID of a reply. It holds no
	// information about the content.
	HeaderReceiptID = "Aptos-Receipt-Id"
	// HeaderReceiptRequest is the client's opt-in: "inline" asks for the
	// receipt as the last SSE frame of a stream.
	HeaderReceiptRequest = "Aptos-Receipt"
	// InlineValue is the opt-in value of HeaderReceiptRequest.
	InlineValue = "inline"
	// PathReceipts fetches a stored receipt.
	PathReceipts = "/v1/receipts"
	// PathReceiptKey serves the key document.
	PathReceiptKey = "/v1/receipts/key"
)

// inlineFramePrefix starts the SSE comment frame that carries a receipt.
const inlineFramePrefix = ": aptos-receipt "

// maxFetchBody bounds the body of a fetch request.
const maxFetchBody = 4 << 10

// Defaults of the store.
const (
	DefaultStoreMaxBytes = 64 << 20
	DefaultStoreTTL      = time.Hour
)

// billingWait bounds how long a receipt waits for a stream reader that can
// still bill. A reader ends within milliseconds once the client is gone, so
// the bound matters only when a backend keeps a stream open.
const billingWait = 2 * time.Second

// Environment variables. tinfoil-config.yml sets them, so they are part of the
// measured config; the runtime config cannot change them.
const (
	EnvKeySource      = "RECEIPT_KEY_SOURCE"
	EnvAttestedKeyID  = "RECEIPT_ATTESTED_KEY_ID"
	EnvAttestedKeyDir = "RECEIPT_ATTESTED_KEY_DIR"
	EnvStoreMaxBytes  = "RECEIPT_STORE_MAX_BYTES"
	EnvStoreTTL       = "RECEIPT_STORE_TTL"
)

// Config configures an Issuer.
type Config struct {
	KeySource      string
	AttestedKeyDir string
	AttestedKeyID  string
	StoreMaxBytes  int64
	StoreTTL       time.Duration
	RouterVersion  string
}

// ConfigFromEnv reads the receipt settings from the environment.
func ConfigFromEnv(routerVersion string) (Config, error) {
	cfg := Config{
		KeySource:      envOr(EnvKeySource, KeySourceEphemeral),
		AttestedKeyDir: envOr(EnvAttestedKeyDir, DefaultAttestedKeyDir),
		AttestedKeyID:  envOr(EnvAttestedKeyID, DefaultAttestedKeyID),
		StoreMaxBytes:  DefaultStoreMaxBytes,
		StoreTTL:       DefaultStoreTTL,
		RouterVersion:  routerVersion,
	}
	if value := os.Getenv(EnvStoreMaxBytes); value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvStoreMaxBytes, err)
		}
		cfg.StoreMaxBytes = parsed
	}
	if value := os.Getenv(EnvStoreTTL); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvStoreTTL, err)
		}
		cfg.StoreTTL = parsed
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

// Issuer signs and stores the receipts of one router process.
type Issuer struct {
	signer        *Signer
	store         *Store
	routerVersion string
	tokenKey      [sha256.Size]byte
	keyDocument   []byte
	now           func() time.Time
	billingWait   time.Duration

	hookMu   sync.RWMutex
	onSigned func(Envelope)
}

// NewIssuer makes the signing key from cfg and an empty store.
func NewIssuer(cfg Config) (*Issuer, error) {
	return newIssuer(cfg, time.Now)
}

func newIssuer(cfg Config, now func() time.Time) (*Issuer, error) {
	if cfg.StoreMaxBytes <= 0 {
		return nil, errors.New("receipt store size must be positive")
	}
	if cfg.StoreTTL <= 0 {
		return nil, errors.New("receipt store age limit must be positive")
	}
	var signer *Signer
	var err error
	switch cfg.KeySource {
	case KeySourceEphemeral:
		signer, err = NewEphemeralSigner(now())
	case KeySourceAttested:
		signer, err = LoadAttestedSigner(cfg.AttestedKeyDir, cfg.AttestedKeyID, now())
	default:
		return nil, fmt.Errorf("unknown receipt key source %q", cfg.KeySource)
	}
	if err != nil {
		return nil, err
	}
	issuer := &Issuer{
		signer:        signer,
		store:         NewStore(cfg.StoreMaxBytes, cfg.StoreTTL, now),
		routerVersion: cfg.RouterVersion,
		now:           now,
		billingWait:   billingWait,
	}
	if _, err := rand.Read(issuer.tokenKey[:]); err != nil {
		return nil, fmt.Errorf("making the token key: %w", err)
	}
	issuer.keyDocument, err = json.Marshal(signer.KeyDocument(cfg.RouterVersion))
	if err != nil {
		return nil, fmt.Errorf("encoding the key document: %w", err)
	}
	return issuer, nil
}

// Signer returns the signer of the issuer.
func (i *Issuer) Signer() *Signer { return i.signer }

// Store returns the receipt store of the issuer.
func (i *Issuer) Store() *Store { return i.store }

// KeyDocument returns the encoded key document.
func (i *Issuer) KeyDocument() []byte { return bytes.Clone(i.keyDocument) }

// SetOnSigned installs the anchoring hook. The issuer calls it once for each
// signed receipt, on the request goroutine. It must return quickly. nil
// removes the hook.
func (i *Issuer) SetOnSigned(hook func(Envelope)) {
	i.hookMu.Lock()
	defer i.hookMu.Unlock()
	i.onSigned = hook
}

func (i *Issuer) signed(envelope Envelope) {
	i.hookMu.RLock()
	hook := i.onSigned
	i.hookMu.RUnlock()
	if hook != nil {
		hook(envelope)
	}
}

func (i *Issuer) tokenTag(token string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, i.tokenKey[:])
	mac.Write([]byte("aptos-receipt-fetch\x00"))
	mac.Write([]byte(token))
	var tag [sha256.Size]byte
	mac.Sum(tag[:0])
	return tag
}

func newReceiptID() string {
	var id [16]byte
	// crypto/rand.Read does not fail; it crashes the program instead.
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// bearerToken parses an Authorization value like the shim and the manager do.
func bearerToken(header string) string {
	const scheme = "bearer "
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return ""
	}
	return strings.TrimSpace(header[len(scheme):])
}

// eligible reports whether a request gets a receipt: every POST to an API
// path, except the receipt paths and WebSocket upgrades.
func eligible(r *http.Request) bool {
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/v1/") {
		return false
	}
	if r.URL.Path == PathReceipts || strings.HasPrefix(r.URL.Path, PathReceipts+"/") {
		return false
	}
	return !strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// Middleware serves the receipt paths and signs a receipt for each eligible
// request that next serves.
func (i *Issuer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PathReceiptKey:
			i.serveKey(w, r)
			return
		case PathReceipts:
			i.serveFetch(w, r)
			return
		}
		inline := strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderReceiptRequest)), InlineValue)
		// The opt-in is for the router only; backends never see it.
		r.Header.Del(HeaderReceiptRequest)
		if !eligible(r) {
			next.ServeHTTP(w, r)
			return
		}
		rec := i.begin(w, r, inline)
		aborted := true
		// The deferred call also runs while a panic unwinds the handler,
		// without recovering it, so an aborted reply stays aborted.
		defer func() { rec.finishSafely(aborted) }()
		next.ServeHTTP(rec.out, r.WithContext(context.WithValue(r.Context(), recorderKey{}, rec)))
		aborted = false
	})
}

func (i *Issuer) begin(w http.ResponseWriter, r *http.Request, inline bool) *recorder {
	rec := &recorder{
		issuer:     i,
		id:         newReceiptID(),
		receivedAt: i.now(),
		method:     r.Method,
		path:       r.URL.Path,
		inline:     inline,
		ctx:        r.Context(),
	}
	if token := bearerToken(r.Header.Get("Authorization")); token != "" {
		rec.tokenTag, rec.hasToken = i.tokenTag(token), true
	}
	if r.Body != nil && r.Body != http.NoBody {
		rec.body = &hashingBody{ReadCloser: r.Body, hash: sha256.New()}
		r.Body = rec.body
	}
	rec.out = &hashingWriter{w: w, rec: rec, hash: sha256.New()}
	header := w.Header()
	header.Set(HeaderReceiptID, rec.id)
	header.Add("Access-Control-Expose-Headers", HeaderReceiptID)
	return rec
}

func (i *Issuer) serveKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use GET or POST.")
		return
	}
	writeJSON(w, http.StatusOK, i.keyDocument)
}

type fetchRequest struct {
	ReceiptID string `json:"receipt_id"`
}

func (i *Issuer) serveFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST, so that an EHBP client can seal the reply.")
		return
	}
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		writeError(w, http.StatusUnauthorized, "missing_token", "Send the bearer token of the original request.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxFetchBody+1))
	if err != nil || len(body) > maxFetchBody {
		writeError(w, http.StatusBadRequest, "invalid_request", "The request body is too large or unreadable.")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request fetchRequest
	if err := decoder.Decode(&request); err != nil || decoder.More() || !isLowerHex(request.ReceiptID, 16) {
		writeError(w, http.StatusBadRequest, "invalid_request", `Send {"receipt_id": "<32 lowercase hex characters>"}.`)
		return
	}
	envelope, ok := i.store.Get(request.ReceiptID, i.tokenTag(token))
	if !ok {
		writeError(w, http.StatusNotFound, "receipt_not_found", "No receipt with this ID for this token. It may have expired.")
		return
	}
	reply, err := json.Marshal(struct {
		Receipt json.RawMessage `json:"receipt"`
		Key     json.RawMessage `json:"key"`
	}{envelope, i.keyDocument})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "The receipt could not be encoded.")
		return
	}
	writeJSON(w, http.StatusOK, reply)
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeError writes an error in the OpenAI error format.
func writeError(w http.ResponseWriter, status int, code, message string) {
	errorType := "invalid_request_error"
	if status >= 500 {
		errorType = "server_error"
	}
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": message, "type": errorType, "code": code},
	})
	writeJSON(w, status, body)
}

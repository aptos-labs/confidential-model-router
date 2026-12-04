package manager

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func slowAttestationServer(t *testing.T, plainDelay, nonceDelay time.Duration) string {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delay := plainDelay
		if r.URL.Query().Has("nonce") {
			delay = nonceDelay
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		w.Write([]byte("{}"))
	}))
	t.Cleanup(server.Close)
	trustVerificationServer(t, server)
	return strings.TrimPrefix(server.URL, "https://")
}

func setAttestationV3Timeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := attestationV3Timeout
	attestationV3Timeout = d
	t.Cleanup(func() { attestationV3Timeout = old })
}

func TestNonceFetchUsesItsOwnLimit(t *testing.T) {
	shortVerifyTimeout(t, 50*time.Millisecond)
	setAttestationV3Timeout(t, 10*time.Second)
	host := slowAttestationServer(t, 0, 300*time.Millisecond)

	if _, err := fetchAttestationV3(context.Background(), host); err != nil {
		t.Fatalf("nonce fetch failed inside its limit: %v", err)
	}
}

func TestNonceFetchStopsAtItsLimit(t *testing.T) {
	setAttestationV3Timeout(t, 50*time.Millisecond)
	host := slowAttestationServer(t, 0, 5*time.Second)

	start := time.Now()
	if _, err := fetchAttestationV3(context.Background(), host); err == nil {
		t.Fatal("nonce fetch outlasted its limit")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("nonce fetch returned after %v", elapsed)
	}
}

func TestPlainAttestationFetchKeepsProbeLimit(t *testing.T) {
	shortVerifyTimeout(t, 50*time.Millisecond)
	setAttestationV3Timeout(t, 10*time.Second)
	host := slowAttestationServer(t, 5*time.Second, 0)

	start := time.Now()
	if _, err := fetchAttestationDocument(context.Background(), host); err == nil {
		t.Fatal("plain attestation fetch outlasted the probe limit")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("plain attestation fetch returned after %v", elapsed)
	}
}

// The whole verification has its own deadline, so both fetches must fit in it.
func TestAttestationFetchLimitsFitVerificationDeadline(t *testing.T) {
	if enclaveVerifyTimeout+attestationV3Timeout >= legacyVerifyTimeout {
		t.Fatalf("fetch limits %v + %v do not fit the verification deadline %v",
			enclaveVerifyTimeout, attestationV3Timeout, legacyVerifyTimeout)
	}
}

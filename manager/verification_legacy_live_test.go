package manager

import (
	"os"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-model-router/config"
)

// TestLiveBackendMatchesPinnedRelease verifies every backend host of the image
// config against the image's own pins. Run it before a router release:
//
//	APTOS_LIVE_ATTESTATION=1 go test ./manager -run TestLiveBackendMatchesPinnedRelease -v
func TestLiveBackendMatchesPinnedRelease(t *testing.T) {
	if os.Getenv("APTOS_LIVE_ATTESTATION") == "" {
		t.Skip("set APTOS_LIVE_ATTESTATION=1 to verify the production backends")
	}
	data, err := os.ReadFile("../config.yml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.FromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	repos, hardware, err := backendPins(cfg)
	if err != nil {
		t.Fatal(err)
	}
	verifier := newReleaseVerifier()
	verifier.setPins(repos, hardware)
	original := legacyVerifyTimeout
	legacyVerifyTimeout = 3 * time.Minute
	t.Cleanup(func() { legacyVerifyTimeout = original })

	for name, model := range cfg.Models {
		for _, host := range model.Hostnames {
			t.Run(name+"/"+host, func(t *testing.T) {
				verified, err := verifier.verify(host, model.Repo)
				if err != nil {
					t.Fatal(err)
				}
				pinned := false
				for _, pin := range repos[model.Repo] {
					pinned = pinned || pin.Tag == verified.CodeTag
				}
				if !pinned || verified.ConfigRepo != model.Repo {
					t.Fatalf("accepted %s@%s", verified.ConfigRepo, verified.CodeTag)
				}
				if tlsKey, ok := verified.TLSPublicKeyFP(); !ok || tlsKey == "" {
					t.Fatal("verification has no TLS key")
				}
				if !verified.FreshnessExpiresAt.After(time.Now().Add(legacyVerificationTTL - time.Minute)) {
					t.Fatalf("freshness expires at %s", verified.FreshnessExpiresAt)
				}
				t.Logf("%s runs %s@%s", host, verified.ConfigRepo, verified.CodeTag)
			})
		}
	}
}

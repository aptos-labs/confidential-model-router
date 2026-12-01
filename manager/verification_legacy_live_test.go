package manager

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-model-router/config"
)

// imagePins reads the pins of the image config, as the router does at start.
func imagePins(t *testing.T) (*config.Config, map[string][]config.ReleasePin, []config.ReleasePin) {
	t.Helper()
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
	return cfg, repos, hardware
}

// TestLiveBackendMatchesPinnedRelease verifies every backend host of the image
// config against the image's own pins. Run it before a router release:
//
//	APTOS_LIVE_ATTESTATION=1 go test ./manager -run TestLiveBackendMatchesPinnedRelease -v
func TestLiveBackendMatchesPinnedRelease(t *testing.T) {
	if os.Getenv("APTOS_LIVE_ATTESTATION") == "" {
		t.Skip("set APTOS_LIVE_ATTESTATION=1 to verify the production backends")
	}
	cfg, repos, hardware := imagePins(t)
	verifier := newReleaseVerifier()
	verifier.setPins(repos, hardware)
	original := legacyVerifyTimeout
	legacyVerifyTimeout = 3 * time.Minute
	t.Cleanup(func() { legacyVerifyTimeout = original })

	hosts := 0
	for name, model := range cfg.Models {
		for _, host := range model.Hostnames {
			hosts++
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
	if hosts == 0 {
		t.Fatal("the image config lists no backend host")
	}
}

// TestPublishedStatementsMatchImagePins verifies the image's measurement
// entries against the published statements: RTMR1 and RTMR2 against the
// statement of each pinned release, and MRTD and RTMR0 against the entries of
// the pinned hardware-measurements catalog. It needs no host that runs the
// release, so it also checks a release that is pinned before a host moves to
// it. It reads GitHub's public attestation API and the Sigstore trust root.
// Run it before a router release:
//
//	APTOS_RELEASE_ATTESTATION=1 go test ./manager -run TestPublishedStatementsMatchImagePins -v
func TestPublishedStatementsMatchImagePins(t *testing.T) {
	if os.Getenv("APTOS_RELEASE_ATTESTATION") == "" {
		t.Skip("set APTOS_RELEASE_ATTESTATION=1 to read the published release attestations")
	}
	_, repos, hardware := imagePins(t)
	verifier := newReleaseVerifier()
	// The entries of all pinned catalog releases together. A backend serves
	// one of them, so a pair must be an entry of one release or more.
	catalog := make(map[config.PlatformMeasurement]string)
	for _, pin := range hardware {
		for _, bundle := range publishedBundles(t, hardwareMeasurementsRepo, pin.Digest) {
			entries, err := verifier.verifySigstoreHardware(bundle, hardwareMeasurementsRepo, pin.Tag, pin.Digest)
			if err != nil {
				t.Logf("a published catalog statement does not verify for %s: %v", pin.Tag, err)
				continue
			}
			for _, entry := range entries {
				catalog[config.PlatformMeasurement{MRTD: entry.MRTD, RTMR0: entry.RTMR0}] = entry.ID
			}
		}
	}
	if len(catalog) == 0 {
		t.Fatal("no published statement of the pinned hardware-measurements catalog verifies")
	}
	for repo, pins := range repos {
		for _, pin := range pins {
			t.Run(repo+"@"+pin.Tag, func(t *testing.T) {
				if len(pin.Platforms) == 0 {
					t.Error("the release lists no platform")
				}
				for index, platform := range pin.Platforms {
					if entry, listed := catalog[platform]; listed {
						t.Logf("platform %d is catalog entry %s", index+1, entry)
					} else {
						t.Errorf("platform %d is no entry of the pinned catalog", index+1)
					}
				}
				matched := 0
				for _, bundle := range publishedBundles(t, repo, pin.Digest) {
					source, err := verifier.verifySigstoreCode(bundle, repo, pin.Tag, pin.Digest)
					if err != nil {
						// Another tag can attest the same artifact digest.
						t.Logf("a published statement does not verify for this tag: %v", err)
						continue
					}
					// Every statement of this release must agree with the
					// image, so a second statement with other values fails.
					if err := requirePinnedMeasurement(source, pin); err != nil {
						t.Errorf("a published statement of this release: %v", err)
						continue
					}
					matched++
				}
				if matched == 0 {
					t.Fatal("no published statement of this release carries the pinned measurements")
				}
			})
		}
	}
}

func publishedBundles(t *testing.T, repo, digest string) []json.RawMessage {
	t.Helper()
	client := &http.Client{Timeout: time.Minute}
	resp, err := client.Get("https://api.github.com/repos/" + repo + "/attestations/sha256:" + digest)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestationDocBytes))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GitHub attestations of %s: %s", repo, resp.Status)
	}
	var listed struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatal(err)
	}
	bundles := make([]json.RawMessage, 0, len(listed.Attestations))
	for _, attestation := range listed.Attestations {
		bundles = append(bundles, attestation.Bundle)
	}
	return bundles
}

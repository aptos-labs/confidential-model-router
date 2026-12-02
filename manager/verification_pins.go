package manager

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/tinfoilsh/confidential-model-router/config"
	legacyattestation "github.com/tinfoilsh/verifier/attestation"
)

const (
	sigstoreCodeFormat     = "https://tinfoil.sh/collateral/sigstore-code/v1"
	sigstoreHardwareFormat = "https://inference.aptoslabs.com/collateral/sigstore-hardware-measurements/v1"
	referenceValuesRole    = "reference-values"
)

// applyBackendPins installs the image's approved releases. The runtime config
// is not consulted: a hostname update must not be able to approve a new build.
func applyBackendPins(cfg *config.Config) error {
	repos, hardware, err := backendPins(cfg)
	if err != nil {
		return err
	}
	defaultReleaseVerifier.setPins(repos, hardware)
	return nil
}

// backendPins reads the approved releases of each repository, with their
// measurements, and the approved hardware-measurements releases.
func backendPins(cfg *config.Config) (map[string][]config.ReleasePin, []config.ReleasePin, error) {
	repos := make(map[string][]config.ReleasePin)
	for name, model := range cfg.Models {
		if model.Repo == "" {
			continue
		}
		pins, err := config.ParseModelPins(model)
		if err != nil {
			return nil, nil, fmt.Errorf("model %s: %w", name, err)
		}
		if len(pins) == 0 {
			return nil, nil, fmt.Errorf("model %s has no pinned release", name)
		}
		if previous, ok := repos[model.Repo]; ok && !sameReleasePins(previous, pins) {
			return nil, nil, fmt.Errorf("model %s pins a different release set for %s", name, model.Repo)
		}
		repos[model.Repo] = pins
	}
	var hardware []config.ReleasePin
	if len(repos) > 0 {
		pins, err := config.ParseReleasePins(cfg.HardwareMeasurements)
		if err != nil {
			return nil, nil, fmt.Errorf("hardware measurements: %w", err)
		}
		if len(pins) == 0 {
			return nil, nil, fmt.Errorf("hardware measurements pin is required")
		}
		hardware = pins
	}
	return repos, hardware, nil
}

// sameReleasePins compares two pin lists as sets. A list holds each tag and
// digest one time, so no count is necessary.
func sameReleasePins(left, right []config.ReleasePin) bool {
	if len(left) != len(right) {
		return false
	}
	for _, pin := range left {
		if !slices.ContainsFunc(right, pin.Equal) {
			return false
		}
	}
	return true
}

func sameReleaseList(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	a := append([]string(nil), left...)
	b := append([]string(nil), right...)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (r *releaseVerifier) pinSnapshot() (map[string][]config.ReleasePin, []config.ReleasePin) {
	r.mu.Lock()
	defer r.mu.Unlock()
	repos := make(map[string][]config.ReleasePin, len(r.repos))
	for repo, pins := range r.repos {
		repos[repo] = append([]config.ReleasePin(nil), pins...)
	}
	return repos, append([]config.ReleasePin(nil), r.catalog...)
}

func (r *releaseVerifier) setPins(repos map[string][]config.ReleasePin, hardware []config.ReleasePin) {
	copied := make(map[string][]config.ReleasePin, len(repos))
	for repo, pins := range repos {
		copied[repo] = append([]config.ReleasePin(nil), pins...)
	}
	r.mu.Lock()
	r.repos = copied
	r.catalog = append([]config.ReleasePin(nil), hardware...)
	r.mu.Unlock()
}

func (r *releaseVerifier) pinsFor(repo string) (code, hardware []config.ReleasePin, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	code = append([]config.ReleasePin(nil), r.repos[repo]...)
	hardware = append([]config.ReleasePin(nil), r.catalog...)
	if len(code) == 0 {
		return nil, nil, fmt.Errorf("no pinned release for %s", repo)
	}
	return code, hardware, nil
}

// requirePinnedMeasurement checks the measurement of a verified release
// statement against the image. The signature and the digest pin fix the
// signer and the artifact that the statement names. They do not fix the
// measurement values that the statement carries, so the image fixes them.
// Only the multi-platform statement type is accepted, because the pinned
// releases use no other type.
func requirePinnedMeasurement(source *legacyattestation.Measurement, pin config.ReleasePin) error {
	if source == nil || source.Type != legacyattestation.SnpTdxMultiPlatformV1 || len(source.Registers) != 3 {
		return errors.New("the statement is not a multi-platform measurement")
	}
	if pin.RTMR1 == "" || pin.RTMR2 == "" {
		return errors.New("the release has no pinned measurements")
	}
	if source.Registers[1] != pin.RTMR1 || source.Registers[2] != pin.RTMR2 {
		return errors.New("RTMR1 and RTMR2 are not the pinned values")
	}
	return nil
}

// requirePinnedPlatform checks MRTD and RTMR0 of a verified guest against the
// image. The hardware-measurements catalog also lists these values, and its
// pin fixes the signer and the artifact that the catalog statement names. It
// does not fix the values that the statement carries, so the image fixes
// them. A release can list more than one pair, so that hosts can change
// their launcher or VM shape one at a time.
func requirePinnedPlatform(guest *legacyattestation.Measurement, pin config.ReleasePin) error {
	if guest == nil || guest.Type != legacyattestation.TdxGuestV2 || len(guest.Registers) != 5 {
		return errors.New("the guest measurement is not a TDX measurement")
	}
	mrtd, rtmr0 := guest.Registers[0], guest.Registers[1]
	for _, platform := range pin.Platforms {
		if platform.MRTD != "" && platform.RTMR0 != "" && platform.MRTD == mrtd && platform.RTMR0 == rtmr0 {
			return nil
		}
	}
	// The two values come from the verified quote. They are not secret, and
	// an operator needs them to find the cause.
	return fmt.Errorf("MRTD %.96q and RTMR0 %.96q are not a pinned pair of the release", mrtd, rtmr0)
}

func findReleasePin(pins []config.ReleasePin, tag, digest string) (config.ReleasePin, bool) {
	for _, pin := range pins {
		if pin.Tag == tag && pin.Digest == digest {
			return pin, true
		}
	}
	return config.ReleasePin{}, false
}

type signedReference struct {
	repo   string
	tag    string
	digest string
	bundle []byte
}

type collateralEntry struct {
	ID       string          `json:"id"`
	Role     string          `json:"role"`
	Format   string          `json:"format"`
	Subjects []string        `json:"subjects"`
	Data     json.RawMessage `json:"data"`
}

type collateralDocument struct {
	Collateral []collateralEntry `json:"collateral"`
}

type sigstoreReference struct {
	Repo   string          `json:"repo"`
	Tag    string          `json:"tag"`
	Digest string          `json:"digest"`
	Bundle json.RawMessage `json:"sigstore_bundle"`
}

func codeReference(document []byte, repo string) (signedReference, error) {
	entry, err := oneReference(document, sigstoreCodeFormat, "code provenance")
	if err != nil {
		return signedReference{}, err
	}
	ref, err := decodeReference(entry)
	if err != nil {
		return signedReference{}, fmt.Errorf("code provenance: %w", err)
	}
	if ref.repo != repo {
		return signedReference{}, fmt.Errorf("code provenance names %s, not %s", ref.repo, repo)
	}
	return ref, nil
}

func hardwareReference(document []byte) (signedReference, error) {
	entry, err := oneReference(document, sigstoreHardwareFormat, "hardware measurements")
	if err != nil {
		return signedReference{}, err
	}
	ref, err := decodeReference(entry)
	if err != nil {
		return signedReference{}, fmt.Errorf("hardware measurements: %w", err)
	}
	if ref.repo != hardwareMeasurementsRepo {
		return signedReference{}, fmt.Errorf("hardware measurements publisher is %s, not %s", ref.repo, hardwareMeasurementsRepo)
	}
	return ref, nil
}

func oneReference(document []byte, format, name string) (collateralEntry, error) {
	var parsed collateralDocument
	if err := json.Unmarshal(document, &parsed); err != nil {
		return collateralEntry{}, fmt.Errorf("parsing attestation collateral: %w", err)
	}
	var found *collateralEntry
	seen := make(map[string]bool, len(parsed.Collateral))
	for i := range parsed.Collateral {
		entry := &parsed.Collateral[i]
		if entry.ID == "" {
			return collateralEntry{}, fmt.Errorf("attestation collateral has an empty id")
		}
		if seen[entry.ID] {
			return collateralEntry{}, fmt.Errorf("duplicate collateral id %s", entry.ID)
		}
		seen[entry.ID] = true
		if entry.Format != format {
			continue
		}
		if found != nil {
			return collateralEntry{}, fmt.Errorf("attestation has more than one %s entry", name)
		}
		found = entry
	}
	if found == nil {
		return collateralEntry{}, fmt.Errorf("attestation has no %s", name)
	}
	if found.Role != referenceValuesRole {
		return collateralEntry{}, fmt.Errorf("%s role is %s", name, found.Role)
	}
	if len(found.Subjects) != 1 || found.Subjects[0] != cpuCollateralSubject {
		return collateralEntry{}, fmt.Errorf("%s is not for the cpu", name)
	}
	return *found, nil
}

func decodeReference(entry collateralEntry) (signedReference, error) {
	decoder := json.NewDecoder(bytes.NewReader(entry.Data))
	decoder.DisallowUnknownFields()
	var payload sigstoreReference
	if err := decoder.Decode(&payload); err != nil {
		return signedReference{}, err
	}
	if decoder.More() {
		return signedReference{}, fmt.Errorf("trailing data")
	}
	if payload.Repo == "" || payload.Tag == "" || payload.Digest == "" {
		return signedReference{}, errors.New("missing repo, tag, or digest")
	}
	if len(payload.Bundle) == 0 || bytes.Equal(bytes.TrimSpace(payload.Bundle), []byte("null")) {
		return signedReference{}, errors.New("missing sigstore bundle")
	}
	return signedReference{
		repo:   payload.Repo,
		tag:    payload.Tag,
		digest: payload.Digest,
		bundle: append([]byte(nil), payload.Bundle...),
	}, nil
}

package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-model-router/config"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
	legacyattestation "github.com/tinfoilsh/verifier/attestation"
	"gopkg.in/yaml.v2"
)

const (
	legacyTestRepo     = "aptos-labs/confidential-glm-5-3-prod"
	legacyTestTLS      = "aa"
	legacyTestHPKE     = "bb"
	legacyTestDigest   = "47b4d1472a067966473ecdc0b79d3d92ffb2b9f19b81e92f37171cb961372252"
	legacyTestHWDigest = "d80f92482bfffc1033d2e4b88c0df6e1090e8825d91d43715beb06742ec6a96b"
)

var (
	legacyTestMRTD  = strings.Repeat("1", 96)
	legacyTestRTMR0 = strings.Repeat("2", 96)
	legacyTestRTMR1 = strings.Repeat("3", 96)
	legacyTestRTMR2 = strings.Repeat("4", 96)
)

type legacyFixture struct {
	verifier      *releaseVerifier
	now           time.Time
	enclave       *legacyattestation.Measurement
	source        *legacyattestation.Measurement
	hardware      []*legacyattestation.HardwareMeasurement
	releaseChecks atomic.Int32
	hardwareReads atomic.Int32
	tag           string
	digest        string
	hwTag         string
	hwDigest      string
	codeBundle    string
	hwBundle      string
	repoClaim     string
	omitCode      bool
	omitHardware  bool
}

// legacyTestPin is a release pin with the measurements of the fixture guest.
func legacyTestPin(tag, digest string) config.ReleasePin {
	return config.ReleasePin{
		Tag: tag, Digest: digest, RTMR1: legacyTestRTMR1, RTMR2: legacyTestRTMR2,
		Platforms: []config.PlatformMeasurement{{MRTD: legacyTestMRTD, RTMR0: legacyTestRTMR0}},
	}
}

// legacyTestEntry is the YAML measurement entry for legacyTestPin.
func legacyTestEntry(tag, digest, rtmr2 string) string {
	return fmt.Sprintf("      %s@%s: {rtmr1: %s, rtmr2: %s, platforms: [{mrtd: %s, rtmr0: %s}]}\n", tag, digest, legacyTestRTMR1, rtmr2, legacyTestMRTD, legacyTestRTMR0)
}

func newLegacyFixture() *legacyFixture {
	f := &legacyFixture{
		now: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC),
		enclave: &legacyattestation.Measurement{
			Type:      legacyattestation.TdxGuestV2,
			Registers: []string{legacyTestMRTD, legacyTestRTMR0, legacyTestRTMR1, legacyTestRTMR2, measurement.RTMR3_ZERO},
		},
		source: &legacyattestation.Measurement{
			Type:      legacyattestation.SnpTdxMultiPlatformV1,
			Registers: []string{strings.Repeat("5", 96), legacyTestRTMR1, legacyTestRTMR2},
		},
		hardware: []*legacyattestation.HardwareMeasurement{
			{ID: "other@x", MRTD: strings.Repeat("9", 96), RTMR0: strings.Repeat("9", 96)},
			{ID: "large_1d_v011@x", MRTD: legacyTestMRTD, RTMR0: legacyTestRTMR0},
		},
		tag:        "v0.0.18",
		digest:     legacyTestDigest,
		hwTag:      "v0.0.47",
		hwDigest:   legacyTestHWDigest,
		codeBundle: `{"marker":"code"}`,
		hwBundle:   `{"marker":"hardware"}`,
		repoClaim:  legacyTestRepo,
	}
	f.verifier = &releaseVerifier{
		sources:  map[string]*legacyattestation.Measurement{},
		hardware: map[string][]*legacyattestation.HardwareMeasurement{},
		now:      func() time.Time { return f.now },
		fetchDocument: func(context.Context, string) (*legacyattestation.Document, error) {
			return &legacyattestation.Document{Format: legacyattestation.TdxGuestV2}, nil
		},
		checkTdx: func(*legacyattestation.Document, []byte) error { return nil },
		verifyDocument: func(*legacyattestation.Document) (*legacyattestation.Verification, error) {
			return &legacyattestation.Verification{Measurement: f.enclave, TLSPublicKeyFP: legacyTestTLS, HPKEPublicKey: legacyTestHPKE}, nil
		},
		fetchV3: func(context.Context, string) ([]byte, error) { return f.attestationV3(), nil },
		verifyCode: func(bundle []byte, repo, tag, digest string) (*legacyattestation.Measurement, error) {
			f.releaseChecks.Add(1)
			if repo != legacyTestRepo || tag != "v0.0.18" || digest != legacyTestDigest || string(bundle) != f.codeBundle {
				return nil, errors.New("unexpected code bundle")
			}
			return f.source, nil
		},
		verifyHardware: func(bundle []byte, repo, tag, digest string) ([]*legacyattestation.HardwareMeasurement, error) {
			f.hardwareReads.Add(1)
			if repo != hardwareMeasurementsRepo || tag != "v0.0.47" || digest != legacyTestHWDigest || string(bundle) != f.hwBundle {
				return nil, errors.New("unexpected hardware bundle")
			}
			return f.hardware, nil
		},
	}
	f.verifier.setPins(
		map[string][]config.ReleasePin{legacyTestRepo: {legacyTestPin(f.tag, f.digest)}},
		[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
	)
	return f
}

func (f *legacyFixture) attestationV3() []byte {
	var collateral []any
	if !f.omitCode {
		collateral = append(collateral, legacyReference("code-provenance", sigstoreCodeFormat, f.repoClaim, f.tag, f.digest, f.codeBundle))
	}
	if !f.omitHardware {
		collateral = append(collateral, legacyReference("hardware-measurements", sigstoreHardwareFormat, hardwareMeasurementsRepo, f.hwTag, f.hwDigest, f.hwBundle))
	}
	body, err := json.Marshal(map[string]any{"collateral": collateral})
	if err != nil {
		panic(err)
	}
	return body
}

func legacyReference(id, format, repo, tag, digest, bundle string) map[string]any {
	return map[string]any{
		"id": id, "role": referenceValuesRole, "format": format, "subjects": []string{cpuCollateralSubject},
		"data": map[string]any{"repo": repo, "tag": tag, "digest": digest, "sigstore_bundle": json.RawMessage(bundle)},
	}
}

func (f *legacyFixture) verify(t *testing.T) (string, error) {
	t.Helper()
	v, err := f.verifier.verifyWithin(context.Background(), "host.example", legacyTestRepo)
	if err != nil {
		return "", err
	}
	tls, ok := v.TLSPublicKeyFP()
	if !ok {
		t.Fatal("verification has no TLS key")
	}
	return tls, nil
}

func TestLegacyVerificationProducesRouterVerification(t *testing.T) {
	f := newLegacyFixture()
	v, err := f.verifier.verifyWithin(context.Background(), "host.example", legacyTestRepo)
	if err != nil {
		t.Fatal(err)
	}
	if tls, ok := v.TLSPublicKeyFP(); !ok || tls != legacyTestTLS {
		t.Fatalf("TLS key = %q, %v", tls, ok)
	}
	if hpke, ok := v.HPKEPublicKey(); !ok || hpke != legacyTestHPKE {
		t.Fatalf("HPKE key = %q, %v", hpke, ok)
	}
	if v.CodeTag != f.tag || v.ConfigRepo != legacyTestRepo {
		t.Fatalf("tag/repo = %q/%q", v.CodeTag, v.ConfigRepo)
	}
	if v.EnclaveMeasurement.Type != measurement.TdxGuestV2 || v.CodeMeasurement.Type != measurement.SnpTdxMultiPlatformV1 {
		t.Fatalf("measurement types = %s/%s", v.EnclaveMeasurement.Type, v.CodeMeasurement.Type)
	}
	if want := f.now.Add(legacyVerificationTTL); !v.FreshnessExpiresAt.Equal(want) {
		t.Fatalf("expiry = %s, want %s", v.FreshnessExpiresAt, want)
	}
	if v.Metadata.Verifier.Name != legacyVerifierName || !v.Metadata.VerifiedAt.Equal(f.now) {
		t.Fatalf("metadata = %+v", v.Metadata)
	}
}

// The router refreshes when the expiry is inside the renewal window; the local
// bound must leave room for the hourly cadence instead of refreshing on every sync.
func TestLegacyVerificationTTLLeavesRefreshHeadroom(t *testing.T) {
	if legacyVerificationTTL <= attestationRenewalWindow {
		t.Fatalf("TTL %s must exceed renewal window %s", legacyVerificationTTL, attestationRenewalWindow)
	}
}

func TestLegacyVerificationRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*legacyFixture)
		want   string
	}{
		{"rtmr2 differs from release", func(f *legacyFixture) { f.enclave.Registers[3] = strings.Repeat("7", 96) }, "does not match"},
		{"rtmr1 differs from release", func(f *legacyFixture) { f.enclave.Registers[2] = strings.Repeat("7", 96) }, "does not match"},
		{"nonzero rtmr3", func(f *legacyFixture) { f.enclave.Registers[4] = strings.Repeat("7", 96) }, "RTMR3"},
		{"missing rtmr3", func(f *legacyFixture) { f.enclave.Registers = f.enclave.Registers[:4] }, "RTMR3"},
		{"unknown hardware", func(f *legacyFixture) { f.hardware = f.hardware[:1] }, "hardware"},
		{"hardware mrtd only", func(f *legacyFixture) { f.hardware[1].RTMR0 = strings.Repeat("9", 96) }, "hardware"},
		{"release verification fails", func(f *legacyFixture) {
			f.verifier.verifyCode = func([]byte, string, string, string) (*legacyattestation.Measurement, error) {
				return nil, errors.New("bad bundle")
			}
		}, "bad bundle"},
		{"document verification fails", func(f *legacyFixture) {
			f.verifier.verifyDocument = func(*legacyattestation.Document) (*legacyattestation.Verification, error) {
				return nil, errors.New("bad quote")
			}
		}, "bad quote"},
		{"document fetch fails", func(f *legacyFixture) {
			f.verifier.fetchDocument = func(context.Context, string) (*legacyattestation.Document, error) {
				return nil, errors.New("unreachable")
			}
		}, "unreachable"},
		{"no TLS key", func(f *legacyFixture) {
			f.verifier.verifyDocument = func(*legacyattestation.Document) (*legacyattestation.Verification, error) {
				return &legacyattestation.Verification{Measurement: f.enclave}, nil
			}
		}, "TLS key"},
		{"unpinned release", func(f *legacyFixture) {
			f.tag = "v0.0.19"
			f.digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		}, "not pinned"},
		{"unpinned hardware", func(f *legacyFixture) {
			f.hwTag = "v0.0.48"
			f.hwDigest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		}, "not pinned"},
		{"provenance names another repo", func(f *legacyFixture) { f.repoClaim = "aptos-labs/other" }, "names"},
		{"missing code provenance", func(f *legacyFixture) { f.omitCode = true }, "no code provenance"},
		{"missing hardware provenance", func(f *legacyFixture) { f.omitHardware = true }, "no hardware"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLegacyFixture()
			tc.mutate(f)
			if _, err := f.verify(t); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestLegacyVerificationRejectsUnpinnedRelease(t *testing.T) {
	f := newLegacyFixture()
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	f.tag = "v0.0.19"
	f.digest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	f.source = &legacyattestation.Measurement{
		Type:      legacyattestation.SnpTdxMultiPlatformV1,
		Registers: []string{strings.Repeat("5", 96), legacyTestRTMR1, legacyTestRTMR2},
	}
	if _, err := f.verify(t); err == nil || !strings.Contains(err.Error(), "v0.0.19") {
		t.Fatalf("unpinned release accepted: %v", err)
	}
	if f.releaseChecks.Load() != 1 {
		t.Fatalf("unpinned release was sent to sigstore, checks = %d", f.releaseChecks.Load())
	}
}

// A statement that names the pinned digest and carries other measurements
// must not approve a guest that matches those measurements.
func TestLegacyVerificationRequiresPinnedMeasurements(t *testing.T) {
	other := strings.Repeat("7", 96)
	for name, change := range map[string]func(*legacyFixture){
		"other RTMR1": func(f *legacyFixture) {
			f.source.Registers[1], f.enclave.Registers[2] = other, other
		},
		"other RTMR2": func(f *legacyFixture) {
			f.source.Registers[2], f.enclave.Registers[3] = other, other
		},
		"statement of the guest type": func(f *legacyFixture) {
			f.source = &legacyattestation.Measurement{Type: legacyattestation.TdxGuestV2, Registers: append([]string(nil), f.enclave.Registers...)}
		},
		"statement with one more register": func(f *legacyFixture) {
			f.source.Registers = append(f.source.Registers, other)
		},
		// Only the type check refuses these two: the registers are the
		// pinned ones.
		"SEV statement with the pinned registers": func(f *legacyFixture) {
			f.source.Type = legacyattestation.SevGuestV2
		},
		"guest-type statement with the pinned registers": func(f *legacyFixture) {
			f.source.Type = legacyattestation.TdxGuestV2
		},
		// Only the empty-pin check refuses this: the empty registers
		// are equal to the empty pin.
		"empty registers and a pin with no measurements": func(f *legacyFixture) {
			f.source.Registers[1], f.source.Registers[2] = "", ""
			f.verifier.setPins(
				map[string][]config.ReleasePin{legacyTestRepo: {{Tag: f.tag, Digest: f.digest}}},
				[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
			)
		},
		"no statement measurement": func(f *legacyFixture) {
			f.source = nil
		},
		"pin with no measurements": func(f *legacyFixture) {
			f.verifier.setPins(
				map[string][]config.ReleasePin{legacyTestRepo: {{Tag: f.tag, Digest: f.digest}}},
				[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
			)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLegacyFixture()
			change(f)
			_, err := f.verify(t)
			if err == nil || !strings.Contains(err.Error(), "release statement of "+legacyTestRepo+"@v0.0.18") {
				t.Fatalf("err = %v, want a refused release statement", err)
			}
		})
	}
}

// A catalog statement that names the pinned digest and carries other MRTD and
// RTMR0 values must not approve a guest that matches those values.
func TestLegacyVerificationRequiresPinnedPlatform(t *testing.T) {
	other := strings.Repeat("7", 96)
	for name, change := range map[string]func(*legacyFixture){
		"other MRTD": func(f *legacyFixture) {
			f.enclave.Registers[0] = other
			f.hardware = append(f.hardware, &legacyattestation.HardwareMeasurement{ID: "added@x", MRTD: other, RTMR0: legacyTestRTMR0})
		},
		"other RTMR0": func(f *legacyFixture) {
			f.enclave.Registers[1] = other
			f.hardware = append(f.hardware, &legacyattestation.HardwareMeasurement{ID: "added@x", MRTD: legacyTestMRTD, RTMR0: other})
		},
		// The pair is a catalog entry, but not the entry of this release.
		"other catalog entry": func(f *legacyFixture) {
			f.enclave.Registers[0], f.enclave.Registers[1] = f.hardware[0].MRTD, f.hardware[0].RTMR0
		},
		"pin with no platform": func(f *legacyFixture) {
			pin := legacyTestPin(f.tag, f.digest)
			pin.Platforms = nil
			f.verifier.setPins(
				map[string][]config.ReleasePin{legacyTestRepo: {pin}},
				[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
			)
		},
		// Only the empty-value check refuses this: the empty registers
		// are equal to the empty pair.
		"empty registers and a platform with no values": func(f *legacyFixture) {
			f.enclave.Registers[0], f.enclave.Registers[1] = "", ""
			f.hardware = append(f.hardware, &legacyattestation.HardwareMeasurement{ID: "added@x"})
			pin := legacyTestPin(f.tag, f.digest)
			pin.Platforms = []config.PlatformMeasurement{{}}
			f.verifier.setPins(
				map[string][]config.ReleasePin{legacyTestRepo: {pin}},
				[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
			)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLegacyFixture()
			change(f)
			_, err := f.verify(t)
			if err == nil || !strings.Contains(err.Error(), "guest of "+legacyTestRepo+"@v0.0.18") {
				t.Fatalf("err = %v, want a refused guest", err)
			}
			// The refusal names the two observed values, so that an
			// operator can find the cause.
			want := fmt.Sprintf("MRTD %q and RTMR0 %q", f.enclave.Registers[0], f.enclave.Registers[1])
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want it to name %s", err, want)
			}
		})
	}

	// The pair needs no catalog entry for a refusal with its values, and a
	// value of any length is cut.
	f := newLegacyFixture()
	f.enclave.Registers[0], f.enclave.Registers[1] = strings.Repeat("a", 4096), strings.Repeat("b", 4096)
	_, err := f.verify(t)
	if err == nil || !strings.Contains(err.Error(), "guest of "+legacyTestRepo+"@v0.0.18") {
		t.Fatalf("err = %v, want a refused guest", err)
	}
	if len(err.Error()) > 512 || !strings.Contains(err.Error(), strings.Repeat("a", 96)) || strings.Contains(err.Error(), strings.Repeat("a", 97)) {
		t.Fatalf("the refusal does not cut a long value to 96 characters: %d bytes", len(err.Error()))
	}
}

// A release can list more than one platform, so that its hosts can change
// their launcher or VM shape one at a time.
func TestLegacyVerificationAcceptsEachListedPlatform(t *testing.T) {
	second := config.PlatformMeasurement{MRTD: strings.Repeat("6", 96), RTMR0: strings.Repeat("8", 96)}
	third := config.PlatformMeasurement{MRTD: strings.Repeat("6", 96), RTMR0: legacyTestRTMR0}
	for name, tc := range map[string]struct {
		guest  config.PlatformMeasurement
		accept bool
	}{
		"first platform":  {guest: config.PlatformMeasurement{MRTD: legacyTestMRTD, RTMR0: legacyTestRTMR0}, accept: true},
		"second platform": {guest: second, accept: true},
		// MRTD of the second platform with RTMR0 of the first: the values
		// are a pair, not two lists.
		"mixed pair": {guest: third},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLegacyFixture()
			pin := legacyTestPin(f.tag, f.digest)
			pin.Platforms = append(pin.Platforms, second)
			f.verifier.setPins(
				map[string][]config.ReleasePin{legacyTestRepo: {pin}},
				[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
			)
			f.enclave.Registers[0], f.enclave.Registers[1] = tc.guest.MRTD, tc.guest.RTMR0
			f.hardware = append(f.hardware, &legacyattestation.HardwareMeasurement{ID: "added@x", MRTD: tc.guest.MRTD, RTMR0: tc.guest.RTMR0})
			_, err := f.verify(t)
			if tc.accept && err != nil {
				t.Fatal(err)
			}
			if !tc.accept && (err == nil || !strings.Contains(err.Error(), "are not a pinned pair of the release")) {
				t.Fatalf("err = %v, want a refused guest", err)
			}
		})
	}
}

// With two pinned releases, a guest is checked against the platforms of the
// release that it runs, not against those of the other release.
func TestLegacyVerificationUsesThePlatformsOfTheClaimedRelease(t *testing.T) {
	otherPlatform := config.PlatformMeasurement{MRTD: strings.Repeat("6", 96), RTMR0: strings.Repeat("8", 96)}
	fixture := func(order string) *legacyFixture {
		f := newLegacyFixture()
		running := legacyTestPin(f.tag, f.digest)
		other := legacyTestPin("v0.0.19", strings.Repeat("c", 64))
		other.Platforms = []config.PlatformMeasurement{otherPlatform}
		pins := []config.ReleasePin{running, other}
		if order == "other first" {
			pins = []config.ReleasePin{other, running}
		}
		f.verifier.setPins(
			map[string][]config.ReleasePin{legacyTestRepo: pins},
			[]config.ReleasePin{{Tag: f.hwTag, Digest: f.hwDigest}},
		)
		f.hardware = append(f.hardware, &legacyattestation.HardwareMeasurement{ID: "added@x", MRTD: otherPlatform.MRTD, RTMR0: otherPlatform.RTMR0})
		return f
	}
	for _, order := range []string{"running first", "other first"} {
		t.Run(order, func(t *testing.T) {
			if _, err := fixture(order).verify(t); err != nil {
				t.Fatalf("a guest on its own platform: %v", err)
			}
			f := fixture(order)
			f.enclave.Registers[0], f.enclave.Registers[1] = otherPlatform.MRTD, otherPlatform.RTMR0
			if _, err := f.verify(t); err == nil || !strings.Contains(err.Error(), "guest of "+legacyTestRepo+"@v0.0.18") {
				t.Fatalf("a guest on the platform of the other release: err = %v", err)
			}
		})
	}
}

func TestLegacyVerificationCachesImmutableReleaseData(t *testing.T) {
	f := newLegacyFixture()
	for range 3 {
		if _, err := f.verify(t); err != nil {
			t.Fatal(err)
		}
	}
	if f.releaseChecks.Load() != 1 || f.hardwareReads.Load() != 1 {
		t.Fatalf("release checks = %d, hardware reads = %d; want 1 each", f.releaseChecks.Load(), f.hardwareReads.Load())
	}

	f.codeBundle = `{"marker":"replacement"}`
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	if f.releaseChecks.Load() != 2 {
		t.Fatalf("a new bundle must be verified, release checks = %d", f.releaseChecks.Load())
	}
}

func TestLegacyVerificationAlwaysChecksTdxPolicy(t *testing.T) {
	f := newLegacyFixture()
	var checked atomic.Int32
	f.verifier.checkTdx = func(_ *legacyattestation.Document, v3 []byte) error {
		checked.Add(1)
		if !strings.Contains(string(v3), sigstoreCodeFormat) {
			t.Fatal("TDX policy did not receive the v3 document")
		}
		return nil
	}
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	if checked.Load() != 1 {
		t.Fatalf("TDX policy checks = %d", checked.Load())
	}

	failing := newLegacyFixture()
	failing.verifier.checkTdx = func(*legacyattestation.Document, []byte) error { return errors.New("debug TD") }
	if _, err := failing.verify(t); err == nil || !strings.Contains(err.Error(), "debug TD") {
		t.Fatalf("a failed platform policy was accepted: %v", err)
	}

	unset := newLegacyFixture()
	unset.verifier.checkTdx = nil
	if _, err := unset.verify(t); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("a verifier with no platform policy must fail closed: %v", err)
	}
}

// A backend writes the format field of its document. Every format except
// tdx-guest/v2 would skip the platform policy, RTMR3 and the hardware
// measurements, so the router must refuse it before it reads the body.
func TestLegacyVerificationRejectsOtherDocumentFormats(t *testing.T) {
	formats := []legacyattestation.PredicateType{
		legacyattestation.TdxGuestV1,
		legacyattestation.SevGuestV1,
		legacyattestation.SevGuestV2,
		legacyattestation.SnpTdxMultiPlatformV1,
		"",
		"https://tinfoil.sh/predicate/tdx-guest/v3",
	}
	for _, format := range formats {
		t.Run(string(format), func(t *testing.T) {
			f := newLegacyFixture()
			f.verifier.fetchDocument = func(context.Context, string) (*legacyattestation.Document, error) {
				return &legacyattestation.Document{Format: format}, nil
			}
			f.verifier.verifyDocument = func(*legacyattestation.Document) (*legacyattestation.Verification, error) {
				t.Fatal("a refused format reached the document verifier")
				return nil, nil
			}
			if _, err := f.verify(t); err == nil || !strings.Contains(err.Error(), "is not accepted") {
				t.Fatalf("format %q: err = %v", format, err)
			}
			if f.releaseChecks.Load() != 0 || f.hardwareReads.Load() != 0 {
				t.Fatal("a refused format reached release verification")
			}
		})
	}
}

// The verified measurement type must be tdx-guest/v2 as well. A release
// attestation holds an SEV-SNP register too, so an SEV measurement that
// matches it must not pass with no platform checks.
func TestLegacyVerificationRejectsOtherMeasurementTypes(t *testing.T) {
	cases := map[string]func(f *legacyFixture) *legacyattestation.Measurement{
		"sev-snp v2": func(f *legacyFixture) *legacyattestation.Measurement {
			return &legacyattestation.Measurement{Type: legacyattestation.SevGuestV2, Registers: []string{f.source.Registers[0]}}
		},
		"sev-snp v1": func(f *legacyFixture) *legacyattestation.Measurement {
			return &legacyattestation.Measurement{Type: legacyattestation.SevGuestV1, Registers: []string{f.source.Registers[0]}}
		},
		"tdx v1": func(f *legacyFixture) *legacyattestation.Measurement {
			return &legacyattestation.Measurement{Type: legacyattestation.TdxGuestV1, Registers: f.enclave.Registers}
		},
	}
	for name, enclave := range cases {
		t.Run(name, func(t *testing.T) {
			f := newLegacyFixture()
			f.enclave = enclave(f)
			f.verifier.checkTdx = func(*legacyattestation.Document, []byte) error {
				t.Fatal("a refused measurement type reached the platform policy")
				return nil
			}
			if _, err := f.verify(t); err == nil || !strings.Contains(err.Error(), "is not accepted") {
				t.Fatalf("err = %v", err)
			}
			if f.releaseChecks.Load() != 0 || f.hardwareReads.Load() != 0 {
				t.Fatal("a refused measurement type reached release verification")
			}
		})
	}
}

func TestLegacyVerificationReportsParserPanicAsError(t *testing.T) {
	f := newLegacyFixture()
	f.verifier.verifyDocument = func(*legacyattestation.Document) (*legacyattestation.Verification, error) {
		var registers []string
		_ = registers[4] // the kind of panic a malformed quote causes in the parser
		return nil, nil
	}
	v, err := f.verifier.verify("host.example", legacyTestRepo)
	if err == nil || v != nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("verification = %v, err = %v; want a panic reported as an error", v, err)
	}
}

func TestLegacyVerificationWithNoResultIsAnError(t *testing.T) {
	f := newLegacyFixture()
	f.verifier.verifyDocument = func(*legacyattestation.Document) (*legacyattestation.Verification, error) {
		runtime.Goexit()
		return nil, nil
	}
	v, err := f.verifier.verify("host.example", legacyTestRepo)
	if err == nil || v != nil {
		t.Fatalf("verification = %v, err = %v; an exit with no result must be an error", v, err)
	}
}

// The production document verifier must refuse a body that expands past the
// quote limit before the vendored verifier reads it.
func TestDocumentVerifierRefusesExpandingBody(t *testing.T) {
	doc := &legacyattestation.Document{Format: legacyattestation.TdxGuestV2, Body: compressedZeros(t, 64<<20)}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := newReleaseVerifier().verifyDocument(doc)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "expands to more than") {
		t.Fatalf("err = %v", err)
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 16<<20 {
		t.Fatalf("the refused body made the verifier allocate %d bytes", grown)
	}
}

func TestRefusedFormatErrorIsShort(t *testing.T) {
	f := newLegacyFixture()
	long := legacyattestation.PredicateType(strings.Repeat("x", 4<<20))
	f.verifier.fetchDocument = func(context.Context, string) (*legacyattestation.Document, error) {
		return &legacyattestation.Document{Format: long}, nil
	}
	_, err := f.verify(t)
	if err == nil || !strings.Contains(err.Error(), "is not accepted") {
		t.Fatalf("err = %.200v", err)
	}
	if len(err.Error()) > 512 {
		t.Fatalf("the error carries %d bytes of backend text", len(err.Error()))
	}
}

func TestLegacyVerificationHonorsDeadline(t *testing.T) {
	f := newLegacyFixture()
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	f.verifier.fetchDocument = func(ctx context.Context, _ string) (*legacyattestation.Document, error) {
		<-block
		return nil, ctx.Err()
	}
	original := legacyVerifyTimeout
	legacyVerifyTimeout = 50 * time.Millisecond
	t.Cleanup(func() { legacyVerifyTimeout = original })
	if _, err := f.verifier.verify("host.example", legacyTestRepo); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

// The image config must start the router: each pinned release needs its
// measurements.
func TestImageConfigPinsMeasurements(t *testing.T) {
	data, err := os.ReadFile("../config.yml")
	if err != nil {
		t.Fatal(err)
	}
	// The router's parser takes the last of two equal keys with no error.
	// A strict parse here refuses a duplicate or unknown key in the image.
	if err := yaml.UnmarshalStrict(data, &config.Config{}); err != nil {
		t.Fatalf("the image config has a duplicate or unknown key: %v", err)
	}
	_, repos, hardware := imagePins(t)
	if len(repos) == 0 || len(hardware) == 0 {
		t.Fatalf("the image config pins %d repositories and %d hardware releases", len(repos), len(hardware))
	}
	for repo, pins := range repos {
		for _, pin := range pins {
			registers := []string{pin.RTMR1, pin.RTMR2}
			for _, platform := range pin.Platforms {
				registers = append(registers, platform.MRTD, platform.RTMR0)
			}
			if len(pin.Platforms) == 0 {
				t.Errorf("%s@%s lists no platform", repo, pin.Tag)
			}
			for _, register := range registers {
				if len(register) != 96 {
					t.Errorf("%s@%s has an incomplete measurement entry", repo, pin.Tag)
				}
			}
		}
	}
}

// Two models of one repository share its pins in the verifier, so their
// entries must be equal.
func TestModelsOfOneRepositoryNeedEqualMeasurements(t *testing.T) {
	other := strings.Repeat("7", 96)
	entry := func(rtmr1, rtmr2, mrtd, rtmr0 string) string {
		return fmt.Sprintf("      v0.0.18@%s: {rtmr1: %s, rtmr2: %s, platforms: [{mrtd: %s, rtmr0: %s}]}\n", legacyTestDigest, rtmr1, rtmr2, mrtd, rtmr0)
	}
	model := func(name, entry string) string {
		return fmt.Sprintf("  %s:\n    repo: %s\n    releases: [v0.0.18@%s]\n    measurements:\n%s    enclaves: [%s.example]\n",
			name, legacyTestRepo, legacyTestDigest, entry, name)
	}
	first := entry(legacyTestRTMR1, legacyTestRTMR2, legacyTestMRTD, legacyTestRTMR0)
	head := fmt.Sprintf("hardware_measurements: [v0.0.47@%s]\nmodels:\n", legacyTestHWDigest)
	const different = "pins a different release set"
	for name, tc := range map[string]struct {
		second  string
		wantErr string
	}{
		"equal entries": {second: first},
		"other RTMR1":   {second: entry(other, legacyTestRTMR2, legacyTestMRTD, legacyTestRTMR0), wantErr: different},
		"other RTMR2":   {second: entry(legacyTestRTMR1, other, legacyTestMRTD, legacyTestRTMR0), wantErr: different},
		"other MRTD":    {second: entry(legacyTestRTMR1, legacyTestRTMR2, other, legacyTestRTMR0), wantErr: different},
		"other RTMR0":   {second: entry(legacyTestRTMR1, legacyTestRTMR2, legacyTestMRTD, other), wantErr: different},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.FromBytes([]byte(head + model("a", first) + model("b", tc.second)))
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = backendPins(cfg)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestBackendPinsAreRequiredToStart(t *testing.T) {
	repos, catalog := defaultReleaseVerifier.pinSnapshot()
	t.Cleanup(func() { defaultReleaseVerifier.setPins(repos, catalog) })

	_, err := NewEnclaveManager([]byte("models:\n  glm:\n    repo: "+legacyTestRepo+"\n    enclaves: [h.example]\n"), "https://control.example", "", "", "", "", "", time.Minute, false)
	if err == nil || !strings.Contains(err.Error(), "no pinned release") {
		t.Fatalf("err = %v, want a missing pin", err)
	}

	body := fmt.Sprintf("hardware_measurements: [v0.0.47@%s]\nmodels:\n  glm:\n    repo: %s\n    releases: [v0.0.18@%s]\n    enclaves: [h.example]\n", legacyTestHWDigest, legacyTestRepo, legacyTestDigest)
	_, err = NewEnclaveManager([]byte(body), "https://control.example", "", "", "", "", "", time.Minute, false)
	if err == nil || !strings.Contains(err.Error(), "has no pinned measurements") {
		t.Fatalf("err = %v, want a missing measurement pin", err)
	}

	body += "    measurements:\n" + legacyTestEntry("v0.0.18", legacyTestDigest, legacyTestRTMR2)
	em, err := NewEnclaveManager([]byte(body), "https://control.example", "", "", "", "", "", time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	pins, hardware, err := defaultReleaseVerifier.pinsFor(legacyTestRepo)
	if err != nil || len(pins) != 1 || pins[0].Tag != "v0.0.18" || pins[0].Digest != legacyTestDigest || len(hardware) != 1 {
		t.Fatalf("installed pins = %+v %+v err=%v", pins, hardware, err)
	}
	if !pins[0].Equal(legacyTestPin("v0.0.18", legacyTestDigest)) {
		t.Fatalf("installed measurements = %+v", pins[0])
	}
	model, ok := em.GetModel("glm")
	if !ok || len(model.pinnedReleases) != 1 || em.hardwarePins[0] != "v0.0.47@"+legacyTestHWDigest {
		t.Fatalf("model pins = %+v hardware = %+v", model, em.hardwarePins)
	}
}

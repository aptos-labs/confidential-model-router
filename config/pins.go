package config

import (
	"fmt"
	"strings"
)

// ReleasePin is one approved build: the git tag and the sha256 digest of the
// attested artifact. A model release also has the measurements of its guest.
// A router release is required to change any value.
type ReleasePin struct {
	Tag    string
	Digest string
	// The four registers are empty in a hardware-measurements pin.
	MRTD  string
	RTMR0 string
	RTMR1 string
	RTMR2 string
}

// ReleaseMeasurement holds the registers of a guest of one release, as
// lowercase hex. MRTD and RTMR0 come from the firmware and the VM shape, and
// the hardware-measurements catalog lists them. RTMR1 and RTMR2 come from the
// release, and its signed statement carries them.
type ReleaseMeasurement struct {
	MRTD  string `yaml:"mrtd"`
	RTMR0 string `yaml:"rtmr0"`
	RTMR1 string `yaml:"rtmr1"`
	RTMR2 string `yaml:"rtmr2"`
}

// ParseModelPins returns the release pins of a model with their measurements.
// A signed statement names an artifact digest and carries measurements. This
// holds for a release statement and for the hardware-measurements catalog.
// The digest pin covers the first and the measurement entry covers the second,
// so each release must have a measurement entry.
func ParseModelPins(model Model) ([]ReleasePin, error) {
	pins, err := ParseReleasePins(model.Releases)
	if err != nil {
		return nil, err
	}
	if err := validateMeasurements(model.Releases, model.Measurements); err != nil {
		return nil, err
	}
	for i := range pins {
		key := pins[i].Tag + "@" + pins[i].Digest
		measurement, ok := model.Measurements[key]
		if !ok {
			return nil, fmt.Errorf("release %s has no pinned measurements", key)
		}
		pins[i].MRTD, pins[i].RTMR0 = measurement.MRTD, measurement.RTMR0
		pins[i].RTMR1, pins[i].RTMR2 = measurement.RTMR1, measurement.RTMR2
	}
	return pins, nil
}

// validateMeasurements checks the form of each entry, and that each entry
// names a listed release: a misspelled key must not pass as a pin.
func validateMeasurements(releases []string, measurements map[string]ReleaseMeasurement) error {
	listed := make(map[string]bool, len(releases))
	for _, release := range releases {
		listed[release] = true
	}
	for key, measurement := range measurements {
		if !listed[key] {
			shown := key
			if len(shown) > 160 {
				shown = shown[:160] + "..."
			}
			return fmt.Errorf("measurements name %q, which is not a listed release", shown)
		}
		for _, register := range []string{measurement.MRTD, measurement.RTMR0, measurement.RTMR1, measurement.RTMR2} {
			if !validHex(register, registerHexLength) {
				return fmt.Errorf("measurements of %s: mrtd, rtmr0, rtmr1 and rtmr2 must each be %d lowercase hex characters", key, registerHexLength)
			}
		}
	}
	return nil
}

// registerHexLength is the length of a TDX measurement register (SHA-384) in hex.
const registerHexLength = 96

func ParseReleasePins(values []string) ([]ReleasePin, error) {
	pins := make([]ReleasePin, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		tag, digest, ok := strings.Cut(raw, "@")
		if !ok || !validReleaseTag(tag) || !validReleaseDigest(digest) {
			shown := raw
			if len(shown) > 160 {
				shown = shown[:160] + "..."
			}
			return nil, fmt.Errorf("invalid release pin %q", shown)
		}
		key := tag + "@" + digest
		if seen[key] {
			return nil, fmt.Errorf("duplicate release pin %s@%s", tag, digest)
		}
		seen[key] = true
		pins = append(pins, ReleasePin{Tag: tag, Digest: digest})
	}
	return pins, nil
}

func validReleaseTag(tag string) bool {
	if tag == "" || len(tag) > 128 || strings.HasPrefix(tag, "sha256:") {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '+' || c == '-' || c == '/':
		default:
			return false
		}
	}
	return true
}

func validReleaseDigest(digest string) bool {
	return validHex(digest, 64)
}

func validHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

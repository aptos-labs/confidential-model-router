package config

import (
	"fmt"
	"slices"
	"strings"
)

// ReleasePin is one approved build: the git tag and the sha256 digest of the
// attested artifact. A model release also has the measurements of its guest.
// A router release is required to change any value.
type ReleasePin struct {
	Tag    string
	Digest string
	// The measurements are empty in a hardware-measurements pin.
	RTMR1     string
	RTMR2     string
	Platforms []PlatformMeasurement
}

// Equal reports if two pins approve the same build with the same measurements.
// The order of the platforms does not count. validateMeasurements refuses a
// platform that is listed two times, so equal length and containment are
// enough.
func (p ReleasePin) Equal(other ReleasePin) bool {
	if p.Tag != other.Tag || p.Digest != other.Digest || p.RTMR1 != other.RTMR1 || p.RTMR2 != other.RTMR2 {
		return false
	}
	if len(p.Platforms) != len(other.Platforms) {
		return false
	}
	for _, platform := range p.Platforms {
		if !slices.Contains(other.Platforms, platform) {
			return false
		}
	}
	return true
}

// PlatformMeasurement is the MRTD and RTMR0 pair of one firmware and VM shape,
// as lowercase hex. The hardware-measurements catalog lists such pairs.
type PlatformMeasurement struct {
	MRTD  string `yaml:"mrtd"`
	RTMR0 string `yaml:"rtmr0"`
}

// ReleaseMeasurement holds the registers of a guest of one release, as
// lowercase hex. RTMR1 and RTMR2 come from the release, and its signed
// statement carries them. Platforms lists each pair of MRTD and RTMR0 that a
// guest of the release may have: one pair for each firmware, VM shape and
// launcher version that runs it.
type ReleaseMeasurement struct {
	RTMR1     string                `yaml:"rtmr1"`
	RTMR2     string                `yaml:"rtmr2"`
	Platforms []PlatformMeasurement `yaml:"platforms"`
}

// ParseModelPins returns the release pins of a model with their measurements.
// A signed statement names an artifact digest and carries measurements. This
// holds for a release statement and for the hardware-measurements catalog.
// The digest pin covers the first and the measurement entry covers the second,
// so each release must have a measurement entry.
//
// Only the image config goes through this function. A measurements block in
// a runtime config is not read and not validated.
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
		pins[i].RTMR1, pins[i].RTMR2 = measurement.RTMR1, measurement.RTMR2
		pins[i].Platforms = slices.Clone(measurement.Platforms)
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
		if !validHex(measurement.RTMR1, registerHexLength) || !validHex(measurement.RTMR2, registerHexLength) {
			return fmt.Errorf("measurements of %s: rtmr1 and rtmr2 must each be %d lowercase hex characters", key, registerHexLength)
		}
		if len(measurement.Platforms) == 0 {
			return fmt.Errorf("measurements of %s: platforms must list one pair of mrtd and rtmr0, or more", key)
		}
		seen := make(map[PlatformMeasurement]bool, len(measurement.Platforms))
		for _, platform := range measurement.Platforms {
			if !validHex(platform.MRTD, registerHexLength) || !validHex(platform.RTMR0, registerHexLength) {
				return fmt.Errorf("measurements of %s: mrtd and rtmr0 of a platform must each be %d lowercase hex characters", key, registerHexLength)
			}
			if seen[platform] {
				return fmt.Errorf("measurements of %s: a platform is listed two times", key)
			}
			seen[platform] = true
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

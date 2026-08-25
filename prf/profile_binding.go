package prf

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"

	"arc-spruce.invalid/artifact/internal/protocolid"
)

const canonicalParamsDomain = protocolid.CanonicalLabelPRFParameters

// EmbeddedProfileID identifies one of the two retained PRF parameter sets.
// It is a semantic identity, never a filesystem locator.
type EmbeddedProfileID string

// Embedded profile IDs name the two retained Poseidon parameter sets.
const (
	EmbeddedProfileTag10 EmbeddedProfileID = "poseidon2-t20-tag10"
	EmbeddedProfileTag13 EmbeddedProfileID = "poseidon2-t20-tag13"

	// RetainedTagElements96 is the element-minimal number of F_q outputs whose
	// output space has cardinality at least 2^(2*96) for the retained field.
	RetainedTagElements96 = 10
	// RetainedTagElements128 is the element-minimal number of F_q outputs whose
	// output space has cardinality at least 2^(2*128) for the retained field.
	RetainedTagElements128 = 13
)

// The retained profiles are compiled into the binary. Runtime paths remain
// operational configuration only: they may provide the same decoded profile,
// but they cannot replace these vetted relation constants.
//
//go:embed prf_params_tag10.json
var targetParamsTag10JSON []byte

//go:embed prf_params_tag13.json
var targetParamsTag13JSON []byte

func embeddedParamsJSON(profile EmbeddedProfileID) ([]byte, error) {
	switch profile {
	case EmbeddedProfileTag10:
		return targetParamsTag10JSON, nil
	case EmbeddedProfileTag13:
		return targetParamsTag13JSON, nil
	default:
		return nil, fmt.Errorf("unsupported embedded PRF profile %q", profile)
	}
}

// EmbeddedProfileTagElements returns the exact output width bound to a
// retained embedded profile.
func EmbeddedProfileTagElements(profile EmbeddedProfileID) (int, bool) {
	switch profile {
	case EmbeddedProfileTag10:
		return RetainedTagElements96, true
	case EmbeddedProfileTag13:
		return RetainedTagElements128, true
	default:
		return 0, false
	}
}

// IsRetainedTagElementCount reports whether count is one of the two output
// widths supported by the retained profile family.
func IsRetainedTagElementCount(count int) bool {
	return count == RetainedTagElements96 || count == RetainedTagElements128
}

// EmbeddedParamsFileDigest returns the SHA-256 checksum of the exact
// embedded source file. The retained format checks this pinned identifier at
// startup, while the complete canonical constants remain the transcript
// binding (so this checksum is never the sole Fiat--Shamir binding).
func EmbeddedParamsFileDigest(profile EmbeddedProfileID) (string, error) {
	raw, err := embeddedParamsJSON(profile)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

// CanonicalParamsBytes returns an injective binary encoding of every Params
// field consumed by the PRF permutation and input-trace relation. It is public
// statement material, not a digest of that material.
func CanonicalParamsBytes(params *Params) ([]byte, error) {
	if err := params.Validate(); err != nil {
		return nil, fmt.Errorf("canonical PRF params: %w", err)
	}
	out := make([]byte, 0, 16+8*(16+2*params.T()*params.T()+params.RF*params.T()+params.RP))
	appendUint64 := func(value uint64) {
		var encoded [8]byte
		binary.LittleEndian.PutUint64(encoded[:], value)
		out = append(out, encoded[:]...)
	}
	appendInt := func(value int) { appendUint64(uint64(value)) }
	appendVector := func(values []uint64) {
		appendInt(len(values))
		for _, value := range values {
			appendUint64(value)
		}
	}
	appendMatrix := func(values [][]uint64) {
		appendInt(len(values))
		for _, row := range values {
			appendVector(row)
		}
	}

	appendUint64(uint64(len(canonicalParamsDomain)))
	out = append(out, []byte(canonicalParamsDomain)...)
	appendUint64(params.Q)
	appendUint64(params.D)
	appendInt(params.LenKey)
	appendInt(params.LenNonce)
	appendInt(params.LenTag)
	appendInt(params.RF)
	appendInt(params.RP)
	appendUint64(math.Float64bits(params.SecPermBits))
	appendUint64(math.Float64bits(params.SecTruncBound))
	appendMatrix(params.ME)
	appendMatrix(params.MI)
	appendMatrix(params.CExt)
	appendVector(params.CInt)
	return out, nil
}

// LoadEmbeddedParams loads one of the two fixed PRF parameter sets
// from bytes embedded at build time and returns its complete canonical form.
func LoadEmbeddedParams(profile EmbeddedProfileID) (*Params, []byte, error) {
	raw, err := embeddedParamsJSON(profile)
	if err != nil {
		return nil, nil, err
	}
	params, err := loadParams(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("load embedded PRF profile %q: %w", profile, err)
	}
	wantTag, ok := EmbeddedProfileTagElements(profile)
	if !ok || params.LenTag != wantTag {
		return nil, nil, fmt.Errorf("embedded PRF profile %q has tag width %d, want %d", profile, params.LenTag, wantTag)
	}
	canonical, err := CanonicalParamsBytes(params)
	if err != nil {
		return nil, nil, err
	}
	return params, canonical, nil
}

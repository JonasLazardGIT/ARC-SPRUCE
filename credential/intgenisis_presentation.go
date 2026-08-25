package credential

import (
	"bytes"
	"fmt"

	"arc-spruce.invalid/artifact/internal/artifactio"
)

const (
	IntGenISISPresentationMaxProofBytes = 16 << 20
	intGenISISCanonicalFqBitWidth       = 20
)

var intGenISISPresentationMagic = [8]byte{'S', 'P', 'R', 'T', 'A', 'G', 'P', 'F'}

// IntGenISISPresentationMaximumBytes returns the deterministic envelope
// maximum used to audit retained-profile maxima. It shares the live codec's
// presentation magic and Fq packing widths without constructing an encoding.
func IntGenISISPresentationMaximumBytes(canonicalProofBytes int, prfProfile string) (int, error) {
	if canonicalProofBytes < len(intGenISISCanonicalShowingProofHeader) || canonicalProofBytes > IntGenISISPresentationMaxProofBytes {
		return 0, fmt.Errorf(
			"presentation canonical proof maximum=%d outside [%d,%d]",
			canonicalProofBytes, len(intGenISISCanonicalShowingProofHeader), IntGenISISPresentationMaxProofBytes,
		)
	}
	tagLen, ok := IntGenISISPRFProfileTagElements(prfProfile)
	if !ok {
		return 0, fmt.Errorf("unsupported presentation PRF profile %q", prfProfile)
	}
	return len(intGenISISPresentationMagic) + packedFq20Len(tagLen) + canonicalProofBytes, nil
}

// Keep this tiny header check byte-for-byte aligned with PIOP's canonical
// proof codec without importing PIOP back into credential (which would create
// a package cycle): semantic showing-proof magic "SPRPROOFSH".
var intGenISISCanonicalShowingProofHeader = [10]byte{'S', 'P', 'R', 'P', 'R', 'O', 'O', 'F', 'S', 'H'}

// IntGenISISPresentationCodecParameters are the trusted parameters for the
// binary presentation envelope. Profile/public/key values are omitted from the
// wire because the canonical PIOP proof binds them directly.
type IntGenISISPresentationCodecParameters struct {
	Public      PublicParams
	VerifierKey IntGenISISVerifierKey
}

// IntGenISISPresentation contains exactly the independently necessary
// presentation messages. CanonicalProof is intentionally opaque here: PIOP
// imports credential, so callers must pass it to piop.UnmarshalCanonicalProof
// with the same trusted context before accepting a presentation.
type IntGenISISPresentation struct {
	Tag            []int64
	CanonicalProof []byte
}

// MarshalIntGenISISPresentation encodes the retained magic, the configured tag
// as canonical 20-bit Fq elements, then the canonical proof bytes verbatim.
func MarshalIntGenISISPresentation(pres IntGenISISPresentation, params IntGenISISPresentationCodecParameters) ([]byte, error) {
	_, profile, _, err := validateIntGenISISPresentationCodecParameters(params)
	if err != nil {
		return nil, err
	}
	tagLen, ok := IntGenISISPRFProfileTagElements(params.Public.PRFProfile)
	if !ok {
		return nil, fmt.Errorf("unsupported presentation PRF profile %q", params.Public.PRFProfile)
	}
	if len(pres.Tag) != tagLen {
		return nil, fmt.Errorf("presentation tag lanes=%d want %d", len(pres.Tag), tagLen)
	}
	if len(pres.CanonicalProof) > IntGenISISPresentationMaxProofBytes {
		return nil, fmt.Errorf("presentation canonical proof length=%d exceeds %d", len(pres.CanonicalProof), IntGenISISPresentationMaxProofBytes)
	}
	if err := validateCanonicalShowingProofHeader(pres.CanonicalProof); err != nil {
		return nil, err
	}
	packedTag, err := packCanonicalFq20(pres.Tag, profile.Q)
	if err != nil {
		return nil, fmt.Errorf("pack presentation tag: %w", err)
	}
	out := make([]byte, 0, len(intGenISISPresentationMagic)+len(packedTag)+len(pres.CanonicalProof))
	out = append(out, intGenISISPresentationMagic[:]...)
	out = append(out, packedTag...)
	out = append(out, pres.CanonicalProof...)
	return out, nil
}

// unmarshalIntGenISISPresentation performs strict envelope and tag decoding.
// The returned CanonicalProof must subsequently be decoded and validated by
// piop.UnmarshalCanonicalProof; this function never treats opaque proof bytes
// as verified merely because their envelope is canonical.
func unmarshalIntGenISISPresentation(data []byte, params IntGenISISPresentationCodecParameters) (IntGenISISPresentation, error) {
	var zero IntGenISISPresentation
	_, profile, _, err := validateIntGenISISPresentationCodecParameters(params)
	if err != nil {
		return zero, err
	}
	tagLen, ok := IntGenISISPRFProfileTagElements(params.Public.PRFProfile)
	if !ok {
		return zero, fmt.Errorf("unsupported presentation PRF profile %q", params.Public.PRFProfile)
	}
	packedTagLen := packedFq20Len(tagLen)
	minLen := len(intGenISISPresentationMagic) + packedTagLen + len(intGenISISCanonicalShowingProofHeader)
	maxLen := len(intGenISISPresentationMagic) + packedTagLen + IntGenISISPresentationMaxProofBytes
	if len(data) < minLen || len(data) > maxLen {
		return zero, fmt.Errorf("presentation length=%d outside [%d,%d]", len(data), minLen, maxLen)
	}
	if !bytes.Equal(data[:len(intGenISISPresentationMagic)], intGenISISPresentationMagic[:]) {
		return zero, fmt.Errorf("invalid IntGenISIS presentation magic")
	}
	off := len(intGenISISPresentationMagic)
	tag, err := unpackCanonicalFq20(data[off:off+packedTagLen], tagLen, profile.Q)
	if err != nil {
		return zero, fmt.Errorf("decode presentation tag: %w", err)
	}
	off += packedTagLen
	proof := append([]byte(nil), data[off:]...)
	if err := validateCanonicalShowingProofHeader(proof); err != nil {
		return zero, err
	}
	return IntGenISISPresentation{Tag: tag, CanonicalProof: proof}, nil
}

// SaveIntGenISISPresentation writes a public binary presentation atomically.
func SaveIntGenISISPresentation(path string, pres IntGenISISPresentation, params IntGenISISPresentationCodecParameters) error {
	data, err := MarshalIntGenISISPresentation(pres, params)
	if err != nil {
		return err
	}
	if err := createCredentialFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write IntGenISIS presentation: %w", err)
	}
	return nil
}

// LoadIntGenISISPresentation bounds allocation before strict envelope
// decoding. Proof-level truncation/trailing/canonical checks are performed by
// the mandatory PIOP canonical-proof decoder called by the verifier.
func LoadIntGenISISPresentation(path string, params IntGenISISPresentationCodecParameters) (IntGenISISPresentation, error) {
	var zero IntGenISISPresentation
	_, _, _, err := validateIntGenISISPresentationCodecParameters(params)
	if err != nil {
		return zero, err
	}
	tagLen, ok := IntGenISISPRFProfileTagElements(params.Public.PRFProfile)
	if !ok {
		return zero, fmt.Errorf("unsupported presentation PRF profile %q", params.Public.PRFProfile)
	}
	maxLen := int64(len(intGenISISPresentationMagic) + packedFq20Len(tagLen) + IntGenISISPresentationMaxProofBytes)
	data, err := artifactio.ReadRegularFile(path, maxLen)
	if err != nil {
		return zero, fmt.Errorf("read IntGenISIS presentation: %w", err)
	}
	pres, err := unmarshalIntGenISISPresentation(data, params)
	if err != nil {
		return zero, fmt.Errorf("decode IntGenISIS presentation %s: %w", path, err)
	}
	return pres, nil
}

func validateIntGenISISPresentationCodecParameters(params IntGenISISPresentationCodecParameters) (Profile, IntGenISISProfile, int, error) {
	return validateIntGenISISPublicKeyContext(params.Public, params.VerifierKey)
}

func validateCanonicalShowingProofHeader(proof []byte) error {
	if len(proof) < len(intGenISISCanonicalShowingProofHeader) {
		return fmt.Errorf("presentation canonical proof is truncated before its schema/kind header")
	}
	if !bytes.Equal(proof[:len(intGenISISCanonicalShowingProofHeader)], intGenISISCanonicalShowingProofHeader[:]) {
		return fmt.Errorf("presentation requires a canonical SPRPROOFSH showing proof")
	}
	return nil
}

func packedFq20Len(count int) int {
	return (count*intGenISISCanonicalFqBitWidth + 7) / 8
}

func packCanonicalFq20(values []int64, modulus uint64) ([]byte, error) {
	if modulus < 2 || modulus > 1<<intGenISISCanonicalFqBitWidth {
		return nil, fmt.Errorf("modulus=%d does not fit canonical 20-bit profile", modulus)
	}
	out := make([]byte, packedFq20Len(len(values)))
	for i, signed := range values {
		if signed < 0 || uint64(signed) >= modulus {
			return nil, fmt.Errorf("fq value[%d]=%d is not canonical modulo %d", i, signed, modulus)
		}
		value := uint64(signed)
		start := i * intGenISISCanonicalFqBitWidth
		for bit := 0; bit < intGenISISCanonicalFqBitWidth; bit++ {
			if value&(uint64(1)<<bit) != 0 {
				pos := start + bit
				out[pos/8] |= byte(1 << (pos % 8))
			}
		}
	}
	return out, nil
}

func unpackCanonicalFq20(data []byte, count int, modulus uint64) ([]int64, error) {
	if count < 0 || len(data) != packedFq20Len(count) {
		return nil, fmt.Errorf("packed Fq length=%d want %d", len(data), packedFq20Len(count))
	}
	if modulus < 2 || modulus > 1<<intGenISISCanonicalFqBitWidth {
		return nil, fmt.Errorf("modulus=%d does not fit canonical 20-bit profile", modulus)
	}
	out := make([]int64, count)
	for i := range out {
		start := i * intGenISISCanonicalFqBitWidth
		var value uint64
		for bit := 0; bit < intGenISISCanonicalFqBitWidth; bit++ {
			pos := start + bit
			if data[pos/8]&(byte(1)<<(pos%8)) != 0 {
				value |= uint64(1) << bit
			}
		}
		if value >= modulus {
			return nil, fmt.Errorf("fq value[%d]=%d is not canonical modulo %d", i, value, modulus)
		}
		out[i] = int64(value)
	}
	usedBits := count * intGenISISCanonicalFqBitWidth
	for pos := usedBits; pos < len(data)*8; pos++ {
		if data[pos/8]&(byte(1)<<(pos%8)) != 0 {
			return nil, fmt.Errorf("packed Fq has nonzero spare bit %d", pos-usedBits)
		}
	}
	return out, nil
}

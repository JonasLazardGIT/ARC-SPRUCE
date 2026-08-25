package artifact

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
	sourcedata "arc-spruce.invalid/artifact/internal/source_data"
	"arc-spruce.invalid/artifact/internal/strictjson"
)

// SystemParams is the canonical, digest-bound identity of an NTRU parameter
// set used by persisted issuer artifacts.
type SystemParams struct {
	Schema         string `json:"schema"`
	ParamsDigest   string `json:"params_digest"`
	N              int    `json:"n"`
	Q              uint64 `json:"q"`
	Beta           uint64 `json:"beta"`
	ProfileID      string `json:"profile_id,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
}

type systemParamsDisk struct {
	Schema         string `json:"schema"`
	ParamsDigest   string `json:"params_digest"`
	N              int    `json:"n"`
	Q              uint64 `json:"q"`
	K              int    `json:"k"`
	Beta           uint64 `json:"beta"`
	Bound          uint64 `json:"bound"`
	ProfileID      string `json:"profile_id,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
}

// canonicalParamsDigest returns the SHA-256 identity of the security-relevant
// system parameters. The encoding is fixed-width and domain separated; it
// does not depend on JSON whitespace, field ordering, or path names.
func canonicalParamsDigest(p SystemParams) (string, error) {
	if p.Schema != protocolid.NTRUParametersSchema {
		return "", fmt.Errorf("unsupported NTRU parameters schema %q; require %q", p.Schema, protocolid.NTRUParametersSchema)
	}
	if err := validateParamsValues(p); err != nil {
		return "", err
	}
	h := sha256.New()
	frame, err := protocolid.SemanticFrame(protocolid.SemanticNTRUParameters)
	if err != nil {
		return "", err
	}
	_, _ = h.Write(frame)
	var word [8]byte
	binary.BigEndian.PutUint64(word[:], uint64(p.N))
	_, _ = h.Write(word[:])
	binary.BigEndian.PutUint64(word[:], p.Q)
	_, _ = h.Write(word[:])
	binary.BigEndian.PutUint64(word[:], p.Beta)
	_, _ = h.Write(word[:])
	if p.ProfileID != "" {
		writeBoundString(h, p.ProfileID)
		writeBoundString(h, p.ManifestDigest)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeBoundString(h interface{ Write([]byte) (int, error) }, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write([]byte(value))
}

// NewSystemParams constructs a primitive parameter identity without a
// retained-profile binding.
func NewSystemParams(n int, q, beta uint64) (SystemParams, error) {
	p := SystemParams{
		Schema: protocolid.NTRUParametersSchema,
		N:      n, Q: q, Beta: beta,
	}
	digest, err := canonicalParamsDigest(p)
	if err != nil {
		return SystemParams{}, err
	}
	p.ParamsDigest = digest
	return p, nil
}

// NewProfileBoundSystemParams constructs issuer setup parameters whose digest
// also binds the retained profile manifest. The primitive-only constructor
// remains available for isolated NTRU tests, but workflow artifacts require
// this profile-bound form.
func NewProfileBoundSystemParams(n int, q, beta uint64, profileID, manifestDigest string) (SystemParams, error) {
	p := SystemParams{
		Schema: protocolid.NTRUParametersSchema,
		N:      n, Q: q, Beta: beta,
		ProfileID: profileID, ManifestDigest: manifestDigest,
	}
	digest, err := canonicalParamsDigest(p)
	if err != nil {
		return SystemParams{}, err
	}
	p.ParamsDigest = digest
	return p, nil
}

// ValidateProfileBinding rejects unbound or mismatched issuer setup parameters
// at every credential workflow boundary.
func ValidateProfileBinding(p SystemParams, profileID, manifestDigest string) error {
	if err := ValidateParams(p); err != nil {
		return err
	}
	if p.ProfileID != profileID || p.ManifestDigest != manifestDigest {
		return fmt.Errorf("NTRU parameter profile binding=(%q,%q) want (%q,%q)", p.ProfileID, p.ManifestDigest, profileID, manifestDigest)
	}
	return nil
}

// ValidateParams requires an already-bound retained parameter object.
func ValidateParams(p SystemParams) error {
	if p.Schema != protocolid.NTRUParametersSchema {
		return fmt.Errorf("unsupported NTRU parameters schema %q; require %q", p.Schema, protocolid.NTRUParametersSchema)
	}
	if p.ParamsDigest == "" {
		return fmt.Errorf("missing NTRU params digest")
	}
	digest, err := canonicalParamsDigest(p)
	if err != nil {
		return err
	}
	if digest != p.ParamsDigest {
		return fmt.Errorf("NTRU params digest mismatch")
	}
	return nil
}

func validateParamsValues(p SystemParams) error {
	if p.N <= 0 || p.Q <= 2 {
		return fmt.Errorf("invalid N/Q for params: N=%d Q=%d", p.N, p.Q)
	}
	if p.Q&1 == 0 {
		return fmt.Errorf("unsupported even Q=%d (expected odd modulus)", p.Q)
	}
	if p.Beta == 0 {
		return fmt.Errorf("invalid zero beta for params")
	}
	if p.N != 1024 {
		return fmt.Errorf("unsupported NTRU ring degree %d; require 1024", p.N)
	}
	if (p.ProfileID == "") != (p.ManifestDigest == "") {
		return fmt.Errorf("NTRU profile ID and manifest digest must be present together")
	}
	if p.ManifestDigest != "" {
		decoded, err := hex.DecodeString(p.ManifestDigest)
		if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != p.ManifestDigest {
			return fmt.Errorf("invalid NTRU manifest digest")
		}
	}
	return nil
}

func marshalParams(p SystemParams) ([]byte, error) {
	if err := ValidateParams(p); err != nil {
		return nil, err
	}
	payload := systemParamsDisk{
		Schema:       p.Schema,
		ParamsDigest: p.ParamsDigest,
		N:            p.N,
		Q:            p.Q,
		K:            bits.Len64(p.Q - 1),
		Beta:         p.Beta,
		Bound:        p.Beta,
		ProfileID:    p.ProfileID, ManifestDigest: p.ManifestDigest,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// LoadParams strictly decodes and validates a parameter artifact from path.
func LoadParams(path string) (SystemParams, error) {
	data, err := artifactio.ReadRegularFile(path, 4<<20)
	if err != nil {
		return SystemParams{}, err
	}
	return decodeParams(data, path)
}

// LoadDefaultParams decodes the embedded, reviewed runtime parameter source.
// It is independent of the caller's working directory.
func LoadDefaultParams() (SystemParams, error) {
	return decodeParams(sourcedata.ParametersJSON(), "embedded Parameters.json")
}

func decodeParams(data []byte, source string) (SystemParams, error) {
	var disk systemParamsDisk
	if err := strictjson.Decode(data, &disk); err != nil {
		return SystemParams{}, fmt.Errorf("decode NTRU params %s: %w", source, err)
	}
	p := SystemParams{
		Schema:       disk.Schema,
		ParamsDigest: disk.ParamsDigest,
		N:            disk.N,
		Q:            disk.Q,
		Beta:         disk.Beta,
		ProfileID:    disk.ProfileID, ManifestDigest: disk.ManifestDigest,
	}
	if err := ValidateParams(p); err != nil {
		return SystemParams{}, fmt.Errorf("invalid NTRU params %s: %w", source, err)
	}
	if disk.K != bits.Len64(p.Q-1) {
		return SystemParams{}, fmt.Errorf("invalid NTRU params %s: k=%d want %d", source, disk.K, bits.Len64(p.Q-1))
	}
	if disk.Bound != p.Beta {
		return SystemParams{}, fmt.Errorf("invalid NTRU params %s: bound=%d want beta=%d", source, disk.Bound, p.Beta)
	}
	return p, nil
}

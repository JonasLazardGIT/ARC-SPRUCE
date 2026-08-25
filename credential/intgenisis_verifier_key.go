package credential

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

// IntGenISISVerifierKey is the retained verifier-key artifact. Its ProfileID
// and ManifestDigest identify exactly one retained profile.
type IntGenISISVerifierKey struct {
	Schema             string    `json:"schema"`
	ProfileID          ProfileID `json:"profile_id"`
	PrimitiveProfileID string    `json:"primitive_profile_id"`
	ManifestDigest     string    `json:"manifest_digest"`
	RelationID         string    `json:"relation_id"`
	LayoutID           string    `json:"layout_id"`
	RingDegree         int       `json:"ring_degree"`
	PublicParamsDigest string    `json:"public_params_digest"`
	NTRUPublic         [][]int64 `json:"ntru_public"`
	SignatureBound     int64     `json:"signature_bound"`
}

// MarshalIntGenISISVerifierKey validates and serializes a verifier key without
// publishing it, allowing a workflow to commit related outputs together.
func MarshalIntGenISISVerifierKey(key IntGenISISVerifierKey) ([]byte, error) {
	if err := key.validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(key, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal IntGenISIS verifier key: %w", err)
	}
	return append(data, '\n'), nil
}

func LoadIntGenISISVerifierKey(path string) (IntGenISISVerifierKey, error) {
	var key IntGenISISVerifierKey
	data, err := artifactio.ReadRegularFile(path, 4<<20)
	if err != nil {
		return key, fmt.Errorf("read IntGenISIS verifier key: %w", err)
	}
	if err := decodeStrictArtifactJSON(data, &key, "IntGenISIS verifier-key", protocolid.VerifierKeySchema); err != nil {
		return key, fmt.Errorf("decode IntGenISIS verifier key: %w", err)
	}
	if err := key.validate(); err != nil {
		return key, fmt.Errorf("validate IntGenISIS verifier key %s: %w", path, err)
	}
	return key, nil
}

func (key IntGenISISVerifierKey) validate() error {
	if key.Schema != protocolid.VerifierKeySchema {
		return artifactSchemaError("IntGenISIS verifier-key", key.Schema, protocolid.VerifierKeySchema)
	}
	profile, ok := LookupProfile(key.ProfileID)
	if !ok {
		return fmt.Errorf("unknown profile %q", key.ProfileID)
	}
	primitive, ok := LookupIntGenISISProfile(key.PrimitiveProfileID)
	if !ok || key.PrimitiveProfileID != profile.PrimitiveProfileID {
		return fmt.Errorf("verifier-key primitive profile mismatch")
	}
	if key.RingDegree != primitive.N {
		return fmt.Errorf("ring_degree=%d want %d", key.RingDegree, primitive.N)
	}
	if err := validateDigestHex("verifier-key public params digest", key.PublicParamsDigest); err != nil {
		return err
	}
	if err := validateDigestHex("verifier-key manifest digest", key.ManifestDigest); err != nil {
		return err
	}
	manifestDigest, err := ProfileManifestDigest(profile)
	if err != nil {
		return fmt.Errorf("digest verifier-key profile manifest: %w", err)
	}
	if key.ManifestDigest != manifestDigest || key.RelationID != profile.RelationID || key.LayoutID != profile.LayoutID {
		return fmt.Errorf("verifier-key profile manifest mismatch")
	}
	if len(key.NTRUPublic) != 1 || len(key.NTRUPublic[0]) != primitive.N {
		return fmt.Errorf("ntru_public dimensions=%dx? want 1x%d", len(key.NTRUPublic), primitive.N)
	}
	if err := validateIntGenISISCenteredRows("ntru_public", key.NTRUPublic); err != nil {
		return err
	}
	if key.SignatureBound <= 0 {
		return fmt.Errorf("signature_bound=%d must be positive", key.SignatureBound)
	}
	if uint64(key.SignatureBound) != profile.NTRUBeta {
		return fmt.Errorf("signature_bound=%d want profile NTRU beta=%d", key.SignatureBound, profile.NTRUBeta)
	}
	return nil
}

// ValidateAgainst binds a verifier key to one exact public-parameter artifact.
func (key IntGenISISVerifierKey) ValidateAgainst(public PublicParams) error {
	if err := key.validate(); err != nil {
		return err
	}
	if err := (&public).validate(); err != nil {
		return err
	}
	digest, err := PublicParamsDigest(public)
	if err != nil {
		return err
	}
	if key.PublicParamsDigest != digest {
		return fmt.Errorf("verifier-key public params digest mismatch")
	}
	if key.ProfileID != public.ProfileID ||
		key.PrimitiveProfileID != public.PrimitiveProfileID || key.ManifestDigest != public.ManifestDigest ||
		key.RelationID != public.RelationID || key.LayoutID != public.LayoutID || key.RingDegree != public.RingDegree {
		return fmt.Errorf("verifier-key and public parameter bindings differ")
	}
	return nil
}

func (key IntGenISISVerifierKey) digest() (string, error) {
	if err := key.validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(key)
	if err != nil {
		return "", err
	}
	frame, err := protocolid.SemanticFrame(protocolid.SemanticVerifierKey)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write(frame)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(data)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil)), nil
}

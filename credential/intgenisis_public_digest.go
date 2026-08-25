package credential

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"arc-spruce.invalid/artifact/commitment"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

// canonicalPublicParameters contains every semantic public parameter and no
// operational routing data. In particular, relocating the hash-matrix file
// cannot alter a verifier-key, state, presentation, or transcript binding.
type canonicalPublicParameters struct {
	Schema               string                        `json:"schema"`
	ProfileID            ProfileID                     `json:"profile_id"`
	PrimitiveProfileID   string                        `json:"primitive_profile_id"`
	PRFProfile           string                        `json:"prf_profile"`
	TranscriptMode       string                        `json:"transcript_mode"`
	ManifestDigest       string                        `json:"manifest_digest"`
	RelationID           string                        `json:"relation_id"`
	LayoutID             string                        `json:"layout_id"`
	RateLimitPolicy      RateLimitPolicy               `json:"rate_limit_policy"`
	Modulus              uint64                        `json:"modulus"`
	HashRelation         string                        `json:"hash_relation"`
	CM                   commitment.CoeffMatrix        `json:"message_commitment_matrix"`
	AS                   commitment.CoeffMatrix        `json:"secret_commitment_matrix"`
	HashMatrixDigest     string                        `json:"hash_matrix_digest"`
	BoundB               int64                         `json:"primitive_bound"`
	CommitmentBound      int64                         `json:"commitment_bound"`
	EllM                 int                           `json:"message_rows"`
	KS                   int                           `json:"secret_rows"`
	NC                   int                           `json:"commitment_rows"`
	EllMuSig             int                           `json:"signature_message_rows"`
	EllX0                int                           `json:"hash_preimage_x0_rows"`
	EllX1                int                           `json:"hash_preimage_x1_rows"`
	HashInputBound       int64                         `json:"hash_input_bound"`
	SignaturePreimageLen int                           `json:"signature_preimage_length"`
	MLWEHidingBits       float64                       `json:"mlwe_hiding_bits"`
	MSISBindingBits      float64                       `json:"msis_binding_bits"`
	CommitmentSecurity   *IntGenISISCommitmentSecurity `json:"commitment_security"`
	X0Len                int                           `json:"hash_preimage_x0_length"`
	TargetDim            int                           `json:"target_dimension"`
	RingDegree           int                           `json:"ring_degree"`
}

func canonicalPublicParamsBytes(public PublicParams) ([]byte, error) {
	if err := (&public).validate(); err != nil {
		return nil, err
	}
	payload := canonicalPublicParameters{
		Schema:    public.Schema,
		ProfileID: public.ProfileID, PrimitiveProfileID: public.PrimitiveProfileID,
		PRFProfile: public.PRFProfile, TranscriptMode: public.TranscriptMode,
		ManifestDigest: public.ManifestDigest, RelationID: public.RelationID,
		LayoutID: public.LayoutID, RateLimitPolicy: public.RateLimitPolicy,
		Modulus: public.Modulus, HashRelation: public.HashRelation,
		CM: public.CM, AS: public.AS, HashMatrixDigest: public.HashMatrixDigest, BoundB: public.BoundB,
		CommitmentBound: public.CommitmentBound, EllM: public.EllM,
		KS: public.KS, NC: public.NC, EllMuSig: public.EllMuSig,
		EllX0: public.EllX0, EllX1: public.EllX1,
		HashInputBound:       public.HashInputBound,
		SignaturePreimageLen: public.SignaturePreimageLen,
		MLWEHidingBits:       public.MLWEHidingBits, MSISBindingBits: public.MSISBindingBits,
		CommitmentSecurity: public.CommitmentSecurity,
		X0Len:              public.X0Len, TargetDim: public.TargetDim, RingDegree: public.RingDegree,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical public parameters: %w", err)
	}
	return data, nil
}

// PublicParamsDigest is the canonical semantic public-parameter binding used
// by state, presentation, verifier-key, and rate-limit bindings. File paths and
// other operational routing metadata are deliberately excluded.
func PublicParamsDigest(public PublicParams) (string, error) {
	data, err := canonicalPublicParamsBytes(public)
	if err != nil {
		return "", err
	}
	frame, err := protocolid.SemanticFrame(protocolid.SemanticPublicParameters)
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

func validateDigestHex(name, value string) error {
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != value {
		return fmt.Errorf("%s must be canonical lowercase 32-byte hex", name)
	}
	return nil
}

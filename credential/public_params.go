package credential

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"

	"arc-spruce.invalid/artifact/commitment"
	"arc-spruce.invalid/artifact/internal/artifactio"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// PublicParams captures the stable credential-side public parameters used by
// issuance and showing.
type PublicParams struct {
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
	BPath                string                        `json:"hash_matrix_path"`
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

func (pp *PublicParams) validate() error {
	if pp == nil {
		return fmt.Errorf("nil public parameters")
	}
	if pp.Schema != protocolid.PublicParametersSchema {
		return artifactSchemaError("public-parameters", pp.Schema, protocolid.PublicParametersSchema)
	}
	if err := pp.RateLimitPolicy.validate(); err != nil {
		return err
	}
	if err := ValidateHashRelation(pp.HashRelation); err != nil {
		return err
	}
	if pp.BPath == "" {
		return fmt.Errorf("missing BPath")
	}
	if err := validateDigestHex("hash_matrix_digest", pp.HashMatrixDigest); err != nil {
		return err
	}
	if pp.BoundB <= 0 {
		return fmt.Errorf("invalid BoundB=%d", pp.BoundB)
	}
	if err := validateCoeffMatrixModulus("C_M", pp.CM, pp.Modulus); err != nil {
		return err
	}
	if err := validateCoeffMatrixModulus("A_s", pp.AS, pp.Modulus); err != nil {
		return err
	}
	if err := pp.validateProfileBinding(); err != nil {
		return err
	}
	return pp.validateIntGenISIS()
}

func (pp *PublicParams) BindProfile(profile Profile) error {
	if err := ValidateProfile(profile); err != nil {
		return fmt.Errorf("invalid profile %q: %w", profile.ID, err)
	}
	manifestDigest, err := ProfileManifestDigest(profile)
	if err != nil {
		return fmt.Errorf("digest profile manifest %q: %w", profile.ID, err)
	}
	if pp.PrimitiveProfileID != "" && pp.PrimitiveProfileID != profile.PrimitiveProfileID {
		return fmt.Errorf("public parameter primitive profile %q does not match profile %q", pp.PrimitiveProfileID, profile.PrimitiveProfileID)
	}
	pp.Schema = protocolid.PublicParametersSchema
	pp.ProfileID = profile.ID
	pp.PrimitiveProfileID = profile.PrimitiveProfileID
	pp.PRFProfile = profile.PRFProfile
	pp.TranscriptMode = profile.Showing.TranscriptMode
	pp.ManifestDigest = manifestDigest
	pp.RelationID = profile.RelationID
	pp.LayoutID = profile.LayoutID
	pp.RateLimitPolicy = profile.RateLimitPolicy
	return pp.validateProfileBinding()
}

func (pp PublicParams) ValidateProfile(profile Profile) error {
	if err := ValidateProfile(profile); err != nil {
		return err
	}
	if pp.ProfileID != profile.ID {
		return fmt.Errorf("public parameter profile_id=%q does not match selected profile %q", pp.ProfileID, profile.ID)
	}
	if pp.PrimitiveProfileID != profile.PrimitiveProfileID {
		return fmt.Errorf("public parameter primitive profile does not match selected profile")
	}
	if pp.PRFProfile != profile.PRFProfile || pp.TranscriptMode != profile.Showing.TranscriptMode {
		return fmt.Errorf("public parameter PRF/transcript binding does not match selected profile")
	}
	if pp.RelationID != profile.RelationID || pp.LayoutID != profile.LayoutID || pp.RateLimitPolicy != profile.RateLimitPolicy {
		return fmt.Errorf("public parameter semantic policy does not match selected profile")
	}
	wantDigest, err := ProfileManifestDigest(profile)
	if err != nil {
		return fmt.Errorf("digest profile manifest %q: %w", profile.ID, err)
	}
	if pp.ManifestDigest != wantDigest {
		return fmt.Errorf("public parameter profile manifest digest=%q want=%q", pp.ManifestDigest, wantDigest)
	}
	return nil
}

// ProfileTranscriptBinding is the closed, typed profile material absorbed by
// issuance and showing transcripts. Returned byte slices are independently
// owned and can be passed to an immutable prepared statement.
type ProfileTranscriptBinding struct {
	ProfileID          ProfileID
	PrimitiveProfileID string
	PRFProfile         string
	TranscriptMode     string
	TranscriptSuite    string
	ManifestDigest     string
	RelationID         string
	LayoutID           string
	FieldProfileID     string
	FieldProfileDigest string
	FieldProfile       []byte
	PRFParameters      []byte
	ProfileManifest    []byte
	RateLimitPolicy    RateLimitPolicy
}

// TranscriptBinding resolves and validates all fixed profile material without
// accepting caller-defined transcript fields.
func (pp PublicParams) TranscriptBinding() (ProfileTranscriptBinding, error) {
	var zero ProfileTranscriptBinding
	if err := pp.validateProfileBinding(); err != nil {
		return zero, err
	}
	_, transcriptSuite, err := ResolveIntGenISISTranscript(pp.TranscriptMode)
	if err != nil {
		return zero, err
	}
	profile, ok := LookupProfile(pp.ProfileID)
	if !ok {
		return zero, fmt.Errorf("public parameters do not resolve to a retained profile")
	}
	manifestDigest, err := ProfileManifestDigest(profile)
	if err != nil {
		return zero, fmt.Errorf("digest bound profile manifest: %w", err)
	}
	if manifestDigest != pp.ManifestDigest {
		return zero, fmt.Errorf("public parameters do not resolve to their exact profile manifest")
	}
	field, ok := kf.LookupSmallWoodFieldProfile(pp.Modulus, profile.Showing.Theta)
	if !ok || field.ID != profile.FieldProfileID {
		return zero, fmt.Errorf("public parameters do not resolve to their fixed field profile")
	}
	prfProfile := prf.EmbeddedProfileID(profile.PRFProfile)
	params, canonicalPRF, err := prf.LoadEmbeddedParams(prfProfile)
	if err != nil {
		return zero, fmt.Errorf("load bound PRF profile: %w", err)
	}
	embeddedDigest, err := prf.EmbeddedParamsFileDigest(prfProfile)
	if err != nil {
		return zero, fmt.Errorf("digest embedded PRF source: %w", err)
	}
	if embeddedDigest != profile.PRFParamsDigest {
		return zero, fmt.Errorf("embedded PRF source does not match its pinned profile digest")
	}
	wantTag, ok := IntGenISISPRFProfileTagElements(profile.PRFProfile)
	if !ok || params.Q != pp.Modulus || params.LenTag != wantTag {
		return zero, fmt.Errorf("PRF parameters do not match their profile/public field binding")
	}
	canonicalManifest, err := profileManifestCanonicalBytes(profile)
	if err != nil {
		return zero, fmt.Errorf("canonicalize bound profile manifest: %w", err)
	}
	return ProfileTranscriptBinding{
		ProfileID:          pp.ProfileID,
		PrimitiveProfileID: pp.PrimitiveProfileID, PRFProfile: pp.PRFProfile,
		TranscriptMode: pp.TranscriptMode, TranscriptSuite: transcriptSuite,
		ManifestDigest: pp.ManifestDigest, RelationID: pp.RelationID, LayoutID: pp.LayoutID,
		FieldProfileID: field.ID, FieldProfileDigest: profile.FieldProfileDigest,
		FieldProfile:    append([]byte(nil), field.CanonicalBytes()...),
		PRFParameters:   append([]byte(nil), canonicalPRF...),
		ProfileManifest: append([]byte(nil), canonicalManifest...),
		RateLimitPolicy: pp.RateLimitPolicy,
	}, nil
}

func (pp *PublicParams) validateProfileBinding() error {
	if pp.ProfileID == "" || pp.PrimitiveProfileID == "" || pp.PRFProfile == "" || pp.TranscriptMode == "" || pp.ManifestDigest == "" || pp.RelationID == "" || pp.LayoutID == "" {
		return fmt.Errorf("incomplete IntGenISIS profile binding")
	}
	profile, ok := LookupProfile(pp.ProfileID)
	if !ok {
		return fmt.Errorf("unknown bound IntGenISIS profile %q", pp.ProfileID)
	}
	return pp.ValidateProfile(profile)
}

func (pp *PublicParams) validateIntGenISIS() error {
	primitive, ok := LookupIntGenISISProfile(pp.PrimitiveProfileID)
	if !ok || pp.PrimitiveProfileID == "" {
		return fmt.Errorf("unsupported IntGenISIS primitive profile %q", pp.PrimitiveProfileID)
	}
	if pp.CommitmentBound <= 0 {
		return fmt.Errorf("invalid commitment bound B=%d", pp.CommitmentBound)
	}
	if pp.BoundB != primitive.B || pp.CommitmentBound != primitive.B {
		return fmt.Errorf("IntGenISIS bounds must match primitive profile B=%d, got BoundB=%d B=%d", primitive.B, pp.BoundB, pp.CommitmentBound)
	}
	if pp.Modulus != primitive.Q {
		return fmt.Errorf("q=%d want profile modulus %d", pp.Modulus, primitive.Q)
	}
	if pp.RingDegree != primitive.N {
		return fmt.Errorf("ring_degree=%d want %d", pp.RingDegree, primitive.N)
	}
	if pp.EllM != primitive.EllM || pp.KS != primitive.KS || pp.NC != primitive.NC {
		return fmt.Errorf("commitment dimensions ell_M/k_s/n_c=%d/%d/%d want %d/%d/%d", pp.EllM, pp.KS, pp.NC, primitive.EllM, primitive.KS, primitive.NC)
	}
	if pp.EllMuSig != primitive.EllMuSig || pp.EllX0 != primitive.EllX0 || pp.EllX1 != primitive.EllX1 {
		return fmt.Errorf("hash dimensions ell_mu_sig/ell_x0/ell_x1=%d/%d/%d want %d/%d/%d", pp.EllMuSig, pp.EllX0, pp.EllX1, primitive.EllMuSig, primitive.EllX0, primitive.EllX1)
	}
	if pp.HashInputBound != primitive.HashInputBound {
		return fmt.Errorf("hash_input_bound=%d want %d", pp.HashInputBound, primitive.HashInputBound)
	}
	if pp.SignaturePreimageLen != primitive.SignaturePreimageLen {
		return fmt.Errorf("signature_preimage_len=%d want %d", pp.SignaturePreimageLen, primitive.SignaturePreimageLen)
	}
	if pp.TargetDim != pp.NC {
		return fmt.Errorf("target_dim=%d must match n_c=%d", pp.TargetDim, pp.NC)
	}
	if pp.X0Len != pp.EllX0 {
		return fmt.Errorf("stored X0Len=%d must match ell_x0=%d", pp.X0Len, pp.EllX0)
	}
	if !closeSecurityFloat(pp.MLWEHidingBits, primitive.MLWEHidingBits) || !closeSecurityFloat(pp.MSISBindingBits, primitive.MSISBindingBits) || pp.CommitmentSecurity == nil || !equalIntGenISISCommitmentSecurity(*pp.CommitmentSecurity, primitive.CommitmentSecurity) {
		return fmt.Errorf("commitment security metadata does not match primitive profile %q", primitive.Name)
	}
	if err := validateCoeffMatrixDims("C_M", pp.CM, pp.NC, pp.EllM, pp.RingDegree); err != nil {
		return err
	}
	if err := validateCoeffMatrixDims("A_s", pp.AS, pp.NC, pp.KS, pp.RingDegree); err != nil {
		return err
	}
	return nil
}

func closeSecurityFloat(a, b float64) bool {
	const tolerance = 1e-9
	return math.Abs(a-b) <= tolerance
}

// equalIntGenISISCommitmentSecurity keeps exact checks for identities,
// assumptions, bounds, and models while allowing harmless decimal round-trip
// differences in estimator outputs stored in JSON fixtures.
func equalIntGenISISCommitmentSecurity(a, b IntGenISISCommitmentSecurity) bool {
	floatFieldsEqual := closeSecurityFloat(a.MLWEHidingBits, b.MLWEHidingBits) &&
		closeSecurityFloat(a.MSISBindingBits, b.MSISBindingBits) &&
		closeSecurityFloat(a.MSISBindingL2Bound, b.MSISBindingL2Bound) &&
		closeSecurityFloat(a.BindingDiffSpaceBits, b.BindingDiffSpaceBits) &&
		closeSecurityFloat(a.StatisticalHidingSlackBits, b.StatisticalHidingSlackBits) &&
		closeSecurityFloat(a.StatisticalBindingSlackBits, b.StatisticalBindingSlackBits)
	a.MLWEHidingBits, b.MLWEHidingBits = 0, 0
	a.MSISBindingBits, b.MSISBindingBits = 0, 0
	a.MSISBindingL2Bound, b.MSISBindingL2Bound = 0, 0
	a.BindingDiffSpaceBits, b.BindingDiffSpaceBits = 0, 0
	a.StatisticalHidingSlackBits, b.StatisticalHidingSlackBits = 0, 0
	a.StatisticalBindingSlackBits, b.StatisticalBindingSlackBits = 0, 0
	return floatFieldsEqual && reflect.DeepEqual(a, b)
}

func validateCoeffMatrixDims(name string, mat commitment.CoeffMatrix, rows, cols, degree int) error {
	if len(mat) != rows {
		return fmt.Errorf("%s rows=%d want %d", name, len(mat), rows)
	}
	for i := range mat {
		if len(mat[i]) != cols {
			return fmt.Errorf("%s row %d cols=%d want %d", name, i, len(mat[i]), cols)
		}
		for j := range mat[i] {
			if len(mat[i][j]) != degree {
				return fmt.Errorf("%s[%d][%d] coefficient length=%d want ring_degree=%d", name, i, j, len(mat[i][j]), degree)
			}
		}
	}
	return nil
}

func validateCoeffMatrixModulus(name string, mat commitment.CoeffMatrix, q uint64) error {
	for i := range mat {
		for j := range mat[i] {
			for k, coeff := range mat[i][j] {
				if coeff >= q {
					return fmt.Errorf("%s[%d][%d][%d]=%d outside modulus q=%d", name, i, j, k, coeff, q)
				}
			}
		}
	}
	return nil
}

func LoadPublicParams(path string) (PublicParams, error) {
	var out PublicParams
	data, err := artifactio.ReadRegularFile(path, 64<<20)
	if err != nil {
		return out, fmt.Errorf("read public params: %w", err)
	}
	if err := decodeStrictArtifactJSON(data, &out, "public-parameters", protocolid.PublicParametersSchema); err != nil {
		return out, fmt.Errorf("decode public params: %w", err)
	}
	if err := (&out).validate(); err != nil {
		return out, fmt.Errorf("validate public params %s: %w", path, err)
	}
	return out, nil
}

// MarshalPublicParams validates params and returns the exact persisted JSON.
func MarshalPublicParams(params PublicParams) ([]byte, error) {
	if err := (&params).validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(params, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal public params: %w", err)
	}
	return append(data, '\n'), nil
}

func (pp PublicParams) ToIssuanceParams(ringQ *ring.Ring) (*Params, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if err := (&pp).validate(); err != nil {
		return nil, err
	}
	if pp.Modulus != ringQ.Modulus[0] {
		return nil, fmt.Errorf("public params q=%d incompatible with selected ring q=%d", pp.Modulus, ringQ.Modulus[0])
	}
	var err error
	var cm commitment.Matrix
	if len(pp.CM) > 0 {
		cm, err = commitment.MatrixFromCoeff(ringQ, pp.CM)
		if err != nil {
			return nil, fmt.Errorf("lift C_M to NTT: %w", err)
		}
	}
	var as commitment.Matrix
	if len(pp.AS) > 0 {
		as, err = commitment.MatrixFromCoeff(ringQ, pp.AS)
		if err != nil {
			return nil, fmt.Errorf("lift A_s to NTT: %w", err)
		}
	}
	return &Params{
		HashRelation:         pp.HashRelation,
		CM:                   cm,
		AS:                   as,
		BPath:                pp.BPath,
		Profile:              pp.PrimitiveProfileID,
		BoundB:               pp.BoundB,
		CommitmentBound:      pp.CommitmentBound,
		EllM:                 pp.EllM,
		KS:                   pp.KS,
		NC:                   pp.NC,
		EllMuSig:             pp.EllMuSig,
		EllX0:                pp.EllX0,
		EllX1:                pp.EllX1,
		HashInputBound:       pp.HashInputBound,
		SignaturePreimageLen: pp.SignaturePreimageLen,
		X0Len:                pp.X0Len,
		TargetDim:            pp.TargetDim,
		RingDegree:           pp.RingDegree,
		RingQ:                ringQ,
	}, nil
}

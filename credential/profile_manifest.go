package credential

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/prf"
)

type ClaimScope string

const (
	ClaimProofOnly ClaimScope = "proof_only"
)

type ROQueryCapScope string

const (
	ROQueryCapAggregateComposedGame ROQueryCapScope = "aggregate_composed_game"
)

type ProofVolumeScope string

const ProofVolumeHonestTranscripts ProofVolumeScope = "honest_transcripts"

type ThreatModel struct {
	ROM                        ROMModel         `json:"rom"`
	SecurityMode               SecurityMode     `json:"security_mode"`
	TargetWorkFactorBits       float64          `json:"target_work_factor_bits,omitempty"`
	TargetResidualBits         float64          `json:"target_residual_bits,omitempty"`
	AggregateROQueryCapLog2    float64          `json:"aggregate_ro_query_cap_log2,omitempty"`
	AggregateROQueryCapLog2Set bool             `json:"aggregate_ro_query_cap_log2_set,omitempty"`
	ROQueryCapScope            ROQueryCapScope  `json:"ro_query_cap_scope"`
	MaxProofsLog2              float64          `json:"max_proofs_log2"`
	MaxIssuanceProofsLog2      float64          `json:"max_issuance_proofs_log2"`
	MaxShowingProofsLog2       float64          `json:"max_showing_proofs_log2"`
	MaxTagsPerContextLog2      float64          `json:"max_tags_per_context_log2"`
	MaxUsersLog2               float64          `json:"max_users_log2,omitempty"`
	MaxContextsLog2            float64          `json:"max_contexts_log2,omitempty"`
	DomainSeparatedContexts    bool             `json:"domain_separated_contexts"`
	ProofVolumeScope           ProofVolumeScope `json:"proof_volume_scope"`
	AcceptedIssuance           int              `json:"accepted_issuance"`
	AcceptedShowing            int              `json:"accepted_showing"`
}

func ValidateProfile(profile Profile) error {
	if profile.ID == "" || profile.Target == "" {
		return fmt.Errorf("profile identity and security target are required")
	}
	if profile.Goal != GoalSize && profile.Goal != GoalBalanced && profile.Goal != GoalSpeed && profile.Goal != GoalHighGrinding {
		return fmt.Errorf("unsupported optimization goal %q", profile.Goal)
	}
	primitive, ok := LookupIntGenISISProfile(profile.PrimitiveProfileID)
	if !ok || primitive.N != 1024 || primitive.Q != IntGenISISSharedModulusQ {
		return fmt.Errorf("unsupported primitive profile %q", profile.PrimitiveProfileID)
	}
	policy, ok := lookupSecurityPolicy(profile.Target)
	if !ok || policy.Label != string(profile.Target) || profile.SecurityMode != string(policy.Mode) || profile.CoreBitsRequired != policy.CoreBitsRequired ||
		profile.CorrectnessLambdaBits != policy.CorrectnessLambdaBits {
		return fmt.Errorf("profile security policy mismatch")
	}
	if err := validateSecurityPolicy(policy); err != nil {
		return fmt.Errorf("invalid target security policy: %w", err)
	}
	if profile.RelationID != IntGenISISRelationID || profile.LayoutID != IntGenISISLayoutID {
		return fmt.Errorf("profile relation/layout identity mismatch")
	}
	if profile.ClaimScope != ClaimProofOnly || profile.CompleteSystemClaim {
		return fmt.Errorf("retained profiles must remain proof-only")
	}
	if err := profile.RateLimitPolicy.validate(); err != nil {
		return err
	}
	if err := profile.CodecPolicy.validate(); err != nil {
		return err
	}
	if err := validateThreatModel(profile.ThreatModel); err != nil {
		return fmt.Errorf("invalid threat model: %w", err)
	}
	if !threatTargetMatchesPolicy(profile.ThreatModel, policy) || profile.ThreatModel.SecurityMode != policy.Mode || profile.ThreatModel.ROM != policy.ROM {
		return fmt.Errorf("threat model does not match security policy")
	}
	if profile.TargetTheoremBits <= 0 || profile.MaxNLeaves != maxProfileInt(profile.Issuance.NLeaves, profile.Showing.NLeaves) {
		return fmt.Errorf("invalid theorem target or domain ceiling")
	}
	if profile.NTRUBeta != IntGenISISNTRUBeta {
		return fmt.Errorf("profile NTRU beta=%d want %d", profile.NTRUBeta, IntGenISISNTRUBeta)
	}
	if profile.SizeMaxima.IssuanceProofBytes <= 0 || profile.SizeMaxima.ShowingProofBytes <= 0 ||
		profile.SizeMaxima.PresentationBytes <= profile.SizeMaxima.ShowingProofBytes {
		return fmt.Errorf("invalid reviewed wire maxima")
	}
	if profile.PRFProfile == "" || profile.PRFParamsPath == "" || profile.PRFParamsDigest == "" {
		return fmt.Errorf("missing PRF binding")
	}
	wantPRFDigest, ok := intGenISISPRFProfileParamsDigest(profile.PRFProfile)
	if !ok || wantPRFDigest != profile.PRFParamsDigest {
		return fmt.Errorf("PRF source digest does not match profile")
	}
	tagElements, _ := IntGenISISPRFProfileTagElements(profile.PRFProfile)
	if tagElements != policy.MinPRFTagElements {
		return fmt.Errorf("PRF tag elements=%d want %d", tagElements, policy.MinPRFTagElements)
	}
	prfParams, _, err := prf.LoadEmbeddedParams(prf.EmbeddedProfileID(profile.PRFProfile))
	if err != nil {
		return fmt.Errorf("load retained PRF parameters: %w", err)
	}
	if prfParams.Q != uint64(IntGenISISSharedModulusQ) || prfParams.LenTag != tagElements {
		return fmt.Errorf("PRF parameters do not match the retained field/tag binding")
	}
	// This is a consistency check on the reviewed parameter metadata, not a
	// proof that Poseidon2 is a PRF. The output-space gate below remains a
	// separate exact condition used by the ARC correctness argument.
	if prfParams.SecPermBits < float64(profile.CorrectnessLambdaBits) {
		return fmt.Errorf("PRF permutation estimate %.3f is below correctness lambda=%d", prfParams.SecPermBits, profile.CorrectnessLambdaBits)
	}
	if !tagSpaceMeetsCorrectness(IntGenISISSharedModulusQ, tagElements, profile.CorrectnessLambdaBits) {
		return fmt.Errorf("PRF tag output space does not meet correctness lambda=%d", profile.CorrectnessLambdaBits)
	}
	if profile.Issuance.Theta != profile.Showing.Theta {
		return fmt.Errorf("issuance and showing field degrees differ")
	}
	field, ok := kf.LookupSmallWoodFieldProfile(IntGenISISSharedModulusQ, profile.Showing.Theta)
	if !ok || field.ID != profile.FieldProfileID {
		return fmt.Errorf("missing or mismatched field profile")
	}
	fieldDigest, err := field.DigestHex(32)
	if err != nil || fieldDigest != profile.FieldProfileDigest {
		return fmt.Errorf("field profile digest mismatch")
	}
	for phaseName, phase := range map[string]PhaseParameters{"issuance": profile.Issuance, "showing": profile.Showing} {
		if err := validateProfilePhase(profile, policy, phaseName, phase); err != nil {
			return err
		}
	}
	return nil
}

func validateProfilePhase(profile Profile, policy securityPolicy, phaseName string, phase PhaseParameters) error {
	if phase.ProfileID != profile.ID || phase.NCols != 32 || phase.LVCSNCols < 32 || phase.NLeaves <= 0 || phase.NLeaves > profile.MaxNLeaves ||
		phase.Eta <= 0 || phase.Theta <= 1 || phase.Rho != 1 || phase.Ell <= 0 || phase.EllPrime != 1 {
		return fmt.Errorf("%s geometry violates retained invariants", phaseName)
	}
	if phase.PRFProfile != profile.PRFProfile || phase.PRFParamsPath != profile.PRFParamsPath ||
		phase.TranscriptMode != IntGenISISTranscriptProtocol || phase.TranscriptOmissionMode != IntGenISISTranscriptOmissionMode ||
		!phase.FixedTranscriptSize || phase.TargetTheoremBits != profile.TargetTheoremBits || phase.SoundnessGate != IntGenISISSecurityGate ||
		phase.RelationID != profile.RelationID || phase.LayoutID != profile.LayoutID {
		return fmt.Errorf("%s semantic binding mismatch", phaseName)
	}
	if phaseName == "showing" {
		if phase.SigShortnessEncoding != IntGenISISShortnessEncoding5 {
			return fmt.Errorf("showing has unsupported signature shortness encoding %q", phase.SigShortnessEncoding)
		}
		if phase.ReplayProjection != IntGenISISReplayProjection {
			return fmt.Errorf("showing replay projection=%q want %q", phase.ReplayProjection, IntGenISISReplayProjection)
		}
	} else if phase.SigShortnessEncoding != "" || phase.ReplayProjection != "" {
		return fmt.Errorf("issuance must not carry showing shortness or replay metadata")
	}
	if phase.DECSCollisionBits != policy.MinDECSHashBits || phase.DECSHashBits != policy.MinDECSHashBits ||
		phase.DECSTapeBits != policy.MinDECSTapeBits || phase.FSCollisionBits != policy.MinFSCollisionBits ||
		phase.FSOutputBits != policy.MinFSOutputBits || phase.SaltBits != policy.MinSaltBits {
		return fmt.Errorf("%s security widths do not match target policy", phaseName)
	}
	for _, bits := range []int{phase.DECSCollisionBits, phase.DECSHashBits, phase.DECSTapeBits, phase.FSCollisionBits, phase.FSOutputBits, phase.SaltBits} {
		if bits <= 0 || bits%8 != 0 {
			return fmt.Errorf("%s carries invalid non-byte-aligned width %d", phaseName, bits)
		}
	}
	if policy.AggregateROQueryCapLog2Set {
		if !phase.AggregateROQueryCapLog2Set || phase.AggregateROQueryCapLog2 != policy.AggregateROQueryCapLog2 {
			return fmt.Errorf("%s aggregate query policy mismatch", phaseName)
		}
	} else if phase.AggregateROQueryCapLog2Set || phase.AggregateROQueryCapLog2 != 0 {
		return fmt.Errorf("%s work-factor policy carries bounded query budget", phaseName)
	}
	return nil
}

func validateThreatModel(model ThreatModel) error {
	if model.ROM != ROMModelCROM || model.ROQueryCapScope != ROQueryCapAggregateComposedGame ||
		model.MaxProofsLog2 < 0 || model.MaxIssuanceProofsLog2 < 0 || model.MaxShowingProofsLog2 < 0 ||
		model.MaxTagsPerContextLog2 < 0 || !model.DomainSeparatedContexts || model.ProofVolumeScope != ProofVolumeHonestTranscripts ||
		model.AcceptedIssuance != 1 || model.AcceptedShowing != 1 {
		return fmt.Errorf("unsupported proof-volume or ROM scope")
	}
	if math.Abs(log2SumCounts(model.MaxIssuanceProofsLog2, model.MaxShowingProofsLog2)-model.MaxProofsLog2) > 1e-9 {
		return fmt.Errorf("issuance/showing proof volumes do not compose to global volume")
	}
	switch model.SecurityMode {
	case SecurityModeQueryWorkFactor:
		if model.TargetWorkFactorBits <= 0 || model.TargetResidualBits != 0 || model.AggregateROQueryCapLog2Set {
			return fmt.Errorf("invalid work-factor threat target")
		}
	case SecurityModeResidualAtBudget:
		if model.TargetResidualBits <= 0 || model.TargetWorkFactorBits != 0 || !model.AggregateROQueryCapLog2Set || model.AggregateROQueryCapLog2 <= 0 {
			return fmt.Errorf("invalid residual-budget threat target")
		}
	default:
		return fmt.Errorf("unsupported security mode %q", model.SecurityMode)
	}
	return nil
}

func threatTargetMatchesPolicy(model ThreatModel, policy securityPolicy) bool {
	var target float64
	switch policy.Mode {
	case SecurityModeQueryWorkFactor:
		target = model.TargetWorkFactorBits
	case SecurityModeResidualAtBudget:
		target = model.TargetResidualBits
	}
	return math.Abs(target-policy.TargetBits) <= 1e-9 &&
		model.AggregateROQueryCapLog2Set == policy.AggregateROQueryCapLog2Set &&
		math.Abs(model.AggregateROQueryCapLog2-policy.AggregateROQueryCapLog2) <= 1e-9
}

func log2SumCounts(a, b float64) float64 {
	maximum := math.Max(a, b)
	return maximum + math.Log2(math.Exp2(a-maximum)+math.Exp2(b-maximum))
}

type canonicalProfileManifest struct {
	Schema                string           `json:"schema"`
	ID                    ProfileID        `json:"id"`
	Target                SecurityTarget   `json:"target"`
	Goal                  OptimizationGoal `json:"goal"`
	PrimitiveProfileID    string           `json:"primitive_profile_id"`
	SecurityMode          string           `json:"security_mode"`
	CoreBitsRequired      float64          `json:"core_bits_required"`
	CorrectnessLambdaBits int              `json:"correctness_lambda_bits"`
	ClaimScope            ClaimScope       `json:"claim_scope"`
	PRFProfile            string           `json:"prf_profile"`
	PRFParamsDigest       string           `json:"prf_params_digest"`
	PRFParams             []byte           `json:"prf_params"`
	FieldProfileID        string           `json:"field_profile_id"`
	FieldProfileDigest    string           `json:"field_profile_digest"`
	FieldProfile          []byte           `json:"field_profile"`
	TargetTheoremBits     float64          `json:"target_theorem_bits"`
	SoundnessGate         string           `json:"soundness_gate"`
	NTRUBeta              uint64           `json:"ntru_beta"`
	MaxNLeaves            int              `json:"max_nleaves"`
	Issuance              PhaseParameters  `json:"issuance"`
	Showing               PhaseParameters  `json:"showing"`
	ThreatModel           ThreatModel      `json:"threat_model"`
	RateLimitPolicy       RateLimitPolicy  `json:"rate_limit_policy"`
	CodecPolicy           CodecPolicy      `json:"codec_policy"`
	RelationID            string           `json:"relation_id"`
	LayoutID              string           `json:"layout_id"`
}

func profileManifestCanonicalBytes(profile Profile) ([]byte, error) {
	if err := ValidateProfile(profile); err != nil {
		return nil, fmt.Errorf("canonicalize profile %q: %w", profile.ID, err)
	}
	field, ok := kf.LookupSmallWoodFieldProfile(IntGenISISSharedModulusQ, profile.Showing.Theta)
	if !ok {
		return nil, fmt.Errorf("canonicalize profile %q: missing field profile theta=%d", profile.ID, profile.Showing.Theta)
	}
	_, canonicalPRF, err := prf.LoadEmbeddedParams(prf.EmbeddedProfileID(profile.PRFProfile))
	if err != nil {
		return nil, fmt.Errorf("load canonical PRF parameters for profile %q: %w", profile.ID, err)
	}
	issuance, showing := profile.Issuance, profile.Showing
	issuance.PRFParamsPath, showing.PRFParamsPath = "", ""
	manifest := canonicalProfileManifest{
		Schema: protocolid.ManifestSchema,
		ID:     profile.ID, Target: profile.Target, Goal: profile.Goal, PrimitiveProfileID: profile.PrimitiveProfileID,
		SecurityMode: profile.SecurityMode, CoreBitsRequired: profile.CoreBitsRequired,
		CorrectnessLambdaBits: profile.CorrectnessLambdaBits,
		ClaimScope:            profile.ClaimScope,
		PRFProfile:            profile.PRFProfile, PRFParamsDigest: profile.PRFParamsDigest, PRFParams: canonicalPRF,
		FieldProfileID: profile.FieldProfileID, FieldProfileDigest: profile.FieldProfileDigest, FieldProfile: field.CanonicalBytes(),
		TargetTheoremBits: profile.TargetTheoremBits, SoundnessGate: profile.SoundnessGate,
		NTRUBeta: profile.NTRUBeta, MaxNLeaves: profile.MaxNLeaves,
		Issuance: issuance, Showing: showing, ThreatModel: profile.ThreatModel,
		RateLimitPolicy: profile.RateLimitPolicy, CodecPolicy: profile.CodecPolicy,
		RelationID: profile.RelationID, LayoutID: profile.LayoutID,
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshal profile manifest %q: %w", profile.ID, err)
	}
	return encoded, nil
}

// ProfileManifestDigest returns the canonical manifest digest for validated
// caller data. Invalid profiles and unavailable bound material return errors.
func ProfileManifestDigest(profile Profile) (string, error) {
	canonical, err := profileManifestCanonicalBytes(profile)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func mustProfileManifestDigest(profile Profile) string {
	digest, err := ProfileManifestDigest(profile)
	if err != nil {
		panic(err)
	}
	return digest
}

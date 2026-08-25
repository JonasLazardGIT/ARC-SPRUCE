package credential

// ProfileID is the human-readable selector and persisted identity for a
// retained profile. The manifest digest completes its cryptographic identity.
type ProfileID string

// SecurityTarget identifies one of the five retained security policies.
type SecurityTarget string

// OptimizationGoal identifies the geometry objective within a security target.
type OptimizationGoal string

// SigShortnessEncoding identifies one closed, exact encoding of the NTRU
// signature interval. The digit radices and weights are protocol constants
// derived from this identity; they are never caller-supplied manifest data.
type SigShortnessEncoding string

const (
	GoalSize         OptimizationGoal = "size"
	GoalBalanced     OptimizationGoal = "balanced"
	GoalSpeed        OptimizationGoal = "speed"
	GoalHighGrinding OptimizationGoal = "high-grinding"
)

const (
	TargetBQ96Q32   SecurityTarget = "BQ96-32"
	TargetBQ96Q96   SecurityTarget = "BQ96-96"
	TargetWF128     SecurityTarget = "WF128"
	TargetBQ128Q64  SecurityTarget = "BQ128-64"
	TargetBQ128Q128 SecurityTarget = "BQ128-128"
)

const (
	// IntGenISISNTRUBeta is the exact coefficient bound used by signing,
	// verification, and the showing shortness relation for every profile.
	IntGenISISNTRUBeta uint64 = 6142

	IntGenISISShortnessEncoding5 SigShortnessEncoding = "intgenisis-shifted-guarded-mixed-radix-5"

	IntGenISISPRFProfileTag10      = "poseidon2-t20-tag10"
	IntGenISISPRFProfileTag13      = "poseidon2-t20-tag13"
	IntGenISISPRFParamsTag10       = "prf/prf_params_tag10.json"
	IntGenISISPRFParamsTag13       = "prf/prf_params_tag13.json"
	IntGenISISPRFParamsTag10Digest = "93c97ee27c14f468250c3d249d8c98733ed1dee3aceeaffdfdafce5b220b8e48"
	IntGenISISPRFParamsTag13Digest = "94462038554d296342ed088fcbbecd03165a8f1705fdf64346551a4eabe6b5dd"
)

func IntGenISISPRFProfileTagElements(profile string) (int, bool) {
	switch profile {
	case IntGenISISPRFProfileTag10:
		return 10, true
	case IntGenISISPRFProfileTag13:
		return 13, true
	default:
		return 0, false
	}
}

func intGenISISPRFProfileParamsDigest(profile string) (string, bool) {
	switch profile {
	case IntGenISISPRFProfileTag10:
		return IntGenISISPRFParamsTag10Digest, true
	case IntGenISISPRFProfileTag13:
		return IntGenISISPRFParamsTag13Digest, true
	default:
		return "", false
	}
}

// PhaseParameters is the phase-specific execution geometry bound by a
// Profile. Operational paths are excluded from canonical manifest bytes.
type PhaseParameters struct {
	ProfileID                  ProfileID            `json:"profile_id"`
	NCols                      int                  `json:"ncols"`
	LVCSNCols                  int                  `json:"lvcs_ncols"`
	NLeaves                    int                  `json:"nleaves"`
	Eta                        int                  `json:"eta"`
	Theta                      int                  `json:"theta"`
	Rho                        int                  `json:"rho"`
	Ell                        int                  `json:"ell"`
	EllPrime                   int                  `json:"ell_prime"`
	Kappa                      [4]int               `json:"kappa"`
	AggregateROQueryCapLog2    float64              `json:"aggregate_ro_query_cap_log2,omitempty"`
	AggregateROQueryCapLog2Set bool                 `json:"aggregate_ro_query_cap_log2_set,omitempty"`
	DECSCollisionBits          int                  `json:"decs_collision_bits"`
	DECSHashBits               int                  `json:"decs_hash_bits"`
	DECSTapeBits               int                  `json:"decs_tape_bits"`
	FSCollisionBits            int                  `json:"fs_collision_bits"`
	FSOutputBits               int                  `json:"fs_output_bits"`
	SaltBits                   int                  `json:"salt_bits"`
	PRFProfile                 string               `json:"prf_profile"`
	PRFParamsPath              string               `json:"prf_params_path,omitempty"`
	SigShortnessEncoding       SigShortnessEncoding `json:"sig_shortness_encoding,omitempty"`
	CompressedRows             int                  `json:"compressed_rows"`
	ReplayProjection           string               `json:"replay_projection,omitempty"`
	TranscriptMode             string               `json:"transcript_mode"`
	TranscriptOmissionMode     string               `json:"transcript_omission_mode"`
	FixedTranscriptSize        bool                 `json:"fixed_transcript_size"`
	TargetTheoremBits          float64              `json:"target_theorem_bits"`
	SoundnessGate              string               `json:"soundness_gate"`
	RelationID                 string               `json:"relation_id"`
	LayoutID                   string               `json:"layout_id"`
}

// ProfileSizeMaxima records the reviewed deterministic wire bounds for one
// profile. These values are reviewed catalog metadata; they are not transcript
// inputs and are independently reproduced by the test-only size projector.
type ProfileSizeMaxima struct {
	IssuanceProofBytes int `json:"issuance_proof_bytes"`
	ShowingProofBytes  int `json:"showing_proof_bytes"`
	PresentationBytes  int `json:"presentation_bytes"`
}

// Profile is one immutable retained manifest and its executable
// issuance/showing geometry.
type Profile struct {
	ID                    ProfileID         `json:"id"`
	Target                SecurityTarget    `json:"target"`
	Goal                  OptimizationGoal  `json:"goal"`
	ClaimScope            ClaimScope        `json:"claim_scope"`
	PrimitiveProfileID    string            `json:"primitive_profile_id"`
	SecurityMode          string            `json:"security_mode"`
	CoreBitsRequired      float64           `json:"core_bits_required"`
	CorrectnessLambdaBits int               `json:"correctness_lambda_bits"`
	CompleteSystemClaim   bool              `json:"complete_system_claim"`
	PRFProfile            string            `json:"prf_profile"`
	PRFParamsPath         string            `json:"prf_params_path"`
	PRFParamsDigest       string            `json:"prf_params_digest"`
	TargetTheoremBits     float64           `json:"target_theorem_bits"`
	SoundnessGate         string            `json:"soundness_gate"`
	NTRUBeta              uint64            `json:"ntru_beta"`
	MaxNLeaves            int               `json:"max_nleaves"`
	Issuance              PhaseParameters   `json:"issuance"`
	Showing               PhaseParameters   `json:"showing"`
	ThreatModel           ThreatModel       `json:"threat_model"`
	RateLimitPolicy       RateLimitPolicy   `json:"rate_limit_policy"`
	CodecPolicy           CodecPolicy       `json:"codec_policy"`
	RelationID            string            `json:"relation_id"`
	LayoutID              string            `json:"layout_id"`
	FieldProfileID        string            `json:"field_profile_id"`
	FieldProfileDigest    string            `json:"field_profile_digest"`
	SizeMaxima            ProfileSizeMaxima `json:"size_maxima"`
}

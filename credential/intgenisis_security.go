package credential

import "math"

const (
	intGenISISCommitmentEstimatorSource         = "https://github.com/malb/lattice-estimator.git"
	intGenISISCommitmentEstimatorDocumentation  = "docs/SECURITY.md"
	intGenISISCommitmentEstimatorName           = "malb/lattice-estimator"
	intGenISISCommitmentEstimatorCommit         = "3e48ef421ec256afddb3e7d2249a77eab6e9ba12"
	intGenISISCommitmentEstimatorMode           = "rough"
	intGenISISCommitmentEstimatorSageVersion    = "10.9"
	intGenISISCommitmentEstimatorPythonVersion  = "3.12.13"
	intGenISISCommitmentEstimatorScriptSHA256   = "cba767195fc640152b1b3ad9a061b458865d006a38a2c5cab3018f09cad33c4b"
	intGenISISCommitmentEstimatorSemanticDigest = "1604edc09a79e4697506a7edd62fcdfb05c5f1304fc284cd02e773b3dddf56ac"
	intGenISISCommitmentSecurityLambda          = 128
	// These identifiers name the exact finite-distribution games used by the
	// proof statement. They are assumptions, not estimator claims.
	IntGenISISCommitmentHidingAssumption  = "intgenisis-commitment-hiding"
	IntGenISISCommitmentBindingAssumption = "intgenisis-commitment-binding"
)

// IntGenISISCommitmentSecurity records the implementation-aligned security
// estimate for the Ajtai/MLWE commitment c = C_M*M + A_s*s + e.
type IntGenISISCommitmentSecurity struct {
	Source                       string  `json:"source,omitempty"`
	Documentation                string  `json:"documentation,omitempty"`
	Estimator                    string  `json:"estimator,omitempty"`
	EstimatorCommit              string  `json:"estimator_commit,omitempty"`
	Mode                         string  `json:"mode,omitempty"`
	SageVersion                  string  `json:"sage_version,omitempty"`
	PythonVersion                string  `json:"python_version,omitempty"`
	EstimatorScriptSHA256        string  `json:"estimator_script_sha256,omitempty"`
	EstimatorSemanticDigest      string  `json:"estimator_semantic_digest,omitempty"`
	HidingAssumption             string  `json:"hiding_assumption,omitempty"`
	BindingAssumption            string  `json:"binding_assumption,omitempty"`
	MessageBound                 int64   `json:"message_bound,omitempty"`
	CommitmentBound              int64   `json:"commitment_bound,omitempty"`
	PRFKeyTritLen                int     `json:"prf_key_trit_len,omitempty"`
	MLWEHidingBits               float64 `json:"mlwe_hiding_bits,omitempty"`
	MLWEHidingAttack             string  `json:"mlwe_hiding_attack,omitempty"`
	MSISBindingBits              float64 `json:"msis_binding_bits,omitempty"`
	MSISBindingAttack            string  `json:"msis_binding_attack,omitempty"`
	MSISBindingNorm              string  `json:"msis_binding_norm,omitempty"`
	MSISBindingL2Bound           float64 `json:"msis_binding_l2_bound,omitempty"`
	MSISBindingLinfBound         int64   `json:"msis_binding_linf_bound,omitempty"`
	MSISBindingInfinite          bool    `json:"msis_binding_infinite,omitempty"`
	BindingDiffSpaceBits         float64 `json:"binding_diff_space_bits,omitempty"`
	StatisticalHidingSatisfied   bool    `json:"statistical_hiding_satisfied"`
	StatisticalHidingSlackBits   float64 `json:"statistical_hiding_slack_bits"`
	StatisticalBindingSlackBits  float64 `json:"statistical_binding_slack_bits"`
	StatisticalHidingModel       string  `json:"statistical_hiding_model,omitempty"`
	StatisticalBindingSlackModel string  `json:"statistical_binding_slack_model,omitempty"`
}

func (s IntGenISISCommitmentSecurity) ClonePtr() *IntGenISISCommitmentSecurity {
	out := s
	return &out
}

func intGenISISCommitmentSecurity(n int, q uint64, ellM, kS, nC int, messageBound, commitmentBound int64, keyTritLen int, mlweBits float64, mlweAttack string, msisBits float64, msisInfinite bool) IntGenISISCommitmentSecurity {
	statHideSlack := intGenISISStatisticalHidingSlackBits(n, q, kS, nC, commitmentBound)
	return IntGenISISCommitmentSecurity{
		Source:                       intGenISISCommitmentEstimatorSource,
		Documentation:                intGenISISCommitmentEstimatorDocumentation,
		Estimator:                    intGenISISCommitmentEstimatorName,
		EstimatorCommit:              intGenISISCommitmentEstimatorCommit,
		Mode:                         intGenISISCommitmentEstimatorMode,
		SageVersion:                  intGenISISCommitmentEstimatorSageVersion,
		PythonVersion:                intGenISISCommitmentEstimatorPythonVersion,
		EstimatorScriptSHA256:        intGenISISCommitmentEstimatorScriptSHA256,
		EstimatorSemanticDigest:      intGenISISCommitmentEstimatorSemanticDigest,
		HidingAssumption:             IntGenISISCommitmentHidingAssumption,
		BindingAssumption:            IntGenISISCommitmentBindingAssumption,
		MessageBound:                 messageBound,
		CommitmentBound:              commitmentBound,
		PRFKeyTritLen:                keyTritLen,
		MLWEHidingBits:               mlweBits,
		MLWEHidingAttack:             mlweAttack,
		MSISBindingBits:              msisBits,
		MSISBindingAttack:            "lattice",
		MSISBindingNorm:              "l2_uniform",
		MSISBindingL2Bound:           intGenISISMSISBindingL2Bound(n, ellM, kS, nC, messageBound, commitmentBound),
		MSISBindingLinfBound:         intGenISISMSISBindingLinfBound(messageBound, commitmentBound),
		MSISBindingInfinite:          msisInfinite,
		BindingDiffSpaceBits:         intGenISISBindingDiffSpaceBits(n, ellM, kS, nC, messageBound, commitmentBound),
		StatisticalHidingSatisfied:   statHideSlack >= 0,
		StatisticalHidingSlackBits:   statHideSlack,
		StatisticalBindingSlackBits:  intGenISISStatisticalBindingSlackBits(n, q, ellM, kS, nC, messageBound, commitmentBound),
		StatisticalHidingModel:       "N*(k_s+n_c)*log2(2*commitment_bound+1) - (N*n_c*log2(q) + 2*lambda), lambda=128",
		StatisticalBindingSlackModel: "N*n_c*log2(q) - (N*ell_M*log2(4*message_bound+1) + N*(k_s+n_c)*log2(4*commitment_bound+1))",
	}
}

func ternary1024IntGenISISCommitmentSecurity() IntGenISISCommitmentSecurity {
	return intGenISISCommitmentSecurity(
		1024, IntGenISISSharedModulusQ, 1, 1, 1,
		IntGenISISLiveBound, IntGenISISLiveBound, IntGenISISPRFKeyTritLen,
		131.113, "dual_hybrid", 0, true,
	)
}

func intGenISISStatisticalHidingSlackBits(n int, q uint64, kS, nC int, b int64) float64 {
	randomness := float64(n*(kS+nC)) * math.Log2(float64(2*b+1))
	required := float64(n*nC)*math.Log2(float64(q)) + 2*float64(intGenISISCommitmentSecurityLambda)
	return randomness - required
}

func intGenISISStatisticalBindingSlackBits(n int, q uint64, ellM, kS, nC int, messageBound, commitmentBound int64) float64 {
	codomain := float64(n*nC) * math.Log2(float64(q))
	diffSpace := intGenISISBindingDiffSpaceBits(n, ellM, kS, nC, messageBound, commitmentBound)
	return codomain - diffSpace
}

func intGenISISMSISBindingL2Bound(n int, ellM, kS, nC int, messageBound, commitmentBound int64) float64 {
	messageDelta := 2 * messageBound
	randomnessDelta := 2 * commitmentBound
	return math.Sqrt(
		float64(n*ellM)*float64(messageDelta*messageDelta) +
			float64(n*(kS+nC))*float64(randomnessDelta*randomnessDelta),
	)
}

func intGenISISMSISBindingLinfBound(messageBound, commitmentBound int64) int64 {
	out := 2 * messageBound
	if randomness := 2 * commitmentBound; randomness > out {
		out = randomness
	}
	return out
}

func intGenISISBindingDiffSpaceBits(n int, ellM, kS, nC int, messageBound, commitmentBound int64) float64 {
	return float64(n*ellM)*math.Log2(float64(4*messageBound+1)) +
		float64(n*(kS+nC))*math.Log2(float64(4*commitmentBound+1))
}

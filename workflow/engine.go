package workflow

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/ntru/signverify"
	"arc-spruce.invalid/artifact/piop"
)

// Engine owns workflow-scoped dependencies. An Engine is safe for independent
// workflow calls; protocol preparation and bounded caches remain inside the
// protocol packages that validate their inputs.
type Engine struct {
	entropy entropySource
}

// EngineOptions configures process-local workflow defaults. These values are
// operational and never enter manifests or proof transcripts.
type EngineOptions struct{}

// New constructs a workflow engine after validating its operational defaults.
func New(_ EngineOptions) (*Engine, error) {
	return &Engine{entropy: secureEntropySource{}}, nil
}

// PhaseParameters is the compact manifest-bound geometry for one proof phase.
type PhaseParameters struct {
	NCols     int    `json:"ncols"`
	LVCSNCols int    `json:"lvcs_ncols"`
	NLeaves   int    `json:"nleaves"`
	Eta       int    `json:"eta"`
	Theta     int    `json:"theta"`
	Ell       int    `json:"ell"`
	Kappa     [4]int `json:"kappa"`
	FSBits    int    `json:"fs_bits"`
	TapeBits  int    `json:"tape_bits"`
	SaltBits  int    `json:"salt_bits"`
}

// ProfileSummary describes one retained profile without exposing
// mutable manifest storage.
type ProfileSummary struct {
	ID                    credential.ProfileID            `json:"profile_id"`
	Target                credential.SecurityTarget       `json:"security_target"`
	Goal                  credential.OptimizationGoal     `json:"goal"`
	ManifestDigest        string                          `json:"manifest_digest"`
	RingDegree            int                             `json:"ring_degree"`
	Modulus               uint64                          `json:"modulus"`
	SignatureBound        uint64                          `json:"signature_bound"`
	SigShortnessEncoding  credential.SigShortnessEncoding `json:"sig_shortness_encoding"`
	SecurityMode          string                          `json:"security_mode"`
	TargetBits            float64                         `json:"target_bits"`
	QueryCapScope         string                          `json:"query_cap_scope"`
	QueryCapLog2          *float64                        `json:"query_cap_log2"`
	CorrectnessLambdaBits int                             `json:"correctness_lambda_bits"`
	PRFTagElements        int                             `json:"prf_tag_elements"`
	PRFTagSpaceLog2       float64                         `json:"prf_tag_space_log2"`
	PRFTagSpaceRequired   int                             `json:"prf_tag_space_required_bits"`
	PRFTagSpacePass       bool                            `json:"prf_tag_space_pass"`
	FieldProfileID        string                          `json:"field_profile_id"`
	PRFProfile            string                          `json:"prf_profile"`
	RelationID            string                          `json:"relation_id"`
	LayoutID              string                          `json:"layout_id"`
	PresentationMaxBytes  int                             `json:"presentation_max_bytes"`
	IssuanceProofMaxBytes int                             `json:"issuance_proof_max_bytes"`
	ShowingProofMaxBytes  int                             `json:"showing_proof_max_bytes"`
	FSOutputBits          int                             `json:"fs_output_bits"`
	QueryPolicy           string                          `json:"query_policy"`
	Issuance              PhaseParameters                 `json:"issuance"`
	Showing               PhaseParameters                 `json:"showing"`
}

// ListProfiles returns the seventeen retained profiles in deterministic registry
// order.
func (e *Engine) ListProfiles(ctx context.Context) ([]ProfileSummary, error) {
	if err := contextError(ctx, "list profiles"); err != nil {
		return nil, err
	}
	entries, err := profileListEntries()
	if err != nil {
		return nil, internalFailure(err)
	}
	out := make([]ProfileSummary, 0, len(entries))
	for _, entry := range entries {
		primitive, ok := credential.LookupIntGenISISProfile(entry.PrimitiveProfileID)
		if !ok {
			return nil, internalFailure(fmt.Errorf("profile %q has unknown primitive %q", entry.ID, entry.PrimitiveProfileID))
		}
		tagElements, ok := credential.IntGenISISPRFProfileTagElements(entry.PRFProfile)
		if !ok {
			return nil, internalFailure(fmt.Errorf("profile %q has unknown PRF profile %q", entry.ID, entry.PRFProfile))
		}
		targetBits := entry.ThreatModel.TargetResidualBits
		if entry.ThreatModel.SecurityMode == credential.SecurityModeQueryWorkFactor {
			targetBits = entry.ThreatModel.TargetWorkFactorBits
		}
		tagSpaceLog2 := float64(tagElements) * math.Log2(float64(primitive.Q))
		tagSpaceRequired := 2 * entry.CorrectnessLambdaBits
		var queryCapLog2 *float64
		if entry.ThreatModel.AggregateROQueryCapLog2Set {
			value := entry.ThreatModel.AggregateROQueryCapLog2
			queryCapLog2 = &value
		}
		queryPolicy := string(entry.ThreatModel.ROQueryCapScope)
		if entry.ThreatModel.SecurityMode == credential.SecurityModeQueryWorkFactor {
			queryPolicy = string(credential.SecurityModeQueryWorkFactor)
		}
		out = append(out, ProfileSummary{
			ID: entry.ID, Target: entry.Target, Goal: entry.Goal, ManifestDigest: entry.ManifestDigest,
			FieldProfileID: entry.FieldProfileID, PRFProfile: entry.PRFProfile,
			RingDegree: primitive.N, Modulus: primitive.Q, SignatureBound: entry.NTRUBeta,
			SigShortnessEncoding: entry.Showing.SigShortnessEncoding,
			SecurityMode:         string(entry.ThreatModel.SecurityMode), TargetBits: targetBits,
			QueryCapScope: string(entry.ThreatModel.ROQueryCapScope), QueryCapLog2: queryCapLog2,
			CorrectnessLambdaBits: entry.CorrectnessLambdaBits,
			PRFTagElements:        tagElements,
			PRFTagSpaceLog2:       tagSpaceLog2,
			PRFTagSpaceRequired:   tagSpaceRequired,
			PRFTagSpacePass:       tagSpaceLog2 >= float64(tagSpaceRequired),
			RelationID:            entry.RelationID, LayoutID: entry.LayoutID,
			PresentationMaxBytes:  entry.PresentationMaxBytes,
			IssuanceProofMaxBytes: entry.IssuanceProofMaxBytes,
			ShowingProofMaxBytes:  entry.ShowingProofMaxBytes,
			FSOutputBits:          entry.Showing.FSOutputBits,
			QueryPolicy:           queryPolicy,
			Issuance:              phaseParameters(entry.Issuance), Showing: phaseParameters(entry.Showing),
		})
	}
	return out, nil
}

func phaseParameters(value credential.PhaseParameters) PhaseParameters {
	return PhaseParameters{
		NCols: value.NCols, LVCSNCols: value.LVCSNCols, NLeaves: value.NLeaves,
		Eta: value.Eta, Theta: value.Theta, Ell: value.Ell, Kappa: value.Kappa,
		FSBits: value.FSOutputBits, TapeBits: value.DECSTapeBits, SaltBits: value.SaltBits,
	}
}

func (e *Engine) executionForWorkers(workers int) (piop.ExecutionPolicy, error) {
	if workers < 0 || workers > 64 {
		return piop.ExecutionPolicy{}, usageFailure(fmt.Errorf("workers=%d outside [0,64]", workers))
	}
	policy, err := piop.NewExecutionPolicy(workers)
	if err != nil {
		return piop.ExecutionPolicy{}, usageFailure(err)
	}
	if err := policy.Validate(); err != nil {
		return piop.ExecutionPolicy{}, usageFailure(err)
	}
	return policy, nil
}

func phaseMilliseconds(recorder *piop.PhaseRecorder, label string) float64 {
	for _, timing := range recorder.Snapshot() {
		if timing.Label == label {
			return timing.Milliseconds
		}
	}
	return 0
}

// ArtifactResult reports paths created by a manual protocol operation.
type ArtifactResult struct {
	ProfileID           credential.ProfileID `json:"profile_id"`
	Artifacts           map[string]string    `json:"artifacts"`
	DurationMS          float64              `json:"duration_ms"`
	ProofVerificationMS float64              `json:"proof_verification_ms,omitempty"`
	KeyGenerationMS     float64              `json:"key_generation_ms,omitempty"`
	MessageSigningMS    float64              `json:"message_signing_ms,omitempty"`
}

// SetupPublicRequest configures public-parameter generation.
type SetupPublicRequest struct {
	ProfileID credential.ProfileID
	Workspace string
}

// SetupPublic generates manifest-bound credential public parameters.
func (e *Engine) SetupPublic(ctx context.Context, request SetupPublicRequest) (ArtifactResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return ArtifactResult{}, err
	}
	if err := contextError(ctx, "setup public"); err != nil {
		return ArtifactResult{}, err
	}
	paths, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	relationProfile, ok := credential.LookupIntGenISISProfile(profile.PrimitiveProfileID)
	if !ok {
		return ArtifactResult{}, internalFailure(fmt.Errorf("unsupported relation profile %q", profile.PrimitiveProfileID))
	}
	start := time.Now()
	random, err := entropyReader(e.entropy, "workflow.setup-public")
	if err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	if err := setupIntGenISISPublicForProfile(ctx, paths.PublicParams, relationProfile, paths.BMatrix, &profile, random); err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	return artifactResult(profile.ID, start, map[string]string{"public_params": paths.PublicParams, "b_matrix": paths.BMatrix}), nil
}

// SetupKeysRequest configures issuer NTRU key generation.
type SetupKeysRequest struct {
	ProfileID credential.ProfileID
	Workspace string
}

// SetupKeys generates the issuer signing parameters and key pair.
func (e *Engine) SetupKeys(ctx context.Context, request SetupKeysRequest) (ArtifactResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return ArtifactResult{}, err
	}
	if err := contextError(ctx, "setup keys"); err != nil {
		return ArtifactResult{}, err
	}
	paths, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	relationProfile, ok := credential.LookupIntGenISISProfile(profile.PrimitiveProfileID)
	if !ok {
		return ArtifactResult{}, internalFailure(fmt.Errorf("unsupported relation profile %q", profile.PrimitiveProfileID))
	}
	start := time.Now()
	random, err := entropyReader(e.entropy, "workflow.setup-keys")
	if err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	var keyGeneration time.Duration
	if err := setupNTRUKeys(ctx, relationProfile.N, paths.NTRUParams, paths.NTRUPublic, paths.NTRUPrivate, profile, random, &keyGeneration); err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	result := artifactResult(profile.ID, start, map[string]string{"params": paths.NTRUParams, "public_key": paths.NTRUPublic, "private_key": paths.NTRUPrivate})
	result.KeyGenerationMS = milliseconds(keyGeneration)
	return result, nil
}

// CommitRequest configures the holder commitment stage.
type CommitRequest struct {
	ProfileID credential.ProfileID
	Workspace string
}

// Commit creates the holder secret and issuance commitment request.
func (e *Engine) Commit(ctx context.Context, request CommitRequest) (ArtifactResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return ArtifactResult{}, err
	}
	if err := contextError(ctx, "commit"); err != nil {
		return ArtifactResult{}, err
	}
	paths, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	if err := requireAvailableOutputs(paths.HolderSecret, paths.CommitRequest); err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	publicParams, err := credential.LoadPublicParams(paths.PublicParams)
	if err != nil {
		return ArtifactResult{}, artifactFailure(err)
	}
	if err := publicParams.ValidateProfile(profile); err != nil {
		return ArtifactResult{}, artifactFailure(err)
	}
	start := time.Now()
	random, err := entropyReader(e.entropy, "workflow.holder-commit")
	if err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	if err := holderCommit(ctx, paths.PublicParams, profile.PRFParamsPath, paths.HolderSecret, paths.CommitRequest, random); err != nil {
		return ArtifactResult{}, artifactFailure(err)
	}
	return artifactResult(profile.ID, start, map[string]string{"holder_secret": paths.HolderSecret, "commit_request": paths.CommitRequest}), nil
}

// ProveRequest configures pre-sign proof creation.
type ProveRequest struct {
	ProfileID credential.ProfileID
	Workspace string
	Workers   int
}

// ProofResult reports a generated proof artifact.
type ProofResult struct {
	ArtifactResult
	ProofPath      string               `json:"proof"`
	ProofBytes     int                  `json:"proof_bytes"`
	PaperBytes     int                  `json:"paper_bytes"`
	FSCounters     [4]uint64            `json:"fs_counters"`
	ObservedFSBits [4]int               `json:"observed_fs_bits"`
	FSOutputBits   int                  `json:"fs_output_bits"`
	ProvingMS      float64              `json:"proving_ms"`
	PhaseTimings   []piop.PhaseTiming   `json:"phase_timings,omitempty"`
	PhaseMetadata  []piop.PhaseMetadata `json:"phase_metadata,omitempty"`
	PhaseCounters  []piop.PhaseCounter  `json:"phase_counters,omitempty"`
}

// ProveIssuance constructs the holder's canonical pre-sign proof.
func (e *Engine) ProveIssuance(ctx context.Context, request ProveRequest) (ProofResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return ProofResult{}, err
	}
	if err := contextError(ctx, "prove issuance"); err != nil {
		return ProofResult{}, err
	}
	paths, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return ProofResult{}, usageFailure(err)
	}
	if err := requireAvailableOutputs(paths.Submission); err != nil {
		return ProofResult{}, usageFailure(err)
	}
	policy, err := e.executionForWorkers(request.Workers)
	if err != nil {
		return ProofResult{}, err
	}
	start := time.Now()
	random, err := entropyReader(e.entropy, "workflow.issuance-proof")
	if err != nil {
		return ProofResult{}, internalFailure(err)
	}
	phases := piop.NewPhaseRecorder()
	stats, err := holderProveWithPreparedContext(paths.HolderSecret, paths.Submission, phases, policy, random)
	if err != nil {
		return ProofResult{}, internalFailure(err)
	}
	var submission preSignSubmissionFile
	if err := readJSONFile(paths.Submission, &submission); err != nil {
		return ProofResult{}, artifactFailure(err)
	}
	base := artifactResult(profile.ID, start, map[string]string{"submission": paths.Submission})
	return ProofResult{
		ArtifactResult: base, ProofPath: paths.Submission, ProofBytes: len(submission.CanonicalProof),
		PaperBytes: stats.PaperBytes, FSCounters: stats.Counters, ObservedFSBits: stats.ObservedFSBits,
		FSOutputBits: stats.FSOutputBits, ProvingMS: phaseMilliseconds(phases, "issuance.prove_total"),
		PhaseTimings: phases.Snapshot(), PhaseMetadata: phases.MetadataSnapshot(), PhaseCounters: phases.CounterSnapshot(),
	}, nil
}

// SignRequest configures issuer verification and signing.
type SignRequest struct {
	ProfileID credential.ProfileID
	Workspace string
	Workers   int
}

// SignIssuance verifies the pre-sign proof and creates the issuer response.
func (e *Engine) SignIssuance(ctx context.Context, request SignRequest) (ArtifactResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return ArtifactResult{}, err
	}
	if err := contextError(ctx, "sign issuance"); err != nil {
		return ArtifactResult{}, err
	}
	workspace, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	if err := requireAvailableOutputs(workspace.Response, workspace.NTRUSignature, workspace.VerifierKey); err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	policy, err := e.executionForWorkers(request.Workers)
	if err != nil {
		return ArtifactResult{}, err
	}
	start := time.Now()
	paths := signverify.SignPaths{ParamsPath: workspace.NTRUParams, PublicKeyPath: workspace.NTRUPublic, PrivatePath: workspace.NTRUPrivate, SignaturePath: workspace.NTRUSignature}
	random, err := entropyReader(e.entropy, "workflow.issuer-signature")
	if err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	var proofVerification time.Duration
	var messageSigning time.Duration
	if err := issuerVerifySign(ctx, workspace.CommitRequest, workspace.Submission, workspace.Response, paths, workspace.VerifierKey, policy, random, &proofVerification, &messageSigning); err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	result := artifactResult(profile.ID, start, map[string]string{"response": workspace.Response, "signature": workspace.NTRUSignature, "verifier_key": workspace.VerifierKey})
	result.ProofVerificationMS = milliseconds(proofVerification)
	result.MessageSigningMS = milliseconds(messageSigning)
	return result, nil
}

// FinalizeRequest configures holder-side credential finalization.
type FinalizeRequest struct {
	ProfileID credential.ProfileID
	Workspace string
}

// FinalizeIssuance verifies the issuer response and persists credential state.
func (e *Engine) FinalizeIssuance(ctx context.Context, request FinalizeRequest) (ArtifactResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return ArtifactResult{}, err
	}
	if err := contextError(ctx, "finalize issuance"); err != nil {
		return ArtifactResult{}, err
	}
	workspace, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	if err := requireAvailableOutputs(workspace.CredentialState); err != nil {
		return ArtifactResult{}, usageFailure(err)
	}
	start := time.Now()
	if err := holderFinalize(workspace.HolderSecret, workspace.CommitRequest, workspace.Response, workspace.CredentialState, workspace.NTRUParams, workspace.VerifierKey); err != nil {
		return ArtifactResult{}, internalFailure(err)
	}
	return artifactResult(profile.ID, start, map[string]string{"state": workspace.CredentialState}), nil
}

// ShowRequest configures presentation creation from a finalized credential.
type ShowRequest struct {
	ProfileID credential.ProfileID `json:"profile_id"`
	Workspace string               `json:"workspace"`
	Nonce     int                  `json:"nonce"`
	Workers   int                  `json:"workers"`
}

// PresentationResult reports a canonical presentation and its proof size.
type PresentationResult struct {
	ArtifactResult
	PresentationPath  string               `json:"presentation"`
	PresentationBytes int                  `json:"presentation_bytes"`
	ProofBytes        int                  `json:"proof_bytes"`
	PaperBytes        int                  `json:"paper_bytes"`
	FSCounters        [4]uint64            `json:"fs_counters"`
	ObservedFSBits    [4]int               `json:"observed_fs_bits"`
	FSOutputBits      int                  `json:"fs_output_bits"`
	ProvingMS         float64              `json:"proving_ms"`
	VerificationMS    float64              `json:"verification_ms"`
	PrepareMS         float64              `json:"prepare_ms"`
	ProofBuildMS      float64              `json:"proof_build_ms"`
	CanonicalEncodeMS float64              `json:"canonical_encode_ms"`
	CanonicalDecodeMS float64              `json:"canonical_decode_ms"`
	CanonicalVerifyMS float64              `json:"canonical_verify_ms"`
	PhaseTimings      []piop.PhaseTiming   `json:"phase_timings,omitempty"`
	PhaseMetadata     []piop.PhaseMetadata `json:"phase_metadata,omitempty"`
	PhaseCounters     []piop.PhaseCounter  `json:"phase_counters,omitempty"`
	Verified          bool                 `json:"verified"`
}

// CreatePresentation constructs and canonically reconstructs a presentation.
func (e *Engine) CreatePresentation(ctx context.Context, request ShowRequest) (PresentationResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return PresentationResult{}, err
	}
	if err := contextError(ctx, "create presentation"); err != nil {
		return PresentationResult{}, err
	}
	if request.Nonce < 0 || uint32(request.Nonce) >= credential.IntGenISISNonceSpaceSize {
		return PresentationResult{}, usageFailure(fmt.Errorf("presentation nonce=%d outside [0,%d)", request.Nonce, credential.IntGenISISNonceSpaceSize))
	}
	workspace, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return PresentationResult{}, usageFailure(err)
	}
	policy, err := e.executionForWorkers(request.Workers)
	if err != nil {
		return PresentationResult{}, err
	}
	if err := requireAvailableOutputs(workspace.Presentation); err != nil {
		return PresentationResult{}, usageFailure(err)
	}
	start := time.Now()
	random, err := entropyReader(e.entropy, "workflow.showing-proof")
	if err != nil {
		return PresentationResult{}, internalFailure(err)
	}
	phases := piop.NewPhaseRecorder()
	stats, err := createShowingArtifact(presentationCreationConfig{
		StatePath: workspace.CredentialState, PublicParamsPath: workspace.PublicParams, VerifierKeyPath: workspace.VerifierKey,
		Nonce: uint8(request.Nonce), HolderUsageState: workspace.NonceUsage, Profile: profile,
		PresentationOut: workspace.Presentation, ExecutionPolicy: policy, Entropy: random, Recorder: phases,
	})
	if err != nil {
		return PresentationResult{}, internalFailure(err)
	}
	base := artifactResult(profile.ID, start, map[string]string{"presentation": workspace.Presentation})
	return PresentationResult{
		ArtifactResult: base, PresentationPath: workspace.Presentation, PresentationBytes: stats.CanonicalPresentationBytes,
		ProofBytes: stats.CanonicalProofBytes, PaperBytes: stats.PaperTranscriptBytes,
		FSCounters: stats.FSCounters, ObservedFSBits: stats.ObservedFSBits, FSOutputBits: stats.FSOutputBits,
		ProvingMS: milliseconds(stats.Proving), VerificationMS: milliseconds(stats.Verification),
		PrepareMS: milliseconds(stats.Prepare), ProofBuildMS: milliseconds(stats.ProofBuild),
		CanonicalEncodeMS: milliseconds(stats.CanonicalEncode), CanonicalDecodeMS: milliseconds(stats.CanonicalDecode),
		CanonicalVerifyMS: milliseconds(stats.CanonicalVerification), PhaseTimings: phases.Snapshot(),
		PhaseMetadata: phases.MetadataSnapshot(), PhaseCounters: phases.CounterSnapshot(), Verified: true,
	}, nil
}

// VerifyRequest configures standalone canonical presentation verification.
type VerifyRequest struct {
	ProfileID credential.ProfileID `json:"profile_id"`
	Workspace string               `json:"workspace"`
	Workers   int                  `json:"workers"`
}

// VerificationResult reports a completed presentation verification.
type VerificationResult struct {
	ProfileID          credential.ProfileID `json:"profile_id"`
	PresentationPath   string               `json:"presentation"`
	Verified           bool                 `json:"verified"`
	RateLimitChecked   bool                 `json:"rate_limit_checked"`
	DurationMS         float64              `json:"duration_ms"`
	CoreVerificationMS float64              `json:"core_verification_ms"`
}

// VerifyPresentation verifies the proof, then atomically records
// the presentation in durable replay state.
func (e *Engine) VerifyPresentation(ctx context.Context, request VerifyRequest) (VerificationResult, error) {
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return VerificationResult{}, err
	}
	if err := contextError(ctx, "verify presentation"); err != nil {
		return VerificationResult{}, err
	}
	workspace, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return VerificationResult{}, usageFailure(err)
	}
	policy, err := e.executionForWorkers(request.Workers)
	if err != nil {
		return VerificationResult{}, err
	}
	start := time.Now()
	var coreVerification time.Duration
	if err := verifyShowingArtifact(presentationVerificationConfig{
		PublicParamsPath: workspace.PublicParams, VerifierKeyPath: workspace.VerifierKey,
		Profile: profile, PresentationPath: workspace.Presentation,
		VerifierStatePath: workspace.VerifierState, ExecutionPolicy: policy, CoreVerification: &coreVerification,
	}); err != nil {
		return VerificationResult{}, rateLimitFailure(err)
	}
	duration := time.Since(start)
	return VerificationResult{
		ProfileID: profile.ID, PresentationPath: workspace.Presentation, Verified: true,
		RateLimitChecked: true, DurationMS: float64(duration) / float64(time.Millisecond),
		CoreVerificationMS: float64(coreVerification) / float64(time.Millisecond),
	}, nil
}

func requireProfile(id credential.ProfileID) (credential.Profile, error) {
	if strings.TrimSpace(string(id)) == "" {
		return credential.Profile{}, usageFailure(fmt.Errorf("missing profile ID"))
	}
	profile, ok := credential.LookupProfile(id)
	if !ok {
		return credential.Profile{}, usageFailure(fmt.Errorf("unknown profile %q", id))
	}
	return profile, nil
}

func artifactResult(profileID credential.ProfileID, start time.Time, artifacts map[string]string) ArtifactResult {
	duration := time.Since(start)
	return ArtifactResult{ProfileID: profileID, Artifacts: artifacts, DurationMS: float64(duration) / float64(time.Millisecond)}
}

func contextError(ctx context.Context, stage string) error {
	if ctx == nil {
		return usageFailure(fmt.Errorf("%s: nil context", stage))
	}
	select {
	case <-ctx.Done():
		return internalFailure(fmt.Errorf("%s: %w", stage, ctx.Err()))
	default:
		return nil
	}
}

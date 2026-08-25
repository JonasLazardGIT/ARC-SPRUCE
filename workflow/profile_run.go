package workflow

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/piop"
)

const lifecycleReportSchema = "spruce.lifecycle-report"

// RunProfileRequest configures one complete issuance-plus-showing lifecycle.
type RunProfileRequest struct {
	ProfileID credential.ProfileID `json:"profile_id"`
	Workspace string               `json:"workspace"`
	Workers   int                  `json:"workers"`
}

// PhaseSummary is the compact result of one proof phase.
type PhaseSummary struct {
	Status         string             `json:"status"`
	ProvingMS      float64            `json:"proving_ms"`
	VerificationMS float64            `json:"verification_ms"`
	ProofBytes     int                `json:"proof_bytes"`
	PaperBytes     int                `json:"paper_bytes"`
	FSCounters     [4]uint64          `json:"fs_counters"`
	ObservedFSBits [4]int             `json:"observed_fs_bits"`
	FSOutputBits   int                `json:"fs_output_bits"`
	ComponentsMS   map[string]float64 `json:"components_ms,omitempty"`
	Metadata       map[string]string  `json:"metadata,omitempty"`
	Counters       map[string]int64   `json:"counters,omitempty"`
}

// SecuritySummary reports the claim boundary and mandatory rejection gates.
type SecuritySummary struct {
	Model          string `json:"model"`
	ClaimScope     string `json:"claim_scope"`
	ReplayRejected bool   `json:"replay_rejected"`
	TamperRejected bool   `json:"tamper_rejected"`
	LedgerStatus   string `json:"ledger_status"`
}

// RunProfileResult is the typed lifecycle result used by callers and renderers.
type RunProfileResult struct {
	ProfileID         credential.ProfileID `json:"profile_id"`
	ManifestDigest    string               `json:"manifest_digest"`
	Issuance          PhaseSummary         `json:"issuance"`
	Showing           PhaseSummary         `json:"showing"`
	Security          SecuritySummary      `json:"security"`
	SetupMS           float64              `json:"setup_ms"`
	KeyGenerationMS   float64              `json:"key_generation_ms"`
	MessageSigningMS  float64              `json:"message_signing_ms"`
	PresentationBytes int                  `json:"presentation_bytes"`
	Artifacts         map[string]string    `json:"artifacts"`
	OutputDir         string               `json:"output_dir"`
	ReportPath        string               `json:"report"`
}

type lifecycleReport struct {
	Schema string           `json:"schema"`
	Result RunProfileResult `json:"result"`
}

type purposeAliasEntropy struct {
	source  entropySource
	aliases map[string]string
}

func (source purposeAliasEntropy) Reader(purpose string) (io.Reader, error) {
	if alias := source.aliases[purpose]; alias != "" {
		purpose = alias
	}
	return resolveEntropySource(source.source).Reader(purpose)
}

// RunProfile executes the same workspace operations exposed by the manual
// API. It adds only a fixed demonstration context and explicit replay/tamper
// checks; it does not maintain a second protocol implementation.
func (e *Engine) RunProfile(ctx context.Context, request RunProfileRequest) (RunProfileResult, error) {
	if err := contextError(ctx, "run profile"); err != nil {
		return RunProfileResult{}, err
	}
	profile, err := requireProfile(request.ProfileID)
	if err != nil {
		return RunProfileResult{}, err
	}
	paths, err := prepareWorkspace(profile, request.Workspace)
	if err != nil {
		return RunProfileResult{}, usageFailure(err)
	}
	if _, err := e.executionForWorkers(request.Workers); err != nil {
		return RunProfileResult{}, err
	}
	runEngine := *e
	runEngine.entropy = purposeAliasEntropy{source: e.entropy, aliases: map[string]string{
		"workflow.setup-public":     "profile.public-parameters",
		"workflow.setup-keys":       "profile.issuer-key",
		"workflow.holder-commit":    "profile.holder-commit",
		"workflow.issuance-proof":   "profile.issuance-proof",
		"workflow.issuer-signature": "profile.issuer-signature",
		"workflow.showing-proof":    "profile.showing-proof",
	}}

	public, err := runEngine.SetupPublic(ctx, SetupPublicRequest{ProfileID: profile.ID, Workspace: paths.Root})
	if err != nil {
		return RunProfileResult{}, err
	}
	keys, err := runEngine.SetupKeys(ctx, SetupKeysRequest{ProfileID: profile.ID, Workspace: paths.Root})
	if err != nil {
		return RunProfileResult{}, err
	}
	commitment, err := runEngine.Commit(ctx, CommitRequest{ProfileID: profile.ID, Workspace: paths.Root})
	if err != nil {
		return RunProfileResult{}, err
	}
	issuance, err := runEngine.ProveIssuance(ctx, ProveRequest{ProfileID: profile.ID, Workspace: paths.Root, Workers: request.Workers})
	if err != nil {
		return RunProfileResult{}, err
	}
	signed, err := runEngine.SignIssuance(ctx, SignRequest{ProfileID: profile.ID, Workspace: paths.Root, Workers: request.Workers})
	if err != nil {
		return RunProfileResult{}, err
	}
	state, err := runEngine.FinalizeIssuance(ctx, FinalizeRequest{ProfileID: profile.ID, Workspace: paths.Root})
	if err != nil {
		return RunProfileResult{}, err
	}
	showing, err := runEngine.CreatePresentation(ctx, ShowRequest{
		ProfileID: profile.ID, Workspace: paths.Root, Nonce: 0, Workers: request.Workers,
	})
	if err != nil {
		return RunProfileResult{}, err
	}
	tamperRejected, err := runEngine.rejectTamperedPresentation(profile, paths, request.Workers)
	if err != nil {
		return RunProfileResult{}, err
	}
	if !tamperRejected {
		return RunProfileResult{}, verificationFailure(fmt.Errorf("tampered presentation was accepted"))
	}
	verification, err := runEngine.VerifyPresentation(ctx, VerifyRequest{
		ProfileID: profile.ID, Workspace: paths.Root, Workers: request.Workers,
	})
	if err != nil {
		return RunProfileResult{}, err
	}
	_, replayErr := runEngine.VerifyPresentation(ctx, VerifyRequest{
		ProfileID: profile.ID, Workspace: paths.Root, Workers: request.Workers,
	})
	if replayErr == nil {
		return RunProfileResult{}, verificationFailure(fmt.Errorf("replayed presentation was accepted"))
	}

	artifacts := mergeArtifactPaths(public.Artifacts, keys.Artifacts, commitment.Artifacts, issuance.Artifacts, signed.Artifacts, state.Artifacts, showing.Artifacts)
	artifacts["holder_nonce_usage"] = paths.NonceUsage
	artifacts["verifier_state"] = paths.VerifierState
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return RunProfileResult{}, internalFailure(err)
	}
	result := RunProfileResult{
		ProfileID: profile.ID, ManifestDigest: manifestDigest,
		Issuance: PhaseSummary{
			Status:    "pass",
			ProvingMS: issuance.ProvingMS, VerificationMS: signed.ProofVerificationMS, ProofBytes: issuance.ProofBytes,
			PaperBytes: issuance.PaperBytes, FSCounters: issuance.FSCounters,
			ObservedFSBits: issuance.ObservedFSBits, FSOutputBits: issuance.FSOutputBits,
			ComponentsMS: operationalTimings(issuance.PhaseTimings, map[string]float64{
				"holder_commit_total":                          commitment.DurationMS,
				"holder_proof_operation_total":                 issuance.DurationMS,
				"proof_core":                                   issuance.ProvingMS,
				"issuer_operation_total":                       signed.DurationMS,
				"proof_verification_core":                      signed.ProofVerificationMS,
				"message_signing":                              signed.MessageSigningMS,
				"issuer_response_excluding_proof_verification": signed.DurationMS - signed.ProofVerificationMS,
				"holder_finalize_total":                        state.DurationMS,
			}),
			Metadata: operationalMetadata(issuance.PhaseMetadata), Counters: operationalCounters(issuance.PhaseCounters),
		},
		Showing: PhaseSummary{
			Status:    "pass",
			ProvingMS: showing.ProvingMS, VerificationMS: verification.DurationMS, ProofBytes: showing.ProofBytes,
			PaperBytes: showing.PaperBytes, FSCounters: showing.FSCounters,
			ObservedFSBits: showing.ObservedFSBits, FSOutputBits: showing.FSOutputBits,
			ComponentsMS: operationalTimings(showing.PhaseTimings, map[string]float64{
				"holder_operation_total":      showing.DurationMS,
				"proof_prepare":               showing.PrepareMS,
				"proof_core":                  showing.ProofBuildMS,
				"proof_self_verification":     showing.VerificationMS,
				"canonical_encode":            showing.CanonicalEncodeMS,
				"canonical_decode":            showing.CanonicalDecodeMS,
				"canonical_self_verification": showing.CanonicalVerifyMS,
				"external_verifier_total":     verification.DurationMS,
				"external_verifier_core":      verification.CoreVerificationMS,
			}),
			Metadata: operationalMetadata(showing.PhaseMetadata), Counters: operationalCounters(showing.PhaseCounters),
		},
		Security: SecuritySummary{
			Model: string(profile.ThreatModel.ROM), ClaimScope: string(profile.ClaimScope),
			ReplayRejected: true, TamperRejected: tamperRejected, LedgerStatus: "profile-policy-validated",
		},
		SetupMS: public.DurationMS + keys.DurationMS, KeyGenerationMS: keys.KeyGenerationMS,
		MessageSigningMS: signed.MessageSigningMS, PresentationBytes: showing.PresentationBytes,
		Artifacts: artifacts, OutputDir: paths.Root, ReportPath: paths.LifecycleReport,
	}
	if err := writeLifecycleReport(paths.LifecycleReport, result); err != nil {
		return RunProfileResult{}, internalFailure(err)
	}
	return result, nil
}

func operationalTimings(phases []piop.PhaseTiming, values map[string]float64) map[string]float64 {
	for _, phase := range phases {
		if phase.Label != "" && phase.Milliseconds > 0 {
			values[phase.Label] = phase.Milliseconds
		}
	}
	return values
}

func operationalMetadata(entries []piop.PhaseMetadata) map[string]string {
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.Key != "" && entry.Value != "" {
			values[entry.Key] = entry.Value
		}
	}
	return values
}

func operationalCounters(entries []piop.PhaseCounter) map[string]int64 {
	values := make(map[string]int64, len(entries))
	for _, entry := range entries {
		if entry.Label != "" && entry.Value >= 0 {
			values[entry.Label] = entry.Value
		}
	}
	return values
}

func (e *Engine) rejectTamperedPresentation(profile credential.Profile, paths workspacePaths, workers int) (bool, error) {
	wire, err := artifactio.ReadRegularFile(paths.Presentation, credential.IntGenISISPresentationMaxProofBytes+4096)
	if err != nil {
		return false, artifactFailure(err)
	}
	if len(wire) < 12 {
		return false, artifactFailure(fmt.Errorf("presentation is too short for tamper test"))
	}
	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)-1] ^= 1
	tamperPath := filepath.Join(filepath.Dir(paths.Presentation), ".tamper-check.intgenisis")
	tamperState := filepath.Join(filepath.Dir(paths.VerifierState), ".tamper-check-state.json")
	defer func() {
		_ = os.Remove(tamperPath)
		_ = os.Remove(tamperState)
		_ = os.Remove(tamperState + ".lock")
	}()
	if err := artifactio.WriteFile(tamperPath, tampered, 0o644, artifactio.CreateOnly); err != nil {
		return false, artifactFailure(err)
	}
	policy, err := e.executionForWorkers(workers)
	if err != nil {
		return false, err
	}
	verifyErr := verifyShowingArtifact(presentationVerificationConfig{
		PublicParamsPath: paths.PublicParams, VerifierKeyPath: paths.VerifierKey,
		Profile: profile, PresentationPath: tamperPath, VerifierStatePath: tamperState, ExecutionPolicy: policy,
	})
	return verifyErr != nil, nil
}

func mergeArtifactPaths(sets ...map[string]string) map[string]string {
	out := make(map[string]string)
	for _, set := range sets {
		for name, path := range set {
			out[name] = path
		}
	}
	return out
}

func writeLifecycleReport(path string, result RunProfileResult) error {
	payload := lifecycleReport{Schema: lifecycleReportSchema, Result: result}
	if err := writeJSONFile(path, payload, 0o644); err != nil {
		return fmt.Errorf("write lifecycle report: %w", err)
	}
	return nil
}

func milliseconds(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

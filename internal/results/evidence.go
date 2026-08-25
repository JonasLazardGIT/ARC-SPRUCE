package results

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/strictjson"
)

const (
	pathRelativizationManifestName   = "path-relativization-manifest.json"
	pathRelativizationManifestSchema = "spruce.path-relativized-lifecycle-evidence"
	pathRelativizationVersion        = 1
	pathRelativizationKind           = "absolute-campaign-root-to-relative"
	pathRelativizationBase           = "campaign-root"
	pathRelativizationDescription    = "Each listed string is the original absolute path expressed relative to the campaign root with '/' separators."
	measurementReportSchema          = "spruce.benchmark-report"
)

var pathRelativizedJSONPointers = []string{
	"/result/artifacts/b_matrix",
	"/result/artifacts/commit_request",
	"/result/artifacts/holder_nonce_usage",
	"/result/artifacts/holder_secret",
	"/result/artifacts/params",
	"/result/artifacts/presentation",
	"/result/artifacts/private_key",
	"/result/artifacts/public_key",
	"/result/artifacts/public_params",
	"/result/artifacts/response",
	"/result/artifacts/signature",
	"/result/artifacts/state",
	"/result/artifacts/submission",
	"/result/artifacts/verifier_key",
	"/result/artifacts/verifier_state",
	"/result/output_dir",
	"/result/report",
}

type externalEvidenceValidation struct {
	Mode               string
	MeasurementReports int
	LifecycleReports   int
}

type evidenceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type measurementEvidenceFile struct {
	ProfileID credential.ProfileID `json:"profile_id"`
	Path      string               `json:"path"`
	SHA256    string               `json:"sha256"`
}

type lifecycleEvidenceFile struct {
	ProfileID       credential.ProfileID `json:"profile_id"`
	Run             int                  `json:"run"`
	Path            string               `json:"path"`
	OriginalSHA256  string               `json:"original_sha256"`
	PublishedSHA256 string               `json:"published_sha256"`
}

type pathTransformation struct {
	Kind         string   `json:"kind"`
	Base         string   `json:"base"`
	Description  string   `json:"description"`
	JSONPointers []string `json:"json_pointers"`
}

type pathRelativizationManifest struct {
	Schema                         string                    `json:"schema"`
	Version                        int                       `json:"version"`
	AcceptedJSONSHA256             string                    `json:"accepted_json_sha256"`
	TimingBoundarySupplementSHA256 string                    `json:"timing_boundary_supplement_sha256"`
	SourceCommit                   string                    `json:"source_commit"`
	CampaignID                     string                    `json:"campaign_id"`
	CampaignManifest               evidenceFile              `json:"campaign_manifest"`
	MeasurementReportsStatus       string                    `json:"measurement_reports_status"`
	LifecycleReportsStatus         string                    `json:"lifecycle_reports_status"`
	Transformation                 pathTransformation        `json:"transformation"`
	MeasurementReports             []measurementEvidenceFile `json:"measurement_reports"`
	LifecycleReports               []lifecycleEvidenceFile   `json:"lifecycle_reports"`
}

type campaignEnvironment struct {
	RecordedAt    string `json:"recorded_at"`
	PowerSource   string `json:"power_source"`
	LowPowerMode  bool   `json:"low_power_mode"`
	ThermalState  string `json:"thermal_state"`
	QuietWorkload bool   `json:"quiet_workload"`
}

type campaignProfile struct {
	ProfileID         credential.ProfileID `json:"profile_id"`
	ManifestDigest    string               `json:"manifest_digest"`
	ReportSHA256      string               `json:"report_sha256"`
	StartedAt         string               `json:"started_at"`
	CompletedAt       string               `json:"completed_at"`
	EnvironmentBefore campaignEnvironment  `json:"environment_before"`
	EnvironmentAfter  campaignEnvironment  `json:"environment_after"`
}

type measurementCampaign struct {
	Schema                   string            `json:"schema"`
	CampaignID               string            `json:"campaign_id"`
	Source                   source            `json:"source"`
	BuildDigest              string            `json:"build_digest"`
	Machine                  machine           `json:"machine"`
	HostModel                string            `json:"host_model"`
	GoVersion                string            `json:"go_version"`
	Backend                  string            `json:"backend"`
	Workers                  int               `json:"workers"`
	Execution                string            `json:"execution"`
	CacheScope               string            `json:"cache_scope"`
	CacheState               string            `json:"cache_state"`
	WarmupRuns               int               `json:"warmup_runs"`
	RunsPerProfile           int               `json:"runs_per_profile"`
	StartedAt                string            `json:"started_at"`
	CompletedAt              string            `json:"completed_at"`
	QuietWorkloadAttestation string            `json:"quiet_workload_attestation"`
	Profiles                 []campaignProfile `json:"profiles"`
}

type measurementSizes struct {
	IssuanceProofBytes int `json:"issuance_proof_bytes"`
	ShowingProofBytes  int `json:"showing_proof_bytes"`
	PresentationBytes  int `json:"presentation_bytes"`
}

type measurementLeafCounters struct {
	NativeBatches    int64 `json:"native_batches"`
	ScalarTailLeaves int64 `json:"scalar_tail_leaves"`
	FallbackCommits  int64 `json:"fallback_commits"`
}

type measurementBackendCounters struct {
	Issuance measurementLeafCounters `json:"issuance"`
	Showing  measurementLeafCounters `json:"showing"`
}

type measurementBackend struct {
	BuildMode       string `json:"build_mode"`
	SHA3            string `json:"sha3"`
	Formal          string `json:"formal_evaluation"`
	DECSLeaves      string `json:"decs_leaves"`
	LeafBatchWidth  int    `json:"leaf_batch_width"`
	LeafChunkLeaves int    `json:"leaf_chunk_leaves"`
	FallbackPolicy  string `json:"fallback_policy"`
}

type measurementRun struct {
	Run                                int                        `json:"run"`
	Verified                           bool                       `json:"verified"`
	SetupMS                            float64                    `json:"setup_ms"`
	KeyGenerationMS                    float64                    `json:"key_generation_ms"`
	MessageSigningMS                   float64                    `json:"message_signing_ms"`
	IssuanceConstructionMS             float64                    `json:"issuance_construction_ms"`
	IssuanceVerificationMS             float64                    `json:"issuance_verification_ms"`
	ShowingPreparationMS               float64                    `json:"showing_preparation_ms"`
	ShowingConstructionMS              float64                    `json:"showing_construction_ms"`
	ShowingSelfVerificationMS          float64                    `json:"showing_self_verification_ms"`
	ShowingCanonicalEncodeMS           float64                    `json:"showing_canonical_encode_ms"`
	ShowingCanonicalDecodeMS           float64                    `json:"showing_canonical_decode_ms"`
	ShowingCanonicalSelfVerificationMS float64                    `json:"showing_canonical_self_verification_ms"`
	ShowingExternalVerificationMS      float64                    `json:"showing_external_verification_ms"`
	AllocatedBytes                     uint64                     `json:"allocated_bytes"`
	Allocations                        uint64                     `json:"allocations"`
	PeakRSSBytes                       uint64                     `json:"peak_rss_bytes"`
	CanonicalSizes                     measurementSizes           `json:"canonical_sizes"`
	BackendCounters                    measurementBackendCounters `json:"backend_counters"`
	ArtifactHashes                     map[string]string          `json:"artifact_hashes"`
}

type measurementSummary struct {
	SetupMS                            statistic `json:"setup_ms"`
	KeyGenerationMS                    statistic `json:"key_generation_ms"`
	MessageSigningMS                   statistic `json:"message_signing_ms"`
	IssuanceConstructionMS             statistic `json:"issuance_construction_ms"`
	IssuanceVerificationMS             statistic `json:"issuance_verification_ms"`
	ShowingPreparationMS               statistic `json:"showing_preparation_ms"`
	ShowingConstructionMS              statistic `json:"showing_construction_ms"`
	ShowingSelfVerificationMS          statistic `json:"showing_self_verification_ms"`
	ShowingCanonicalEncodeMS           statistic `json:"showing_canonical_encode_ms"`
	ShowingCanonicalDecodeMS           statistic `json:"showing_canonical_decode_ms"`
	ShowingCanonicalSelfVerificationMS statistic `json:"showing_canonical_self_verification_ms"`
	ShowingExternalVerificationMS      statistic `json:"showing_external_verification_ms"`
	AllocatedBytes                     statistic `json:"allocated_bytes"`
	Allocations                        statistic `json:"allocations"`
	PeakRSSBytes                       statistic `json:"peak_rss_bytes"`
	IssuanceProofBytes                 statistic `json:"issuance_proof_bytes"`
	ShowingProofBytes                  statistic `json:"showing_proof_bytes"`
	PresentationBytes                  statistic `json:"presentation_bytes"`
}

type measurementReport struct {
	Schema           string                      `json:"schema"`
	Paper            json.RawMessage             `json:"paper"`
	ProfileID        credential.ProfileID        `json:"profile_id"`
	SecurityTarget   credential.SecurityTarget   `json:"security_target"`
	OptimizationGoal credential.OptimizationGoal `json:"optimization_goal"`
	ManifestDigest   string                      `json:"manifest_digest"`
	RecordedAt       string                      `json:"recorded_at"`
	Source           source                      `json:"source"`
	BuildDigest      string                      `json:"build_digest"`
	Machine          machine                     `json:"machine"`
	GoVersion        string                      `json:"go_version"`
	Backend          measurementBackend          `json:"backend"`
	Workers          int                         `json:"workers"`
	Execution        string                      `json:"execution"`
	Runs             []measurementRun            `json:"runs"`
	Summary          measurementSummary          `json:"summary"`
}

// PublishPathRelativizedEvidence creates the anonymous-review evidence package
// from a byte-identical accepted campaign. The destination must not exist.
func PublishPathRelativizedEvidence(repository, sourceRoot, destination string) error {
	repository, err := filepath.Abs(strings.TrimSpace(repository))
	if err != nil || strings.TrimSpace(repository) == "" {
		return fmt.Errorf("repository directory is required")
	}
	sourceRoot, err = filepath.Abs(strings.TrimSpace(sourceRoot))
	if err != nil || strings.TrimSpace(sourceRoot) == "" {
		return fmt.Errorf("accepted campaign directory is required")
	}
	destination, err = filepath.Abs(strings.TrimSpace(destination))
	if err != nil || strings.TrimSpace(destination) == "" {
		return fmt.Errorf("destination directory is required")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("destination already exists: %s", destination)
		}
		return fmt.Errorf("inspect destination: %w", err)
	}

	acceptedRaw, err := artifactio.ReadRegularFile(filepath.Join(repository, "results", "accepted.json"), 4<<20)
	if err != nil || digestBytes(acceptedRaw) != acceptedDigest {
		return fmt.Errorf("accepted results are missing or have the wrong digest")
	}
	var accepted acceptedResults
	if err := strictjson.Decode(acceptedRaw, &accepted); err != nil {
		return fmt.Errorf("strict accepted results decode: %w", err)
	}
	if err := validateAccepted(accepted); err != nil {
		return err
	}
	supplementRaw, err := artifactio.ReadRegularFile(filepath.Join(repository, "results", "accepted-timing-boundaries.json"), 4<<20)
	if err != nil || digestBytes(supplementRaw) != supplementDigest {
		return fmt.Errorf("timing supplement is missing or has the wrong digest")
	}
	var supplement timingSupplement
	if err := strictjson.Decode(supplementRaw, &supplement); err != nil {
		return fmt.Errorf("strict timing supplement decode: %w", err)
	}
	if err := validateSupplement(supplement, accepted); err != nil {
		return err
	}
	if _, err := validateOriginalEvidence(sourceRoot, accepted, supplement); err != nil {
		return fmt.Errorf("accepted source campaign failed validation: %w", err)
	}
	if err := os.MkdirAll(destination, 0o755); err != nil {
		return fmt.Errorf("create evidence destination: %w", err)
	}

	manifest := pathRelativizationManifest{
		Schema: pathRelativizationManifestSchema, Version: pathRelativizationVersion,
		AcceptedJSONSHA256: acceptedDigest, TimingBoundarySupplementSHA256: supplementDigest,
		SourceCommit: acceptedSourceCommit, CampaignID: acceptedCampaignID,
		CampaignManifest:         evidenceFile{Path: "measurement-campaign.json", SHA256: campaignDigest},
		MeasurementReportsStatus: "original-byte-identical", LifecycleReportsStatus: "path-relativized-derivatives",
		Transformation: pathTransformation{
			Kind: pathRelativizationKind, Base: pathRelativizationBase,
			Description: pathRelativizationDescription, JSONPointers: pathRelativizedJSONPointers,
		},
	}
	if err := copyEvidenceFile(sourceRoot, destination, manifest.CampaignManifest.Path, campaignDigest); err != nil {
		return err
	}
	for index, profile := range accepted.Profiles {
		sourceRelative := fmt.Sprintf("workspaces/%02d-%s/attempt-1/reports/benchmark.json", index+1, profile.ProfileID)
		publishedRelative := fmt.Sprintf("workspaces/%02d-%s/attempt-1/reports/measurement.json", index+1, profile.ProfileID)
		if err := copyEvidenceFileAs(sourceRoot, destination, sourceRelative, publishedRelative, profile.ReportSHA256); err != nil {
			return err
		}
		manifest.MeasurementReports = append(manifest.MeasurementReports, measurementEvidenceFile{
			ProfileID: profile.ProfileID, Path: publishedRelative, SHA256: profile.ReportSHA256,
		})
	}
	for _, profile := range supplement.Profiles {
		for _, run := range profile.Runs {
			originalPath := filepath.Join(sourceRoot, filepath.FromSlash(run.Report))
			originalRaw, report, err := readLifecycle(originalPath)
			if err != nil {
				return err
			}
			if digestBytes(originalRaw) != run.SHA256 {
				return fmt.Errorf("original lifecycle digest mismatch for %s run %d", profile.ProfileID, run.Run)
			}
			for _, pointer := range pathRelativizedJSONPointers[:15] {
				name := strings.TrimPrefix(pointer, "/result/artifacts/")
				report.Result.Artifacts[name], err = relativizeCampaignPath(sourceRoot, report.Result.Artifacts[name])
				if err != nil {
					return fmt.Errorf("%s run %d %s: %w", profile.ProfileID, run.Run, pointer, err)
				}
			}
			report.Result.OutputDir, err = relativizeCampaignPath(sourceRoot, report.Result.OutputDir)
			if err != nil {
				return fmt.Errorf("%s run %d output_dir: %w", profile.ProfileID, run.Run, err)
			}
			report.Result.ReportPath, err = relativizeCampaignPath(sourceRoot, report.Result.ReportPath)
			if err != nil {
				return fmt.Errorf("%s run %d report: %w", profile.ProfileID, run.Run, err)
			}
			publishedRaw, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			publishedRaw = append(publishedRaw, '\n')
			publishedPath := filepath.Join(destination, filepath.FromSlash(run.Report))
			if err := artifactio.WriteFile(publishedPath, publishedRaw, 0o644, artifactio.CreateOnly); err != nil {
				return fmt.Errorf("write published lifecycle derivative: %w", err)
			}
			manifest.LifecycleReports = append(manifest.LifecycleReports, lifecycleEvidenceFile{
				ProfileID: profile.ProfileID, Run: run.Run, Path: run.Report,
				OriginalSHA256: run.SHA256, PublishedSHA256: digestBytes(publishedRaw),
			})
		}
	}
	if err := writeJSON(filepath.Join(destination, pathRelativizationManifestName), manifest); err != nil {
		return fmt.Errorf("write path-relativization manifest: %w", err)
	}
	if _, err := validatePathRelativizedEvidence(destination, accepted, supplement, filepath.Join(destination, pathRelativizationManifestName)); err != nil {
		return fmt.Errorf("validate published evidence: %w", err)
	}
	return nil
}

func copyEvidenceFile(sourceRoot, destination, relative, expectedDigest string) error {
	return copyEvidenceFileAs(sourceRoot, destination, relative, relative, expectedDigest)
}

func copyEvidenceFileAs(sourceRoot, destination, sourceRelative, publishedRelative, expectedDigest string) error {
	if err := requireSafeRelative(sourceRelative); err != nil {
		return err
	}
	if err := requireSafeRelative(publishedRelative); err != nil {
		return err
	}
	raw, err := artifactio.ReadRegularFile(filepath.Join(sourceRoot, filepath.FromSlash(sourceRelative)), 4<<20)
	if err != nil {
		return fmt.Errorf("read exact evidence file %s: %w", sourceRelative, err)
	}
	if digestBytes(raw) != expectedDigest {
		return fmt.Errorf("exact evidence file %s has the wrong digest", sourceRelative)
	}
	if err := artifactio.WriteFile(filepath.Join(destination, filepath.FromSlash(publishedRelative)), raw, 0o644, artifactio.CreateOnly); err != nil {
		return fmt.Errorf("publish exact evidence file %s: %w", publishedRelative, err)
	}
	return nil
}

func relativizeCampaignPath(root, value string) (string, error) {
	if !filepath.IsAbs(value) {
		return "", fmt.Errorf("original value %q is not absolute", value)
	}
	relative, err := filepath.Rel(root, value)
	if err != nil {
		return "", err
	}
	relative = filepath.ToSlash(relative)
	if err := requireSafeRelative(relative); err != nil {
		return "", err
	}
	return relative, nil
}

func validateExternalEvidence(evidence string, accepted acceptedResults, supplement timingSupplement) (externalEvidenceValidation, error) {
	root, err := filepath.Abs(strings.TrimSpace(evidence))
	if err != nil {
		return externalEvidenceValidation{}, err
	}
	manifestPath := filepath.Join(root, pathRelativizationManifestName)
	if _, err := os.Lstat(manifestPath); err == nil {
		return validatePathRelativizedEvidence(root, accepted, supplement, manifestPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return externalEvidenceValidation{}, fmt.Errorf("inspect path-relativization manifest: %w", err)
	}
	return validateOriginalEvidence(root, accepted, supplement)
}

func validateOriginalEvidence(root string, accepted acceptedResults, supplement timingSupplement) (externalEvidenceValidation, error) {
	measurements, err := validateMeasurementEvidence(root, accepted, nil)
	if err != nil {
		return externalEvidenceValidation{}, err
	}
	var keyGenerationTotal, signingTotal float64
	total := 0
	for profileIndex, profile := range supplement.Profiles {
		for runIndex, run := range profile.Runs {
			raw, report, err := readLifecycle(filepath.Join(root, filepath.FromSlash(run.Report)))
			if err != nil {
				return externalEvidenceValidation{}, err
			}
			if digestBytes(raw) != run.SHA256 || !lifecycleMatches(profile.ProfileID, measurements[profileIndex].ManifestDigest, run, measurements[profileIndex].Runs[runIndex], report) {
				return externalEvidenceValidation{}, fmt.Errorf("external original lifecycle evidence mismatch for %s run %d", profile.ProfileID, run.Run)
			}
			keyGenerationTotal += report.Result.KeyGenerationMS
			signingTotal += report.Result.MessageSigningMS
			total++
		}
	}
	if err := validateSupportingAverages(total, keyGenerationTotal, signingTotal, supplement); err != nil {
		return externalEvidenceValidation{}, err
	}
	return externalEvidenceValidation{Mode: "original-byte-identical", MeasurementReports: len(measurements), LifecycleReports: total}, nil
}

func validatePathRelativizedEvidence(root string, accepted acceptedResults, supplement timingSupplement, manifestPath string) (externalEvidenceValidation, error) {
	raw, err := artifactio.ReadRegularFile(manifestPath, 4<<20)
	if err != nil {
		return externalEvidenceValidation{}, fmt.Errorf("read path-relativization manifest: %w", err)
	}
	var manifest pathRelativizationManifest
	if err := strictjson.Decode(raw, &manifest); err != nil {
		return externalEvidenceValidation{}, fmt.Errorf("strict path-relativization manifest decode: %w", err)
	}
	if manifest.Schema != pathRelativizationManifestSchema || manifest.Version != pathRelativizationVersion ||
		manifest.AcceptedJSONSHA256 != acceptedDigest || manifest.TimingBoundarySupplementSHA256 != supplementDigest ||
		manifest.SourceCommit != acceptedSourceCommit || manifest.CampaignID != acceptedCampaignID ||
		manifest.CampaignManifest != (evidenceFile{Path: "measurement-campaign.json", SHA256: campaignDigest}) ||
		manifest.MeasurementReportsStatus != "original-byte-identical" || manifest.LifecycleReportsStatus != "path-relativized-derivatives" {
		return externalEvidenceValidation{}, fmt.Errorf("path-relativization manifest provenance or report status is invalid")
	}
	expectedTransformation := pathTransformation{
		Kind: pathRelativizationKind, Base: pathRelativizationBase,
		Description: pathRelativizationDescription, JSONPointers: pathRelativizedJSONPointers,
	}
	if !reflect.DeepEqual(manifest.Transformation, expectedTransformation) {
		return externalEvidenceValidation{}, fmt.Errorf("path-relativization manifest does not name the exact 17 transformed fields")
	}
	measurements, err := validateMeasurementEvidence(root, accepted, manifest.MeasurementReports)
	if err != nil {
		return externalEvidenceValidation{}, err
	}
	if len(manifest.LifecycleReports) != 119 {
		return externalEvidenceValidation{}, fmt.Errorf("path-relativization manifest has %d lifecycle entries, want 119", len(manifest.LifecycleReports))
	}
	var keyGenerationTotal, signingTotal float64
	entryIndex := 0
	for profileIndex, profile := range supplement.Profiles {
		for runIndex, run := range profile.Runs {
			entry := manifest.LifecycleReports[entryIndex]
			if entry.ProfileID != profile.ProfileID || entry.Run != run.Run || entry.Path != run.Report || entry.OriginalSHA256 != run.SHA256 || !validDigest(entry.PublishedSHA256) {
				return externalEvidenceValidation{}, fmt.Errorf("path-relativization manifest entry %d does not match the timing supplement", entryIndex+1)
			}
			if err := requireSafeRelative(entry.Path); err != nil {
				return externalEvidenceValidation{}, fmt.Errorf("published lifecycle path for %s run %d: %w", profile.ProfileID, run.Run, err)
			}
			reportPath := filepath.Join(root, filepath.FromSlash(entry.Path))
			reportRaw, report, err := readLifecycle(reportPath)
			if err != nil {
				return externalEvidenceValidation{}, err
			}
			if digestBytes(reportRaw) != entry.PublishedSHA256 {
				return externalEvidenceValidation{}, fmt.Errorf("published lifecycle digest mismatch for %s run %d", profile.ProfileID, run.Run)
			}
			if err := validateRelativizedPaths(reportRaw, report, entry.Path); err != nil {
				return externalEvidenceValidation{}, fmt.Errorf("published lifecycle paths for %s run %d: %w", profile.ProfileID, run.Run, err)
			}
			if !lifecycleMatches(profile.ProfileID, measurements[profileIndex].ManifestDigest, run, measurements[profileIndex].Runs[runIndex], report) {
				return externalEvidenceValidation{}, fmt.Errorf("published lifecycle measurements mismatch for %s run %d", profile.ProfileID, run.Run)
			}
			keyGenerationTotal += report.Result.KeyGenerationMS
			signingTotal += report.Result.MessageSigningMS
			entryIndex++
		}
	}
	if err := validateSupportingAverages(entryIndex, keyGenerationTotal, signingTotal, supplement); err != nil {
		return externalEvidenceValidation{}, err
	}
	return externalEvidenceValidation{Mode: "path-relativized-derivatives", MeasurementReports: len(measurements), LifecycleReports: entryIndex}, nil
}

func validateMeasurementEvidence(root string, accepted acceptedResults, entries []measurementEvidenceFile) ([]measurementReport, error) {
	manifestRaw, err := artifactio.ReadRegularFile(filepath.Join(root, "measurement-campaign.json"), 4<<20)
	if err != nil || digestBytes(manifestRaw) != campaignDigest {
		return nil, fmt.Errorf("external campaign manifest digest mismatch")
	}
	var campaign measurementCampaign
	if err := strictjson.Decode(manifestRaw, &campaign); err != nil {
		return nil, fmt.Errorf("strict campaign manifest decode: %w", err)
	}
	if campaign.Schema != campaignSchema || campaign.CampaignID != acceptedCampaignID || campaign.Source != accepted.Source ||
		campaign.BuildDigest != accepted.BuildDigest || campaign.Machine != accepted.Machine || campaign.HostModel != accepted.HostModel ||
		campaign.GoVersion != accepted.GoVersion || campaign.Backend != accepted.Backend || campaign.Workers != accepted.Workers ||
		campaign.Execution != accepted.Execution || campaign.CacheScope != accepted.CacheScope || campaign.CacheState != accepted.CacheState ||
		campaign.WarmupRuns != accepted.WarmupRuns || campaign.RunsPerProfile != accepted.RunsPerProfile || len(campaign.Profiles) != len(accepted.Profiles) {
		return nil, fmt.Errorf("external campaign manifest content does not match accepted results")
	}
	if entries != nil && len(entries) != len(accepted.Profiles) {
		return nil, fmt.Errorf("path-relativization manifest has %d measurement entries, want %d", len(entries), len(accepted.Profiles))
	}
	reports := make([]measurementReport, 0, len(accepted.Profiles))
	for index, acceptedProfile := range accepted.Profiles {
		relative := fmt.Sprintf("workspaces/%02d-%s/attempt-1/reports/benchmark.json", index+1, acceptedProfile.ProfileID)
		publishedRelative := fmt.Sprintf("workspaces/%02d-%s/attempt-1/reports/measurement.json", index+1, acceptedProfile.ProfileID)
		campaignProfile := campaign.Profiles[index]
		if campaignProfile.ProfileID != acceptedProfile.ProfileID || campaignProfile.ManifestDigest != acceptedProfile.ManifestDigest ||
			campaignProfile.ReportSHA256 != acceptedProfile.ReportSHA256 {
			return nil, fmt.Errorf("campaign measurement entry %d does not match accepted results", index+1)
		}
		if entries != nil {
			relative = publishedRelative
			entry := entries[index]
			if entry != (measurementEvidenceFile{ProfileID: acceptedProfile.ProfileID, Path: publishedRelative, SHA256: acceptedProfile.ReportSHA256}) {
				return nil, fmt.Errorf("path-relativization measurement entry %d is invalid", index+1)
			}
		}
		reportRaw, err := artifactio.ReadRegularFile(filepath.Join(root, filepath.FromSlash(relative)), 4<<20)
		if err != nil || digestBytes(reportRaw) != acceptedProfile.ReportSHA256 {
			return nil, fmt.Errorf("byte-identical measurement report digest mismatch for %s", acceptedProfile.ProfileID)
		}
		var report measurementReport
		if err := strictjson.Decode(reportRaw, &report); err != nil {
			return nil, fmt.Errorf("strict measurement report decode for %s: %w", acceptedProfile.ProfileID, err)
		}
		if err := validateMeasurementReport(report, acceptedProfile, accepted); err != nil {
			return nil, err
		}
		reports = append(reports, report)
	}
	return reports, nil
}

func validateMeasurementReport(report measurementReport, acceptedProfile acceptedProfile, accepted acceptedResults) error {
	if report.Schema != measurementReportSchema || report.ProfileID != acceptedProfile.ProfileID ||
		report.SecurityTarget != acceptedProfile.SecurityTarget || report.OptimizationGoal != acceptedProfile.OptimizationGoal ||
		report.ManifestDigest != acceptedProfile.ManifestDigest || report.RecordedAt != acceptedProfile.RecordedAt ||
		report.Source != accepted.Source || report.BuildDigest != accepted.BuildDigest || report.Machine != accepted.Machine ||
		report.GoVersion != accepted.GoVersion || measurementBackendIdentity(report.Backend) != accepted.Backend || report.Workers != accepted.Workers ||
		report.Execution != "fresh-process-lifecycle" || len(report.Paper) == 0 || len(report.Runs) != acceptedProfile.Runs {
		return fmt.Errorf("measurement report identity mismatch for %s", acceptedProfile.ProfileID)
	}
	for index, run := range report.Runs {
		if run.Run != index+1 || !run.Verified || run.SetupMS <= 0 || run.KeyGenerationMS <= 0 || run.MessageSigningMS <= 0 ||
			run.IssuanceConstructionMS <= 0 || run.IssuanceVerificationMS <= 0 || run.ShowingPreparationMS <= 0 || run.ShowingConstructionMS <= 0 ||
			run.ShowingSelfVerificationMS <= 0 || run.ShowingCanonicalEncodeMS <= 0 || run.ShowingCanonicalDecodeMS <= 0 ||
			run.ShowingCanonicalSelfVerificationMS <= 0 || run.ShowingExternalVerificationMS <= 0 ||
			run.AllocatedBytes == 0 || run.Allocations == 0 || run.PeakRSSBytes == 0 || run.CanonicalSizes.IssuanceProofBytes <= 0 ||
			run.CanonicalSizes.ShowingProofBytes <= 0 || run.CanonicalSizes.PresentationBytes <= 0 || len(run.ArtifactHashes) != 15 {
			return fmt.Errorf("measurement report %s run %d is incomplete", acceptedProfile.ProfileID, index+1)
		}
		for phase, counters := range map[string]measurementLeafCounters{"issuance": run.BackendCounters.Issuance, "showing": run.BackendCounters.Showing} {
			if counters.NativeBatches <= 0 || counters.ScalarTailLeaves < 0 || counters.FallbackCommits != 0 {
				return fmt.Errorf("measurement report %s run %d has invalid %s native counters", acceptedProfile.ProfileID, index+1, phase)
			}
		}
		for _, pointer := range pathRelativizedJSONPointers[:15] {
			name := strings.TrimPrefix(pointer, "/result/artifacts/")
			if !validDigest(run.ArtifactHashes[name]) {
				return fmt.Errorf("measurement report %s run %d artifact hash %q is invalid", acceptedProfile.ProfileID, index+1, name)
			}
		}
	}
	recomputed := summarizeMeasurementRuns(report.Runs)
	if report.Summary != recomputed {
		return fmt.Errorf("measurement report %s summary does not match its seven runs", acceptedProfile.ProfileID)
	}
	expectedAccepted := acceptedSummary{
		SetupMS: recomputed.SetupMS, KeyGenerationMS: recomputed.KeyGenerationMS, MessageSigningMS: recomputed.MessageSigningMS,
		IssuanceProvingMS: recomputed.IssuanceConstructionMS, IssuanceVerificationMS: recomputed.IssuanceVerificationMS,
		ShowingProvingMS: measurementStatistic(report.Runs, func(run measurementRun) float64 {
			return run.ShowingPreparationMS + run.ShowingConstructionMS
		}), ShowingVerificationMS: recomputed.ShowingExternalVerificationMS,
		AllocatedBytes: recomputed.AllocatedBytes, Allocations: recomputed.Allocations, PeakRSSBytes: recomputed.PeakRSSBytes,
		IssuanceProofBytes: recomputed.IssuanceProofBytes, ShowingProofBytes: recomputed.ShowingProofBytes,
		PresentationBytes: recomputed.PresentationBytes,
		ProvingTotalMS: measurementStatistic(report.Runs, func(run measurementRun) float64 {
			showing := run.ShowingPreparationMS + run.ShowingConstructionMS
			return run.IssuanceConstructionMS + showing
		}),
		LifecycleTotalMS: measurementStatistic(report.Runs, func(run measurementRun) float64 {
			showing := run.ShowingPreparationMS + run.ShowingConstructionMS
			return run.IssuanceConstructionMS + run.IssuanceVerificationMS + showing + run.ShowingExternalVerificationMS
		}),
	}
	if acceptedProfile.Summary != expectedAccepted {
		return fmt.Errorf("measurement report %s does not reproduce accepted medians and MADs", acceptedProfile.ProfileID)
	}
	return nil
}

func summarizeMeasurementRuns(runs []measurementRun) measurementSummary {
	return measurementSummary{
		SetupMS:                            measurementStatistic(runs, func(run measurementRun) float64 { return run.SetupMS }),
		KeyGenerationMS:                    measurementStatistic(runs, func(run measurementRun) float64 { return run.KeyGenerationMS }),
		MessageSigningMS:                   measurementStatistic(runs, func(run measurementRun) float64 { return run.MessageSigningMS }),
		IssuanceConstructionMS:             measurementStatistic(runs, func(run measurementRun) float64 { return run.IssuanceConstructionMS }),
		IssuanceVerificationMS:             measurementStatistic(runs, func(run measurementRun) float64 { return run.IssuanceVerificationMS }),
		ShowingPreparationMS:               measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingPreparationMS }),
		ShowingConstructionMS:              measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingConstructionMS }),
		ShowingSelfVerificationMS:          measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingSelfVerificationMS }),
		ShowingCanonicalEncodeMS:           measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingCanonicalEncodeMS }),
		ShowingCanonicalDecodeMS:           measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingCanonicalDecodeMS }),
		ShowingCanonicalSelfVerificationMS: measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingCanonicalSelfVerificationMS }),
		ShowingExternalVerificationMS:      measurementStatistic(runs, func(run measurementRun) float64 { return run.ShowingExternalVerificationMS }),
		AllocatedBytes:                     measurementStatistic(runs, func(run measurementRun) float64 { return float64(run.AllocatedBytes) }),
		Allocations:                        measurementStatistic(runs, func(run measurementRun) float64 { return float64(run.Allocations) }),
		PeakRSSBytes:                       measurementStatistic(runs, func(run measurementRun) float64 { return float64(run.PeakRSSBytes) }),
		IssuanceProofBytes:                 measurementStatistic(runs, func(run measurementRun) float64 { return float64(run.CanonicalSizes.IssuanceProofBytes) }),
		ShowingProofBytes:                  measurementStatistic(runs, func(run measurementRun) float64 { return float64(run.CanonicalSizes.ShowingProofBytes) }),
		PresentationBytes:                  measurementStatistic(runs, func(run measurementRun) float64 { return float64(run.CanonicalSizes.PresentationBytes) }),
	}
}

func measurementBackendIdentity(backend measurementBackend) string {
	if backend.BuildMode != "native-arm64" || backend.SHA3 != "arm64-sha3" || backend.Formal != "arm64-neon-u32x4" ||
		backend.DECSLeaves != "arm64-neon+xkcp-shake256x4" || backend.LeafBatchWidth != 4 || backend.LeafChunkLeaves != 256 ||
		backend.FallbackPolicy != "scalar-for-unsupported-plan-or-tail" {
		return ""
	}
	return fmt.Sprintf("sha3=%s;formal=%s;decs-leaf=%s", backend.SHA3, backend.Formal, backend.DECSLeaves)
}

func measurementStatistic(runs []measurementRun, selectValue func(measurementRun) float64) statistic {
	values := make([]float64, len(runs))
	for index, run := range runs {
		values[index] = selectValue(run)
	}
	sort.Float64s(values)
	medianValue := median(values)
	deviations := make([]float64, len(values))
	for index, value := range values {
		deviations[index] = math.Abs(value - medianValue)
	}
	sort.Float64s(deviations)
	return statistic{Median: medianValue, MAD: median(deviations)}
}

func lifecycleMatches(profileID credential.ProfileID, manifestDigest string, timing timingRun, measured measurementRun, report lifecycleReport) bool {
	result := report.Result
	if result.ProfileID != profileID || measured.Run != timing.Run || result.ManifestDigest != manifestDigest ||
		result.SetupMS != measured.SetupMS || result.KeyGenerationMS != measured.KeyGenerationMS || result.MessageSigningMS != measured.MessageSigningMS ||
		result.Issuance.ProvingMS != measured.IssuanceConstructionMS || result.Issuance.VerificationMS != measured.IssuanceVerificationMS ||
		result.Showing.ProvingMS <= 0 || result.Showing.VerificationMS != measured.ShowingExternalVerificationMS ||
		result.Issuance.ProofBytes != measured.CanonicalSizes.IssuanceProofBytes || result.Showing.ProofBytes != measured.CanonicalSizes.ShowingProofBytes ||
		result.PresentationBytes != measured.CanonicalSizes.PresentationBytes ||
		result.Showing.ComponentsMS["proof_prepare"] != timing.ShowingPreparationMS ||
		result.Showing.ComponentsMS["proof_core"] != timing.ShowingConstructionMS ||
		result.Showing.ComponentsMS["external_verifier_core"] != timing.ShowingVerificationCoreMS || len(result.Artifacts) != 15 {
		return false
	}
	for _, pointer := range pathRelativizedJSONPointers[:15] {
		name := strings.TrimPrefix(pointer, "/result/artifacts/")
		if _, ok := result.Artifacts[name]; !ok {
			return false
		}
	}
	return true
}

func validateRelativizedPaths(raw []byte, report lifecycleReport, reportPath string) error {
	if report.Result.ReportPath != reportPath {
		return fmt.Errorf("result.report does not equal the published campaign-relative path")
	}
	outputDir := path.Dir(path.Dir(reportPath))
	if report.Result.OutputDir != outputDir {
		return fmt.Errorf("result.output_dir does not equal the published run directory")
	}
	for _, pointer := range pathRelativizedJSONPointers[:15] {
		name := strings.TrimPrefix(pointer, "/result/artifacts/")
		value, ok := report.Result.Artifacts[name]
		if !ok {
			return fmt.Errorf("missing transformed field %s", pointer)
		}
		if err := requireSafeRelative(value); err != nil {
			return fmt.Errorf("%s: %w", pointer, err)
		}
		if !strings.HasPrefix(value, outputDir+"/") {
			return fmt.Errorf("%s is not relative to its published run directory", pointer)
		}
	}
	if err := requireSafeRelative(report.Result.OutputDir); err != nil {
		return fmt.Errorf("/result/output_dir: %w", err)
	}
	if err := requireSafeRelative(report.Result.ReportPath); err != nil {
		return fmt.Errorf("/result/report: %w", err)
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	if containsAbsoluteString(value) {
		return fmt.Errorf("an absolute path remains outside or inside the 17 transformed fields")
	}
	return nil
}

func requireSafeRelative(value string) error {
	if value == "" || strings.Contains(value, "\\") || strings.HasPrefix(value, "/") || path.Clean(value) != value || value == "." || value == ".." || strings.HasPrefix(value, "../") {
		return fmt.Errorf("%q is not a clean slash-separated campaign-relative path", value)
	}
	return nil
}

func containsAbsoluteString(value any) bool {
	switch value := value.(type) {
	case string:
		return strings.HasPrefix(value, "/") || (len(value) >= 3 && ((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) && value[1] == ':' && (value[2] == '/' || value[2] == '\\'))
	case []any:
		for _, element := range value {
			if containsAbsoluteString(element) {
				return true
			}
		}
	case map[string]any:
		for _, element := range value {
			if containsAbsoluteString(element) {
				return true
			}
		}
	}
	return false
}

func validateSupportingAverages(total int, keyGenerationTotal, signingTotal float64, supplement timingSupplement) error {
	if total != 119 || math.Abs(keyGenerationTotal/float64(total)-supplement.SupportingAveragesMS.IssuerKeyGenerationMS) > 1e-9 ||
		math.Abs(signingTotal/float64(total)-supplement.SupportingAveragesMS.MessageSigningMS) > 1e-9 {
		return fmt.Errorf("external supporting lifecycle averages do not match the supplement")
	}
	return nil
}

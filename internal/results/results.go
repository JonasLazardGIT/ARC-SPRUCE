// Package results validates and renders the accepted publication evidence.
package results

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/strictjson"
	"arc-spruce.invalid/artifact/workflow"
)

const (
	acceptedDigest        = "7b4d8cd95cc8ceda8b6f2dac5456354b2e67e42a04396873f46c57c0c82a7577"
	campaignDigest        = "8bae902c9b24a33ce236c54f0af4a9a76c5d0c2177ace38529c695a7be695b14"
	acceptedSourceCommit  = "a9f8754c382130e8a1c14a6035c291121d7ff671"
	acceptedCampaignID    = "publication-native-leaf-m5-pro-a9f8754"
	acceptedBackend       = "sha3=arm64-sha3;formal=arm64-neon-u32x4;decs-leaf=arm64-neon+xkcp-shake256x4"
	supplementSchema      = "spruce.accepted-timing-boundaries"
	acceptedSchema        = "spruce.accepted-results"
	campaignSchema        = "spruce.measurement-campaign"
	lifecycleReportSchema = "spruce.lifecycle-report"
)

// Request selects the repository, optional raw evidence, and rendering mode
// for accepted-result validation.
type Request struct {
	Repository string
	Evidence   string
	Write      bool
}

// Validation summarizes the provenance checks performed on accepted evidence.
type Validation struct {
	Status                       string  `json:"status"`
	Profiles                     int     `json:"profiles"`
	Runs                         int     `json:"runs"`
	AcceptedJSONSHA256           string  `json:"accepted_json_sha256"`
	CampaignManifestSHA256       string  `json:"campaign_manifest_sha256"`
	SourceCommit                 string  `json:"source_commit"`
	ResultsMarkdown              string  `json:"results_markdown"`
	ResultsMarkdownReproduced    bool    `json:"results_markdown_reproduced"`
	TimingBoundarySupplement     string  `json:"timing_boundary_supplement"`
	ExternalEvidenceChecked      bool    `json:"external_evidence_checked"`
	ExternalLifecycleReports     int     `json:"external_lifecycle_reports,omitempty"`
	IssuerKeyGenerationAverageMS float64 `json:"issuer_key_generation_average_ms"`
	MessageSigningAverageMS      float64 `json:"message_signing_average_ms"`
}

type statistic struct {
	Median float64 `json:"median"`
	MAD    float64 `json:"mad"`
}

type acceptedSummary struct {
	SetupMS                statistic `json:"setup_ms"`
	KeyGenerationMS        statistic `json:"key_generation_ms"`
	MessageSigningMS       statistic `json:"message_signing_ms"`
	IssuanceProvingMS      statistic `json:"issuance_proving_ms"`
	IssuanceVerificationMS statistic `json:"issuance_verification_ms"`
	ShowingProvingMS       statistic `json:"showing_proving_ms"`
	ShowingVerificationMS  statistic `json:"showing_verification_ms"`
	AllocatedBytes         statistic `json:"allocated_bytes"`
	Allocations            statistic `json:"allocations"`
	PeakRSSBytes           statistic `json:"peak_rss_bytes"`
	IssuanceProofBytes     statistic `json:"issuance_proof_bytes"`
	PresentationBytes      statistic `json:"presentation_bytes"`
	ShowingProofBytes      statistic `json:"showing_proof_bytes"`
	ProvingTotalMS         statistic `json:"proving_total_ms"`
	LifecycleTotalMS       statistic `json:"lifecycle_total_ms"`
}

type acceptedProfile struct {
	ProfileID        credential.ProfileID        `json:"profile_id"`
	SecurityTarget   credential.SecurityTarget   `json:"security_target"`
	OptimizationGoal credential.OptimizationGoal `json:"optimization_goal"`
	ManifestDigest   string                      `json:"manifest_digest"`
	RecordedAt       string                      `json:"recorded_at"`
	ReportSHA256     string                      `json:"report_sha256"`
	Runs             int                         `json:"runs"`
	Summary          acceptedSummary             `json:"summary"`
}

type acceptedCampaign struct {
	Schema                   string `json:"schema"`
	CampaignID               string `json:"campaign_id"`
	SHA256                   string `json:"sha256"`
	StartedAt                string `json:"started_at"`
	CompletedAt              string `json:"completed_at"`
	HostModel                string `json:"host_model"`
	EnvironmentChecks        string `json:"environment_checks"`
	QuietWorkloadAttestation string `json:"quiet_workload_attestation"`
}

type source struct {
	Commit      string `json:"commit"`
	Digest      string `json:"digest"`
	GitModified bool   `json:"git_modified"`
}

type machine struct {
	Digest      string `json:"digest"`
	Description string `json:"description"`
}

type acceptedResults struct {
	Schema           string            `json:"schema"`
	ReportKind       string            `json:"report_kind"`
	Status           string            `json:"status"`
	CampaignManifest acceptedCampaign  `json:"campaign_manifest"`
	Source           source            `json:"source"`
	BuildDigest      string            `json:"build_digest"`
	Machine          machine           `json:"machine"`
	HostModel        string            `json:"host_model"`
	GoVersion        string            `json:"go_version"`
	Backend          string            `json:"backend"`
	Workers          int               `json:"workers"`
	Execution        string            `json:"execution"`
	CacheScope       string            `json:"cache_scope"`
	CacheState       string            `json:"cache_state"`
	WarmupRuns       int               `json:"warmup_runs"`
	RunsPerProfile   int               `json:"runs_per_profile"`
	TotalRuns        int               `json:"total_runs"`
	ReportsDigest    string            `json:"reports_digest"`
	Profiles         []acceptedProfile `json:"profiles"`
}

type timingRun struct {
	Run                   int     `json:"run"`
	Report                string  `json:"report"`
	SHA256                string  `json:"sha256"`
	ShowingPreparationMS  float64 `json:"showing_preparation_ms"`
	ShowingConstructionMS float64 `json:"showing_construction_ms"`
}

type timingProfile struct {
	ProfileID credential.ProfileID `json:"profile_id"`
	Runs      []timingRun          `json:"runs"`
}

type supportingAverages struct {
	IssuerKeyGenerationMS float64 `json:"issuer_key_generation_ms"`
	MessageSigningMS      float64 `json:"message_signing_ms"`
}

type timingSupplement struct {
	Schema                 string             `json:"schema"`
	AcceptedJSONSHA256     string             `json:"accepted_json_sha256"`
	CampaignManifestSHA256 string             `json:"campaign_manifest_sha256"`
	SourceCommit           string             `json:"source_commit"`
	CampaignID             string             `json:"campaign_id"`
	Profiles               []timingProfile    `json:"profiles"`
	SupportingAveragesMS   supportingAverages `json:"supporting_lifecycle_averages_ms"`
}

type lifecycleReport struct {
	Schema string                    `json:"schema"`
	Result workflow.RunProfileResult `json:"result"`
}

// Validate checks accepted inputs and reproduces results.md, optionally
// rehashing every external lifecycle report.
func Validate(request Request) (Validation, error) {
	repository, err := filepath.Abs(strings.TrimSpace(request.Repository))
	if err != nil || strings.TrimSpace(request.Repository) == "" {
		return Validation{}, fmt.Errorf("repository directory is required")
	}
	acceptedPath := filepath.Join(repository, "results", "accepted.json")
	supplementPath := filepath.Join(repository, "results", "accepted-timing-boundaries.json")
	markdownPath := filepath.Join(repository, "results.md")
	acceptedRaw, err := artifactio.ReadRegularFile(acceptedPath, 4<<20)
	if err != nil {
		return Validation{}, fmt.Errorf("read accepted results: %w", err)
	}
	if digestBytes(acceptedRaw) != acceptedDigest {
		return Validation{}, fmt.Errorf("accepted results digest changed")
	}
	var accepted acceptedResults
	if err := strictjson.Decode(acceptedRaw, &accepted); err != nil {
		return Validation{}, fmt.Errorf("strict accepted results decode: %w", err)
	}
	if err := validateAccepted(accepted); err != nil {
		return Validation{}, err
	}
	if request.Write && strings.TrimSpace(request.Evidence) != "" {
		if _, err := os.Lstat(supplementPath); errors.Is(err, os.ErrNotExist) {
			supplement, buildErr := buildSupplement(request.Evidence, accepted)
			if buildErr != nil {
				return Validation{}, buildErr
			}
			if err := writeJSON(supplementPath, supplement); err != nil {
				return Validation{}, err
			}
		}
	}
	supplementRaw, err := artifactio.ReadRegularFile(supplementPath, 4<<20)
	if err != nil {
		return Validation{}, fmt.Errorf("read timing-boundary supplement: %w", err)
	}
	var supplement timingSupplement
	if err := strictjson.Decode(supplementRaw, &supplement); err != nil {
		return Validation{}, fmt.Errorf("strict timing supplement decode: %w", err)
	}
	if err := validateSupplement(supplement, accepted); err != nil {
		return Validation{}, err
	}
	externalReports := 0
	if strings.TrimSpace(request.Evidence) != "" {
		externalReports, err = validateExternalEvidence(request.Evidence, supplement)
		if err != nil {
			return Validation{}, err
		}
	}
	markdown := renderMarkdown(accepted, supplement)
	if request.Write {
		if err := artifactio.WriteFile(markdownPath, []byte(markdown), 0o644, artifactio.Replace); err != nil {
			return Validation{}, fmt.Errorf("write results.md: %w", err)
		}
	}
	checked, err := artifactio.ReadRegularFile(markdownPath, 4<<20)
	if err != nil {
		return Validation{}, fmt.Errorf("read results.md: %w", err)
	}
	if string(checked) != markdown {
		return Validation{}, fmt.Errorf("results.md is not the exact rendering of the versioned accepted inputs")
	}
	return Validation{
		Status: "verified", Profiles: len(accepted.Profiles), Runs: accepted.TotalRuns,
		AcceptedJSONSHA256: acceptedDigest, CampaignManifestSHA256: campaignDigest,
		SourceCommit: acceptedSourceCommit, ResultsMarkdown: "results.md",
		ResultsMarkdownReproduced: true, TimingBoundarySupplement: "verified",
		ExternalEvidenceChecked: strings.TrimSpace(request.Evidence) != "", ExternalLifecycleReports: externalReports,
		IssuerKeyGenerationAverageMS: supplement.SupportingAveragesMS.IssuerKeyGenerationMS,
		MessageSigningAverageMS:      supplement.SupportingAveragesMS.MessageSigningMS,
	}, nil
}

func validateAccepted(accepted acceptedResults) error {
	if accepted.Schema != acceptedSchema || accepted.ReportKind != "profile-measurement-summary" || accepted.Status != "accepted" {
		return fmt.Errorf("accepted results identity is invalid")
	}
	if accepted.Source.Commit != acceptedSourceCommit || accepted.Source.GitModified || accepted.CampaignManifest.Schema != campaignSchema ||
		accepted.CampaignManifest.CampaignID != acceptedCampaignID || accepted.CampaignManifest.SHA256 != campaignDigest {
		return fmt.Errorf("accepted source or campaign identity changed")
	}
	if accepted.HostModel != "Apple M5 Pro" || accepted.Backend != acceptedBackend || accepted.Workers != 15 || accepted.GoVersion != "go1.26.5" ||
		accepted.Execution != "optimized" || accepted.CacheScope != "lifecycle-start" || accepted.CacheState != "cold" || accepted.WarmupRuns != 0 ||
		accepted.RunsPerProfile != 7 || accepted.TotalRuns != 119 || len(accepted.Profiles) != 17 {
		return fmt.Errorf("accepted runtime or run policy changed")
	}
	profiles := credential.Profiles()
	for index, profile := range profiles {
		entry := accepted.Profiles[index]
		digest, err := credential.ProfileManifestDigest(profile)
		if err != nil || entry.ProfileID != profile.ID || entry.SecurityTarget != profile.Target || entry.OptimizationGoal != profile.Goal ||
			entry.ManifestDigest != digest || entry.Runs != 7 || !validDigest(entry.ReportSHA256) {
			return fmt.Errorf("accepted profile %d does not match the retained catalog", index+1)
		}
	}
	return nil
}

func validateSupplement(supplement timingSupplement, accepted acceptedResults) error {
	if supplement.Schema != supplementSchema || supplement.AcceptedJSONSHA256 != acceptedDigest ||
		supplement.CampaignManifestSHA256 != campaignDigest || supplement.SourceCommit != acceptedSourceCommit || supplement.CampaignID != acceptedCampaignID {
		return fmt.Errorf("timing supplement provenance is invalid")
	}
	if len(supplement.Profiles) != len(accepted.Profiles) {
		return fmt.Errorf("timing supplement profile count is invalid")
	}
	for index, profile := range supplement.Profiles {
		if profile.ProfileID != accepted.Profiles[index].ProfileID || len(profile.Runs) != 7 {
			return fmt.Errorf("timing supplement profile %d is not in catalog order", index+1)
		}
		for runIndex, run := range profile.Runs {
			if run.Run != runIndex+1 || run.Report == "" || filepath.IsAbs(run.Report) || !validDigest(run.SHA256) ||
				run.ShowingPreparationMS <= 0 || run.ShowingConstructionMS <= 0 {
				return fmt.Errorf("timing supplement %s run %d is invalid", profile.ProfileID, runIndex+1)
			}
		}
		combined := timingStatistic(profile.Runs, func(run timingRun) float64 {
			return run.ShowingPreparationMS + run.ShowingConstructionMS
		})
		legacy := accepted.Profiles[index].Summary.ShowingProvingMS
		if math.Abs(combined.Median-legacy.Median) > .001 || math.Abs(combined.MAD-legacy.MAD) > .001 {
			return fmt.Errorf("timing supplement %s does not reproduce the legacy combined showing boundary", profile.ProfileID)
		}
	}
	if math.Abs(supplement.SupportingAveragesMS.IssuerKeyGenerationMS-1214.5) > .05 ||
		math.Abs(supplement.SupportingAveragesMS.MessageSigningMS-281.5) > .05 {
		return fmt.Errorf("supporting lifecycle averages do not match the accepted values")
	}
	return nil
}

func buildSupplement(evidence string, accepted acceptedResults) (timingSupplement, error) {
	root, err := filepath.Abs(strings.TrimSpace(evidence))
	if err != nil {
		return timingSupplement{}, err
	}
	manifestPath := filepath.Join(root, "measurement-campaign.json")
	manifest, err := artifactio.ReadRegularFile(manifestPath, 4<<20)
	if err != nil || digestBytes(manifest) != campaignDigest {
		return timingSupplement{}, fmt.Errorf("campaign manifest is missing or has the wrong digest")
	}
	supplement := timingSupplement{
		Schema: supplementSchema, AcceptedJSONSHA256: acceptedDigest, CampaignManifestSHA256: campaignDigest,
		SourceCommit: acceptedSourceCommit, CampaignID: acceptedCampaignID,
	}
	var keyGenerationTotal, signingTotal float64
	var total int
	for index, acceptedProfile := range accepted.Profiles {
		workspacePattern := filepath.Join(root, "workspaces", fmt.Sprintf("%02d-%s", index+1, acceptedProfile.ProfileID), "attempt-1", "measurement-runs", "run-*-attempt-*", "reports", "profile-run.json")
		paths, err := filepath.Glob(workspacePattern)
		if err != nil || len(paths) != 7 {
			return timingSupplement{}, fmt.Errorf("external profile %s has %d lifecycle reports, want 7", acceptedProfile.ProfileID, len(paths))
		}
		sort.Strings(paths)
		profile := timingProfile{ProfileID: acceptedProfile.ProfileID}
		for runIndex, path := range paths {
			raw, report, err := readLifecycle(path)
			if err != nil {
				return timingSupplement{}, err
			}
			if report.Result.ProfileID != acceptedProfile.ProfileID {
				return timingSupplement{}, fmt.Errorf("external lifecycle report has the wrong profile")
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return timingSupplement{}, err
			}
			profile.Runs = append(profile.Runs, timingRun{
				Run: runIndex + 1, Report: filepath.ToSlash(relative), SHA256: digestBytes(raw),
				ShowingPreparationMS:  report.Result.Showing.ComponentsMS["proof_prepare"],
				ShowingConstructionMS: report.Result.Showing.ComponentsMS["proof_core"],
			})
			keyGenerationTotal += report.Result.KeyGenerationMS
			signingTotal += report.Result.MessageSigningMS
			total++
		}
		supplement.Profiles = append(supplement.Profiles, profile)
	}
	supplement.SupportingAveragesMS = supportingAverages{
		IssuerKeyGenerationMS: keyGenerationTotal / float64(total),
		MessageSigningMS:      signingTotal / float64(total),
	}
	return supplement, validateSupplement(supplement, accepted)
}

func validateExternalEvidence(evidence string, supplement timingSupplement) (int, error) {
	root, err := filepath.Abs(strings.TrimSpace(evidence))
	if err != nil {
		return 0, err
	}
	manifest, err := artifactio.ReadRegularFile(filepath.Join(root, "measurement-campaign.json"), 4<<20)
	if err != nil || digestBytes(manifest) != campaignDigest {
		return 0, fmt.Errorf("external campaign manifest digest mismatch")
	}
	var keyGenerationTotal, signingTotal float64
	total := 0
	for _, profile := range supplement.Profiles {
		for _, run := range profile.Runs {
			path := filepath.Join(root, filepath.FromSlash(run.Report))
			raw, report, err := readLifecycle(path)
			if err != nil {
				return total, err
			}
			if digestBytes(raw) != run.SHA256 || report.Result.ProfileID != profile.ProfileID ||
				report.Result.Showing.ComponentsMS["proof_prepare"] != run.ShowingPreparationMS ||
				report.Result.Showing.ComponentsMS["proof_core"] != run.ShowingConstructionMS {
				return total, fmt.Errorf("external lifecycle evidence mismatch for %s run %d", profile.ProfileID, run.Run)
			}
			keyGenerationTotal += report.Result.KeyGenerationMS
			signingTotal += report.Result.MessageSigningMS
			total++
		}
	}
	if total != 119 || math.Abs(keyGenerationTotal/float64(total)-supplement.SupportingAveragesMS.IssuerKeyGenerationMS) > 1e-9 ||
		math.Abs(signingTotal/float64(total)-supplement.SupportingAveragesMS.MessageSigningMS) > 1e-9 {
		return total, fmt.Errorf("external supporting lifecycle averages do not match the supplement")
	}
	return total, nil
}

func readLifecycle(path string) ([]byte, lifecycleReport, error) {
	raw, err := artifactio.ReadRegularFile(path, 4<<20)
	if err != nil {
		return nil, lifecycleReport{}, fmt.Errorf("read lifecycle evidence: %w", err)
	}
	var report lifecycleReport
	if err := strictjson.Decode(raw, &report); err != nil {
		return nil, lifecycleReport{}, fmt.Errorf("strict lifecycle evidence decode %s: %w", path, err)
	}
	if report.Schema != lifecycleReportSchema {
		return nil, lifecycleReport{}, fmt.Errorf("lifecycle evidence %s has schema %q, want %q", path, report.Schema, lifecycleReportSchema)
	}
	return raw, report, nil
}

func renderMarkdown(accepted acceptedResults, supplement timingSupplement) string {
	var builder strings.Builder
	builder.WriteString("# ARC-SPRUCE Section 6 accepted measurements\n\n")
	builder.WriteString("These results support Section 6, \"Concrete Parameters and Implementation,\" of the anonymous paper *ARC-SPRUCE: Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials*.\n\n")
	builder.WriteString("> Accepted native Apple ARM64 measurements. The Docker and `make portable` builds use the portable backend and do not reproduce these M5 Pro timings.\n\n")
	fmt.Fprintf(&builder, "- Source commit: `%s`\n", accepted.Source.Commit)
	fmt.Fprintf(&builder, "- Source digest: `%s`\n", accepted.Source.Digest)
	fmt.Fprintf(&builder, "- Build digest: `%s`\n", accepted.BuildDigest)
	fmt.Fprintf(&builder, "- Campaign: `%s`; manifest `%s`\n", accepted.CampaignManifest.CampaignID, accepted.CampaignManifest.SHA256)
	fmt.Fprintf(&builder, "- Machine: %s; %s\n", accepted.HostModel, accepted.Machine.Description)
	fmt.Fprintf(&builder, "- Runtime: %s; backend `%s`; %d workers\n", accepted.GoVersion, accepted.Backend, accepted.Workers)
	fmt.Fprintf(&builder, "- Runs: %d fresh-process, cold-start lifecycles per profile (%d total); no warm-ups\n\n", accepted.RunsPerProfile, accepted.TotalRuns)
	builder.WriteString("Medians are shown with median absolute deviation (MAD). Issuance construction is the issuance proof-building call. Showing preparation is `proof_prepare`; showing construction is `proof_core`. Setup, key generation, signing, encoding, decoding, and verification are not included in the construction columns.\n\n")
	builder.WriteString("| Profile | Issuance construction | Issuance verification | Showing preparation | Showing construction | Showing verification | Issuance proof | Showing proof | Presentation |\n")
	builder.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for index, profile := range accepted.Profiles {
		preparation := timingStatistic(supplement.Profiles[index].Runs, func(run timingRun) float64 { return run.ShowingPreparationMS })
		construction := timingStatistic(supplement.Profiles[index].Runs, func(run timingRun) float64 { return run.ShowingConstructionMS })
		fmt.Fprintf(&builder, "| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			profile.ProfileID,
			formatMS(profile.Summary.IssuanceProvingMS), formatMS(profile.Summary.IssuanceVerificationMS),
			formatMS(preparation), formatMS(construction), formatMS(profile.Summary.ShowingVerificationMS),
			formatKB(profile.Summary.IssuanceProofBytes), formatKB(profile.Summary.ShowingProofBytes), formatKB(profile.Summary.PresentationBytes))
	}
	builder.WriteString("\nSupporting lifecycle averages across all 119 runs:\n\n")
	fmt.Fprintf(&builder, "- Issuer NTRU key generation: %.1f ms\n", supplement.SupportingAveragesMS.IssuerKeyGenerationMS)
	fmt.Fprintf(&builder, "- Message signing call: %.1f ms\n\n", supplement.SupportingAveragesMS.MessageSigningMS)
	builder.WriteString("The two high-grinding profiles are experimental variable-time operating points; the reported median and MAD do not provide a deployment tail bound. The fixed campaign does not measure asymptotic scaling. All measurements retain the CROM, proof-only claim boundary.\n")
	return builder.String()
}

func timingStatistic(runs []timingRun, selectValue func(timingRun) float64) statistic {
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

func median(sorted []float64) float64 {
	middle := len(sorted) / 2
	if len(sorted)%2 != 0 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}

func formatMS(value statistic) string {
	return fmt.Sprintf("%.1f ± %.1f ms", value.Median, value.MAD)
}

func formatKB(value statistic) string {
	return fmt.Sprintf("%.3f ± %.3f KB", value.Median/1000, value.MAD/1000)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return artifactio.WriteFile(path, append(data, '\n'), 0o644, artifactio.Replace)
}

func digestBytes(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

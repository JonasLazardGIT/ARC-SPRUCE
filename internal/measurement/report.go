// Package measurement records bounded, fresh-process profile benchmarks. It
// never participates in transcript construction.
package measurement

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"runtime"
	"sort"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/paperinfo"
)

const (
	Schema            = "spruce.benchmark-report"
	maxReportBytes    = 16 << 20
	maxRuns           = 9
	defaultRunLimit   = 120 * time.Second
	defaultTotalLimit = 180 * time.Second
)

var (
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitPattern = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

type Source struct {
	Commit      string `json:"commit"`
	Digest      string `json:"digest"`
	GitModified bool   `json:"git_modified"`
}

type Machine struct {
	Digest      string `json:"digest"`
	Description string `json:"description"`
}

type Backend struct {
	BuildMode       string `json:"build_mode"`
	SHA3            string `json:"sha3"`
	Formal          string `json:"formal_evaluation"`
	DECSLeaves      string `json:"decs_leaves"`
	LeafBatchWidth  int    `json:"leaf_batch_width"`
	LeafChunkLeaves int    `json:"leaf_chunk_leaves"`
	FallbackPolicy  string `json:"fallback_policy"`
}

type CanonicalSizes struct {
	IssuanceProofBytes int `json:"issuance_proof_bytes"`
	ShowingProofBytes  int `json:"showing_proof_bytes"`
	PresentationBytes  int `json:"presentation_bytes"`
}

type LeafCounters struct {
	NativeBatches    int64 `json:"native_batches"`
	ScalarTailLeaves int64 `json:"scalar_tail_leaves"`
	FallbackCommits  int64 `json:"fallback_commits"`
}

type BackendCounters struct {
	Issuance LeafCounters `json:"issuance"`
	Showing  LeafCounters `json:"showing"`
}

// Run retains exact measured values; the text renderer uses only the robust
// summaries derived from these samples.
type Run struct {
	Run                                int               `json:"run"`
	Verified                           bool              `json:"verified"`
	SetupMS                            float64           `json:"setup_ms"`
	KeyGenerationMS                    float64           `json:"key_generation_ms"`
	MessageSigningMS                   float64           `json:"message_signing_ms"`
	IssuanceConstructionMS             float64           `json:"issuance_construction_ms"`
	IssuanceVerificationMS             float64           `json:"issuance_verification_ms"`
	ShowingPreparationMS               float64           `json:"showing_preparation_ms"`
	ShowingConstructionMS              float64           `json:"showing_construction_ms"`
	ShowingSelfVerificationMS          float64           `json:"showing_self_verification_ms"`
	ShowingCanonicalEncodeMS           float64           `json:"showing_canonical_encode_ms"`
	ShowingCanonicalDecodeMS           float64           `json:"showing_canonical_decode_ms"`
	ShowingCanonicalSelfVerificationMS float64           `json:"showing_canonical_self_verification_ms"`
	ShowingExternalVerificationMS      float64           `json:"showing_external_verification_ms"`
	AllocatedBytes                     uint64            `json:"allocated_bytes"`
	Allocations                        uint64            `json:"allocations"`
	PeakRSSBytes                       uint64            `json:"peak_rss_bytes"`
	CanonicalSizes                     CanonicalSizes    `json:"canonical_sizes"`
	BackendCounters                    BackendCounters   `json:"backend_counters"`
	ArtifactHashes                     map[string]string `json:"artifact_hashes"`
}

type Statistic struct {
	Median float64 `json:"median"`
	MAD    float64 `json:"mad"`
}

type Summary struct {
	SetupMS                            Statistic `json:"setup_ms"`
	KeyGenerationMS                    Statistic `json:"key_generation_ms"`
	MessageSigningMS                   Statistic `json:"message_signing_ms"`
	IssuanceConstructionMS             Statistic `json:"issuance_construction_ms"`
	IssuanceVerificationMS             Statistic `json:"issuance_verification_ms"`
	ShowingPreparationMS               Statistic `json:"showing_preparation_ms"`
	ShowingConstructionMS              Statistic `json:"showing_construction_ms"`
	ShowingSelfVerificationMS          Statistic `json:"showing_self_verification_ms"`
	ShowingCanonicalEncodeMS           Statistic `json:"showing_canonical_encode_ms"`
	ShowingCanonicalDecodeMS           Statistic `json:"showing_canonical_decode_ms"`
	ShowingCanonicalSelfVerificationMS Statistic `json:"showing_canonical_self_verification_ms"`
	ShowingExternalVerificationMS      Statistic `json:"showing_external_verification_ms"`
	AllocatedBytes                     Statistic `json:"allocated_bytes"`
	Allocations                        Statistic `json:"allocations"`
	PeakRSSBytes                       Statistic `json:"peak_rss_bytes"`
	IssuanceProofBytes                 Statistic `json:"issuance_proof_bytes"`
	ShowingProofBytes                  Statistic `json:"showing_proof_bytes"`
	PresentationBytes                  Statistic `json:"presentation_bytes"`
}

type Report struct {
	Schema           string                      `json:"schema"`
	Paper            paperinfo.Reference         `json:"paper"`
	ProfileID        credential.ProfileID        `json:"profile_id"`
	SecurityTarget   credential.SecurityTarget   `json:"security_target"`
	OptimizationGoal credential.OptimizationGoal `json:"optimization_goal"`
	ManifestDigest   string                      `json:"manifest_digest"`
	RecordedAt       string                      `json:"recorded_at"`
	Source           Source                      `json:"source"`
	BuildDigest      string                      `json:"build_digest"`
	Machine          Machine                     `json:"machine"`
	GoVersion        string                      `json:"go_version"`
	Backend          Backend                     `json:"backend"`
	Workers          int                         `json:"workers"`
	Execution        string                      `json:"execution"`
	Runs             []Run                       `json:"runs"`
	Summary          Summary                     `json:"summary"`
}

func (report Report) validate() error {
	if report.Schema != Schema {
		return fmt.Errorf("unsupported benchmark report identity")
	}
	if !validPaperReference(report.Paper) {
		return fmt.Errorf("benchmark paper identity is invalid")
	}
	profile, ok := credential.LookupProfile(report.ProfileID)
	if !ok || profile.Target != report.SecurityTarget || profile.Goal != report.OptimizationGoal {
		return fmt.Errorf("benchmark profile identity is not retained")
	}
	digest, err := credential.ProfileManifestDigest(profile)
	if err != nil || digest != report.ManifestDigest {
		return fmt.Errorf("benchmark manifest digest is not retained")
	}
	if _, err := time.Parse(time.RFC3339Nano, report.RecordedAt); err != nil {
		return fmt.Errorf("benchmark recorded_at is not RFC 3339: %w", err)
	}
	if !commitPattern.MatchString(report.Source.Commit) || !isDigest(report.Source.Digest) || !isDigest(report.BuildDigest) || !isDigest(report.Machine.Digest) {
		return fmt.Errorf("benchmark source, build, or machine identity is malformed")
	}
	if report.Machine.Description == "" || report.GoVersion == "" || report.Workers < 1 || report.Workers > 64 || report.Execution != "fresh-process-lifecycle" {
		return fmt.Errorf("benchmark runtime identity is incomplete")
	}
	if err := validateBackend(report.Backend); err != nil {
		return err
	}
	if len(report.Runs) < 1 || len(report.Runs) > maxRuns {
		return fmt.Errorf("benchmark runs=%d outside [1,%d]", len(report.Runs), maxRuns)
	}
	for index, run := range report.Runs {
		if err := validateRun(run, index+1, profile, report.Backend); err != nil {
			return fmt.Errorf("benchmark run %d: %w", index+1, err)
		}
	}
	if report.Summary != summarizeRuns(report.Runs) {
		return fmt.Errorf("benchmark summary does not match its runs")
	}
	return nil
}

func validPaperReference(reference paperinfo.Reference) bool {
	return reference.Title == paperinfo.PaperTitle &&
		len(reference.Sections) == 2 && reference.Sections[0] == paperinfo.Section5 && reference.Sections[1] == paperinfo.Section6 &&
		reference.ImplementationScope == paperinfo.ImplementationScope && reference.MeasurementScope == paperinfo.LiveMeasurementScope
}

func validateBackend(backend Backend) error {
	if backend.SHA3 == "" || backend.Formal == "" || backend.DECSLeaves == "" || backend.LeafBatchWidth < 1 || backend.LeafChunkLeaves < 1 {
		return fmt.Errorf("benchmark backend identity is incomplete")
	}
	switch backend.BuildMode {
	case "portable":
		if backend.Formal != "scalar-u64" || backend.DECSLeaves != "go-scalar-shake256" || backend.LeafBatchWidth != 1 {
			return fmt.Errorf("portable benchmark reports a non-portable formal or leaf backend")
		}
	case "native-arm64":
		if backend.SHA3 != "arm64-sha3" || backend.Formal != "arm64-neon-u32x4" || backend.DECSLeaves != "arm64-neon+xkcp-shake256x4" || backend.LeafBatchWidth != 4 {
			return fmt.Errorf("native benchmark does not report the accepted ARM64 backend identity")
		}
	default:
		return fmt.Errorf("unsupported benchmark build mode %q", backend.BuildMode)
	}
	return nil
}

func validateRun(run Run, index int, profile credential.Profile, backend Backend) error {
	if run.Run != index || !run.Verified {
		return fmt.Errorf("run index or verification status is invalid")
	}
	values := []float64{
		run.SetupMS, run.KeyGenerationMS, run.MessageSigningMS,
		run.IssuanceConstructionMS, run.IssuanceVerificationMS,
		run.ShowingPreparationMS, run.ShowingConstructionMS, run.ShowingSelfVerificationMS,
		run.ShowingCanonicalEncodeMS, run.ShowingCanonicalDecodeMS,
		run.ShowingCanonicalSelfVerificationMS, run.ShowingExternalVerificationMS,
	}
	for _, value := range values {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return fmt.Errorf("invalid duration")
		}
	}
	if run.IssuanceConstructionMS == 0 || run.IssuanceVerificationMS == 0 || run.ShowingPreparationMS == 0 || run.ShowingConstructionMS == 0 || run.ShowingExternalVerificationMS == 0 {
		return fmt.Errorf("paper-aligned timing boundary is missing")
	}
	sizes := run.CanonicalSizes
	if sizes.IssuanceProofBytes <= 0 || sizes.ShowingProofBytes <= 0 || sizes.PresentationBytes <= 0 ||
		sizes.IssuanceProofBytes > profile.SizeMaxima.IssuanceProofBytes ||
		sizes.ShowingProofBytes > profile.SizeMaxima.ShowingProofBytes ||
		sizes.PresentationBytes > profile.SizeMaxima.PresentationBytes {
		return fmt.Errorf("canonical size is missing or exceeds the retained maximum")
	}
	if run.AllocatedBytes == 0 || run.Allocations == 0 || len(run.ArtifactHashes) == 0 {
		return fmt.Errorf("process or artifact measurements are missing")
	}
	for name, digest := range run.ArtifactHashes {
		if name == "" || !isDigest(digest) {
			return fmt.Errorf("artifact hash %q is malformed", name)
		}
	}
	for phase, counters := range map[string]LeafCounters{"issuance": run.BackendCounters.Issuance, "showing": run.BackendCounters.Showing} {
		if counters.NativeBatches < 0 || counters.ScalarTailLeaves < 0 || counters.FallbackCommits < 0 {
			return fmt.Errorf("%s backend counters are negative", phase)
		}
		if backend.BuildMode == "native-arm64" && (counters.NativeBatches == 0 || counters.FallbackCommits != 0) {
			return fmt.Errorf("%s native leaf kernel was not used without fallback", phase)
		}
		if backend.BuildMode == "portable" && (counters.NativeBatches != 0 || counters.FallbackCommits != 0) {
			return fmt.Errorf("%s portable backend counters are inconsistent", phase)
		}
	}
	return nil
}

func summarizeRuns(runs []Run) Summary {
	values := func(selectValue func(Run) float64) Statistic {
		observations := make([]float64, len(runs))
		for index, run := range runs {
			observations[index] = selectValue(run)
		}
		return summarize(observations)
	}
	return Summary{
		SetupMS:                            values(func(run Run) float64 { return run.SetupMS }),
		KeyGenerationMS:                    values(func(run Run) float64 { return run.KeyGenerationMS }),
		MessageSigningMS:                   values(func(run Run) float64 { return run.MessageSigningMS }),
		IssuanceConstructionMS:             values(func(run Run) float64 { return run.IssuanceConstructionMS }),
		IssuanceVerificationMS:             values(func(run Run) float64 { return run.IssuanceVerificationMS }),
		ShowingPreparationMS:               values(func(run Run) float64 { return run.ShowingPreparationMS }),
		ShowingConstructionMS:              values(func(run Run) float64 { return run.ShowingConstructionMS }),
		ShowingSelfVerificationMS:          values(func(run Run) float64 { return run.ShowingSelfVerificationMS }),
		ShowingCanonicalEncodeMS:           values(func(run Run) float64 { return run.ShowingCanonicalEncodeMS }),
		ShowingCanonicalDecodeMS:           values(func(run Run) float64 { return run.ShowingCanonicalDecodeMS }),
		ShowingCanonicalSelfVerificationMS: values(func(run Run) float64 { return run.ShowingCanonicalSelfVerificationMS }),
		ShowingExternalVerificationMS:      values(func(run Run) float64 { return run.ShowingExternalVerificationMS }),
		AllocatedBytes:                     values(func(run Run) float64 { return float64(run.AllocatedBytes) }),
		Allocations:                        values(func(run Run) float64 { return float64(run.Allocations) }),
		PeakRSSBytes:                       values(func(run Run) float64 { return float64(run.PeakRSSBytes) }),
		IssuanceProofBytes:                 values(func(run Run) float64 { return float64(run.CanonicalSizes.IssuanceProofBytes) }),
		ShowingProofBytes:                  values(func(run Run) float64 { return float64(run.CanonicalSizes.ShowingProofBytes) }),
		PresentationBytes:                  values(func(run Run) float64 { return float64(run.CanonicalSizes.PresentationBytes) }),
	}
}

func summarize(values []float64) Statistic {
	if len(values) == 0 {
		return Statistic{}
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	medianValue := median(sorted)
	deviations := make([]float64, len(sorted))
	for index, value := range sorted {
		deviations[index] = math.Abs(value - medianValue)
	}
	sort.Float64s(deviations)
	return Statistic{Median: medianValue, MAD: median(deviations)}
}

func median(sorted []float64) float64 {
	middle := len(sorted) / 2
	if len(sorted)%2 != 0 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}

func isDigest(value string) bool { return sha256Pattern.MatchString(value) }

func machineIdentity() Machine {
	description := fmt.Sprintf("%s/%s · %d CPUs · GOMAXPROCS=%d", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.GOMAXPROCS(0))
	digest := sha256.Sum256([]byte(description))
	return Machine{Digest: hex.EncodeToString(digest[:]), Description: description}
}

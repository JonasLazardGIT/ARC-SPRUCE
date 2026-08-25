package measurement

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/artifactio"
	"arc-spruce.invalid/artifact/internal/buildinfo"
	"arc-spruce.invalid/artifact/internal/paperinfo"
	"arc-spruce.invalid/artifact/internal/strictjson"
	"arc-spruce.invalid/artifact/workflow"
)

// Service runs fresh-process lifecycle measurements under fixed deadlines.
type Service struct {
	now        func() time.Time
	perRun     time.Duration
	totalLimit time.Duration
	executable func() (string, error)
	makeReport func(context.Context, credential.Profile, int) (Report, error)
	runChild   func(context.Context, credential.ProfileID, string, int) (childObservation, error)
}

func New() *Service {
	service := &Service{
		now: time.Now, perRun: defaultRunLimit, totalLimit: defaultTotalLimit,
		executable: os.Executable,
	}
	service.makeReport = service.newReport
	service.runChild = service.runProfileChild
	return service
}

type Request struct {
	ProfileID credential.ProfileID
	Workspace string
	Runs      int
	Workers   int
	Progress  func(completed, total int)
}

type Result struct {
	OutputDir  string `json:"output_dir"`
	ReportPath string `json:"report"`
	Status     string `json:"status"`
	Report     Report `json:"benchmark"`
}

func (service *Service) Benchmark(ctx context.Context, request Request) (Result, error) {
	if service == nil || service.makeReport == nil || service.runChild == nil {
		return Result{}, fmt.Errorf("measurement service is nil")
	}
	if ctx == nil {
		return Result{}, fmt.Errorf("benchmark context is nil")
	}
	if service.perRun <= 0 || service.totalLimit <= 0 {
		return Result{}, fmt.Errorf("benchmark deadlines must be positive")
	}
	profile, ok := credential.LookupProfile(request.ProfileID)
	if !ok {
		return Result{}, fmt.Errorf("unknown profile %q", request.ProfileID)
	}
	if request.Runs < 1 || request.Runs > maxRuns {
		return Result{}, fmt.Errorf("runs=%d outside [1,%d]", request.Runs, maxRuns)
	}
	workers := request.Workers
	if workers == 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers < 1 || workers > 64 {
		return Result{}, fmt.Errorf("workers=%d outside [0,64]", request.Workers)
	}
	root, reportPath, err := measurementPaths(request.Workspace)
	if err != nil {
		return Result{}, err
	}
	overall, cancelOverall := context.WithTimeout(ctx, service.totalLimit)
	defer cancelOverall()
	report, err := service.makeReport(overall, profile, workers)
	if err != nil {
		return Result{}, err
	}
	if existing, readErr := readReportIfPresent(reportPath); readErr == nil {
		if !sameMeasurementIdentity(existing, report) {
			return Result{}, fmt.Errorf("existing benchmark report has a different profile or runtime identity")
		}
		if len(existing.Runs) > request.Runs {
			return Result{}, fmt.Errorf("existing report has %d runs, requested %d", len(existing.Runs), request.Runs)
		}
		report = existing
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return Result{}, readErr
	}
	for index := len(report.Runs) + 1; index <= request.Runs; index++ {
		runContext, cancelRun := context.WithTimeout(overall, service.perRun)
		runWorkspace, pathErr := reserveRunWorkspace(root, index)
		if pathErr != nil {
			cancelRun()
			return Result{}, pathErr
		}
		observation, runErr := service.runChild(runContext, profile.ID, runWorkspace, workers)
		cancelRun()
		if runErr != nil {
			return Result{}, fmt.Errorf("benchmark run %d: %w", index, runErr)
		}
		report.Runs = append(report.Runs, measurementRun(index, observation.result, observation.peakRSSBytes))
		report.Summary = summarizeRuns(report.Runs)
		if err := writeReport(reportPath, report); err != nil {
			return Result{}, fmt.Errorf("checkpoint benchmark run %d: %w", index, err)
		}
		if request.Progress != nil {
			request.Progress(index, request.Runs)
		}
	}
	return Result{OutputDir: root, ReportPath: reportPath, Status: "verified", Report: report}, nil
}

func (service *Service) newReport(ctx context.Context, profile credential.Profile, workers int) (Report, error) {
	release, err := buildinfo.Read(ctx)
	if err != nil {
		return Report{}, err
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return Report{}, err
	}
	return Report{
		Schema: Schema, Paper: paperinfo.NewReference([]string{paperinfo.Section5, paperinfo.Section6}, paperinfo.LiveMeasurementScope), ProfileID: profile.ID,
		SecurityTarget: profile.Target, OptimizationGoal: profile.Goal, ManifestDigest: manifestDigest,
		RecordedAt:  service.now().UTC().Format(time.RFC3339Nano),
		Source:      Source{Commit: release.ReleaseCommit, Digest: release.SourceDigest, GitModified: release.Dirty},
		BuildDigest: release.BuildDigest, Machine: machineIdentity(), GoVersion: runtime.Version(),
		Backend: Backend{
			BuildMode: release.BuildMode, SHA3: release.SHA3Backend, Formal: release.FormalEvaluationBackend,
			DECSLeaves: release.DECSLeafBackend, LeafBatchWidth: release.DECSLeafBatchWidth,
			LeafChunkLeaves: release.DECSChunkLeaves, FallbackPolicy: release.NativeFallbackPolicy,
		},
		Workers: workers, Execution: "fresh-process-lifecycle",
	}, nil
}

func measurementRun(index int, result ProfileRunObservation, peakRSS uint64) Run {
	hashes := make(map[string]string, len(result.ArtifactHashes))
	for name, digest := range result.ArtifactHashes {
		hashes[name] = digest
	}
	return Run{
		Run: index, Verified: result.Issuance.Status == "pass" && result.Showing.Status == "pass" && result.Security.ReplayRejected && result.Security.TamperRejected,
		SetupMS: result.SetupMS, KeyGenerationMS: result.KeyGenerationMS, MessageSigningMS: result.MessageSigningMS,
		IssuanceConstructionMS:             result.Issuance.ComponentsMS["proof_core"],
		IssuanceVerificationMS:             result.Issuance.ComponentsMS["proof_verification_core"],
		ShowingPreparationMS:               result.Showing.ComponentsMS["proof_prepare"],
		ShowingConstructionMS:              result.Showing.ComponentsMS["proof_core"],
		ShowingSelfVerificationMS:          result.Showing.ComponentsMS["proof_self_verification"],
		ShowingCanonicalEncodeMS:           result.Showing.ComponentsMS["canonical_encode"],
		ShowingCanonicalDecodeMS:           result.Showing.ComponentsMS["canonical_decode"],
		ShowingCanonicalSelfVerificationMS: result.Showing.ComponentsMS["canonical_self_verification"],
		ShowingExternalVerificationMS:      result.Showing.ComponentsMS["external_verifier_total"],
		AllocatedBytes:                     result.AllocatedBytes, Allocations: result.Allocations, PeakRSSBytes: peakRSS,
		CanonicalSizes:  CanonicalSizes{IssuanceProofBytes: result.Issuance.ProofBytes, ShowingProofBytes: result.Showing.ProofBytes, PresentationBytes: result.PresentationBytes},
		BackendCounters: BackendCounters{Issuance: leafCounters(result.Issuance.Counters), Showing: leafCounters(result.Showing.Counters)},
		ArtifactHashes:  hashes,
	}
}

func leafCounters(values map[string]int64) LeafCounters {
	return LeafCounters{
		NativeBatches: values["decs.native_batches"], ScalarTailLeaves: values["decs.scalar_tail_leaves"],
		FallbackCommits: values["decs.fallback_commits"],
	}
}

type childObservation struct {
	result       ProfileRunObservation
	peakRSSBytes uint64
}

type childEnvelope struct {
	Schema  string                `json:"schema"`
	Command string                `json:"command"`
	Status  string                `json:"status"`
	Data    ProfileRunObservation `json:"data"`
	Report  string                `json:"report"`
}

func (service *Service) runProfileChild(ctx context.Context, profileID credential.ProfileID, workspace string, workers int) (childObservation, error) {
	if ctx == nil {
		return childObservation{}, fmt.Errorf("profile child context is nil")
	}
	executable, err := service.executable()
	if err != nil {
		return childObservation{}, fmt.Errorf("locate spruce executable: %w", err)
	}
	args := []string{"_lifecycle-child", "--profile", string(profileID), "--workspace", workspace, "--workers", fmt.Sprint(workers)}
	command := exec.CommandContext(ctx, executable, args...)
	stdout := newCappedBuffer(1 << 20)
	stderr := newCappedBuffer(64 << 10)
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return childObservation{}, ctxErr
		}
		message := strings.TrimSpace(stderr.String())
		if stderr.truncated {
			message += " [truncated]"
		}
		if message == "" {
			message = err.Error()
		}
		return childObservation{}, fmt.Errorf("profile child failed: %s", compactChildError(message))
	}
	if stdout.truncated {
		return childObservation{}, fmt.Errorf("profile child output exceeds %d bytes", stdout.limit)
	}
	var envelope childEnvelope
	if err := strictjson.Decode(stdout.Bytes(), &envelope); err != nil {
		return childObservation{}, fmt.Errorf("decode profile child result: %w", err)
	}
	if envelope.Schema != "spruce.cli" || envelope.Command != "measurement.lifecycle" || envelope.Status != "pass" {
		return childObservation{}, fmt.Errorf("profile child returned an unexpected result envelope")
	}
	if err := validateChildObservation(envelope.Data, profileID, workspace); err != nil {
		return childObservation{}, err
	}
	return childObservation{result: envelope.Data, peakRSSBytes: processPeakRSSBytes(command.ProcessState)}, nil
}

func validateChildObservation(observation ProfileRunObservation, profileID credential.ProfileID, workspace string) error {
	profile, ok := credential.LookupProfile(profileID)
	if !ok {
		return fmt.Errorf("profile child expected an unknown profile %q", profileID)
	}
	digest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return err
	}
	if observation.ProfileID != profileID || observation.ManifestDigest != digest {
		return fmt.Errorf("profile child returned a mismatched profile identity")
	}
	if observation.Issuance.Status != "pass" || observation.Showing.Status != "pass" ||
		observation.Security.Model != string(profile.ThreatModel.ROM) || observation.Security.ClaimScope != string(profile.ClaimScope) ||
		!observation.Security.ReplayRejected || !observation.Security.TamperRejected {
		return fmt.Errorf("profile child returned an incomplete lifecycle result")
	}
	if observation.KeyGenerationMS <= 0 || observation.MessageSigningMS <= 0 || observation.KeyGenerationMS > observation.SetupMS ||
		observation.MessageSigningMS > observation.Issuance.ComponentsMS["issuer_operation_total"] {
		return fmt.Errorf("profile child returned invalid key-generation or signing timings")
	}
	for phaseName, phase := range map[string]workflow.PhaseSummary{"issuance": observation.Issuance, "showing": observation.Showing} {
		if phase.Metadata["decs.leaf_backend"] == "" || phase.Metadata["decs.formal_backend"] == "" {
			return fmt.Errorf("profile child returned incomplete %s backend evidence", phaseName)
		}
		if strings.HasPrefix(phase.Metadata["decs.leaf_backend"], "arm64-") &&
			(phase.Counters["decs.native_batches"] <= 0 || phase.Counters["decs.fallback_commits"] != 0) {
			return fmt.Errorf("profile child returned invalid %s native backend counters", phaseName)
		}
	}
	wantWorkspace, err := filepath.Abs(workspace)
	if err != nil {
		return err
	}
	gotWorkspace, err := filepath.Abs(observation.OutputDir)
	if err != nil || filepath.Clean(gotWorkspace) != filepath.Clean(wantWorkspace) {
		return fmt.Errorf("profile child returned a mismatched workspace")
	}
	if len(observation.Artifacts) == 0 || len(observation.ArtifactHashes) != len(observation.Artifacts) {
		return fmt.Errorf("profile child returned incomplete artifact hashes")
	}
	for name := range observation.Artifacts {
		if !isDigest(observation.ArtifactHashes[name]) {
			return fmt.Errorf("profile child returned a malformed %q artifact hash", name)
		}
	}
	return nil
}

type cappedBuffer struct {
	bytes.Buffer
	limit     int
	truncated bool
}

func newCappedBuffer(limit int) cappedBuffer { return cappedBuffer{limit: limit} }

func (buffer *cappedBuffer) Write(data []byte) (int, error) {
	length := len(data)
	remaining := buffer.limit - buffer.Len()
	if remaining <= 0 {
		buffer.truncated = buffer.truncated || length != 0
		return length, nil
	}
	if len(data) > remaining {
		data = data[:remaining]
		buffer.truncated = true
	}
	_, _ = buffer.Buffer.Write(data)
	return length, nil
}

func compactChildError(message string) string {
	message = strings.Join(strings.Fields(message), " ")
	const limit = 240
	runes := []rune(message)
	if len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return message
}

func reserveRunWorkspace(root string, run int) (string, error) {
	parent := filepath.Join(root, "benchmark-runs")
	if err := ensureDirectory(parent, 0o700); err != nil {
		return "", err
	}
	for attempt := 1; attempt <= 999; attempt++ {
		path := filepath.Join(parent, fmt.Sprintf("run-%02d-attempt-%03d", run, attempt))
		if err := os.Mkdir(path, 0o700); err == nil {
			return path, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("reserve benchmark workspace: %w", err)
		}
	}
	return "", fmt.Errorf("benchmark run %d has too many incomplete attempts", run)
}

func measurementPaths(root string) (string, string, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return "", "", fmt.Errorf("benchmark workspace is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", "", err
	}
	if err := ensureDirectory(abs, 0o700); err != nil {
		return "", "", err
	}
	if err := ensureDirectory(filepath.Join(abs, "reports"), 0o755); err != nil {
		return "", "", err
	}
	return abs, filepath.Join(abs, "reports", "benchmark.json"), nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("benchmark path is not a directory: %s", path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(path, mode)
}

func writeReport(path string, report Report) error {
	if err := report.validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return artifactio.WriteFile(path, append(data, '\n'), 0o644, artifactio.Replace)
}

func readReportIfPresent(path string) (Report, error) { return readReport(path) }

func readReport(path string) (Report, error) {
	data, err := artifactio.ReadRegularFile(path, maxReportBytes)
	if err != nil {
		return Report{}, err
	}
	var report Report
	if err := strictjson.Decode(data, &report); err != nil {
		return Report{}, fmt.Errorf("strict benchmark report decode: %w", err)
	}
	if err := report.validate(); err != nil {
		return Report{}, err
	}
	return report, nil
}

func sameMeasurementIdentity(left, right Report) bool {
	return left.Schema == right.Schema && validPaperReference(left.Paper) && validPaperReference(right.Paper) && left.ProfileID == right.ProfileID &&
		left.SecurityTarget == right.SecurityTarget && left.OptimizationGoal == right.OptimizationGoal && left.ManifestDigest == right.ManifestDigest &&
		left.Source == right.Source && left.BuildDigest == right.BuildDigest && left.Machine == right.Machine && left.GoVersion == right.GoVersion &&
		left.Backend == right.Backend && left.Workers == right.Workers && left.Execution == right.Execution
}

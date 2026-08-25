package measurement

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/workflow"
)

func testMeasurementService(t *testing.T, run func(context.Context, credential.ProfileID, string, int) (childObservation, error)) *Service {
	t.Helper()
	service := New()
	service.now = func() time.Time { return time.Unix(1, 0).UTC() }
	service.perRun = 50 * time.Millisecond
	service.totalLimit = 250 * time.Millisecond
	service.makeReport = func(_ context.Context, profile credential.Profile, workers int) (Report, error) {
		report := validReport(t)
		report.ProfileID, report.SecurityTarget, report.OptimizationGoal = profile.ID, profile.Target, profile.Goal
		digest, err := credential.ProfileManifestDigest(profile)
		if err != nil {
			return Report{}, err
		}
		report.ManifestDigest, report.Workers, report.Runs, report.Summary = digest, workers, nil, Summary{}
		return report, nil
	}
	service.runChild = run
	return service
}

func successfulChild(t *testing.T, profileID credential.ProfileID, workspace string) childObservation {
	t.Helper()
	profile, ok := credential.LookupProfile(profileID)
	if !ok {
		t.Fatalf("missing test profile %q", profileID)
	}
	digest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	leafMetadata := map[string]string{"decs.leaf_backend": "go-scalar-shake256", "decs.formal_backend": "scalar-u64"}
	return childObservation{
		result: ProfileRunObservation{
			RunProfileResult: workflow.RunProfileResult{
				ProfileID: profileID, ManifestDigest: digest, SetupMS: 10, KeyGenerationMS: 1, MessageSigningMS: 2,
				Issuance: workflow.PhaseSummary{
					Status: "pass", ProvingMS: 2, VerificationMS: 3, ProofBytes: 4,
					ComponentsMS: map[string]float64{"proof_core": 2, "proof_verification_core": 3, "issuer_operation_total": 3},
					Metadata:     leafMetadata,
				},
				Showing: workflow.PhaseSummary{
					Status: "pass", ProvingMS: 5, VerificationMS: 6, ProofBytes: 7,
					ComponentsMS: map[string]float64{
						"proof_prepare": 1, "proof_core": 4, "proof_self_verification": 1,
						"canonical_encode": 1, "canonical_decode": 1, "canonical_self_verification": 1,
						"external_verifier_total": 6,
					},
					Metadata: leafMetadata,
				},
				Security: workflow.SecuritySummary{
					Model: string(profile.ThreatModel.ROM), ClaimScope: string(profile.ClaimScope),
					ReplayRejected: true, TamperRejected: true,
				},
				PresentationBytes: 8,
				Artifacts:         map[string]string{"presentation": filepath.Join(workspace, "presentation.bin")},
				OutputDir:         workspace,
			},
			AllocatedBytes: 9, Allocations: 10,
			ArtifactHashes: map[string]string{"presentation": "1111111111111111111111111111111111111111111111111111111111111111"},
		},
		peakRSSBytes: 11,
	}
}

func TestBenchmarkCheckpointsAndResumesFreshProcesses(t *testing.T) {
	workspace := t.TempDir()
	calls := 0
	service := testMeasurementService(t, func(_ context.Context, profileID credential.ProfileID, runWorkspace string, _ int) (childObservation, error) {
		calls++
		if calls == 2 {
			return childObservation{}, errors.New("injected failure")
		}
		return successfulChild(t, profileID, runWorkspace), nil
	})
	request := Request{ProfileID: "bq96-32-balanced", Workspace: workspace, Runs: 2, Workers: 1}
	if _, err := service.Benchmark(context.Background(), request); err == nil {
		t.Fatal("benchmark accepted an injected second-run failure")
	}
	report, err := readReport(filepath.Join(workspace, "reports", "benchmark.json"))
	if err != nil || len(report.Runs) != 1 {
		t.Fatalf("checkpoint report=%+v error=%v", report, err)
	}
	resumeCalls := 0
	resumed := testMeasurementService(t, func(_ context.Context, profileID credential.ProfileID, runWorkspace string, _ int) (childObservation, error) {
		resumeCalls++
		return successfulChild(t, profileID, runWorkspace), nil
	})
	result, err := resumed.Benchmark(context.Background(), request)
	if err != nil || resumeCalls != 1 || len(result.Report.Runs) != 2 || result.Status != "verified" {
		t.Fatalf("resume calls/result/error=%d/%+v/%v", resumeCalls, result, err)
	}
}

func TestChildObservationRequiresExactLifecycleIdentity(t *testing.T) {
	workspace := t.TempDir()
	observation := successfulChild(t, "bq96-32-balanced", workspace).result
	if err := validateChildObservation(observation, "bq96-32-balanced", workspace); err != nil {
		t.Fatal(err)
	}
	bad := observation
	bad.ManifestDigest = ""
	if err := validateChildObservation(bad, "bq96-32-balanced", workspace); err == nil {
		t.Fatal("wrong manifest was accepted")
	}
	bad = observation
	bad.Security.ReplayRejected = false
	if err := validateChildObservation(bad, "bq96-32-balanced", workspace); err == nil {
		t.Fatal("missing replay rejection was accepted")
	}
}

func TestBenchmarkBoundsEachChildAndWholeBatch(t *testing.T) {
	tests := []struct {
		name, boundary string
		perRun, total  time.Duration
	}{
		{"child", "child", 5 * time.Millisecond, 100 * time.Millisecond},
		{"overall", "overall", 100 * time.Millisecond, 5 * time.Millisecond},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := testMeasurementService(t, func(ctx context.Context, _ credential.ProfileID, _ string, _ int) (childObservation, error) {
				<-ctx.Done()
				return childObservation{}, ctx.Err()
			})
			service.perRun, service.totalLimit = test.perRun, test.total
			_, err := service.Benchmark(context.Background(), Request{ProfileID: "bq96-32-balanced", Workspace: t.TempDir(), Runs: 1, Workers: 1})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("deadline error=%v", err)
			}
		})
	}
}

func TestChildOutputBufferIsBounded(t *testing.T) {
	buffer := newCappedBuffer(4)
	if written, err := buffer.Write([]byte("abcdef")); err != nil || written != 6 || buffer.String() != "abcd" || !buffer.truncated {
		t.Fatalf("buffer=%q written=%d truncated=%t error=%v", buffer.String(), written, buffer.truncated, err)
	}
}

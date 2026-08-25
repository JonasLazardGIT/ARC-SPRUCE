package cli

import (
	"context"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/buildinfo"
	"arc-spruce.invalid/artifact/internal/measurement"
	"arc-spruce.invalid/artifact/internal/paperinfo"
	acceptedresults "arc-spruce.invalid/artifact/internal/results"
	"arc-spruce.invalid/artifact/workflow"
)

func TestRootHelpExactOutput(t *testing.T) {
	runner, _, _ := testRunner(t)
	want := `SPRUCE research artifact

Paper:
  ARC-SPRUCE: Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials

Implementation scope:
  Section 5 compiled hidden-nonce statement

Usage:
  spruce <group> <command> [options]
  spruce --version

Groups:
  profiles   Section 6 profiles, live runs, and benchmarks
  results    validate accepted Section 6 measurements
  issue      execute the Section 3 / Section 5 issuance stages
  show       execute the Section 4 / Section 5 presentation stages

Examples:
  spruce profiles list
  spruce profiles run --profile bq96-32-balanced --workspace work
  spruce help show create

Use "spruce help <group> [command]" or "spruce <group> --help" for help.`
	if got := runner.rootHelp(); got != want {
		t.Fatalf("root help changed:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestVersionExactOutput(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	runner.releaseInfo = func(context.Context) (buildinfo.Info, error) {
		return buildinfo.Info{
			ReleaseCommit: "0123456789abcdef0123456789abcdef01234567", Dirty: false,
			SourceDigest: strings.Repeat("a", 64), BuildDigest: strings.Repeat("b", 64),
			BuildMode: "portable", Workers: 4, SHA3Backend: "generic",
			FormalEvaluationBackend: "scalar-u64", DECSLeafBackend: "go-scalar-shake256",
			DECSLeafBatchWidth: 0, DECSChunkLeaves: 0, NativeFallbackPolicy: "not-compiled",
		}, nil
	}
	if code := runner.Run(context.Background(), []string{"--version"}); code != exitSuccess {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	want := `SPRUCE artifact build
Paper
  ARC-SPRUCE: Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials
Implementation scope
  Section 5 compiled hidden-nonce statement
Release
  commit                      0123456789abcdef0123456789abcdef01234567
  dirty                       false
  source digest
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  executable digest
    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
Build
  mode                        portable
  workers                     4
Backends
  SHA-3                       generic
  formal evaluation           scalar-u64
  DECS leaves                 go-scalar-shake256
  leaf batch / chunk          0 / 0
  fallback policy             not-compiled
`
	if got := stdout.String(); got != want {
		t.Fatalf("version output changed:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestProfileListExactOutput(t *testing.T) {
	engine, err := workflow.New(workflow.EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := engine.ListProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lines, err := profileListLines(profiles)
	if err != nil {
		t.Fatal(err)
	}
	want := `SPRUCE profiles · paper Section 6
Goals: size minimizes bytes · balanced trades size for time · speed minimizes time

BQ96-32 · 96-bit residual target; aggregate Q=2^32
  Goal            Profile ID                Max presentation
  size            bq96-32-size                     33.956 KB
  balanced        bq96-32-balanced                 35.057 KB
  speed           bq96-32-speed                    36.644 KB
  high-grinding*  bq96-32-high-grinding            31.222 KB

BQ96-96 · 96-bit residual target; aggregate Q=2^96
  Goal            Profile ID                Max presentation
  size            bq96-96-size                     54.157 KB
  balanced        bq96-96-balanced                 55.956 KB
  speed           bq96-96-speed                    59.795 KB

WF128 · 128-bit query work-factor target; no finite Q bound
  Goal            Profile ID                Max presentation
  size            wf128-size                       35.472 KB
  balanced        wf128-balanced                   36.584 KB
  speed           wf128-speed                      38.990 KB
  high-grinding*  wf128-high-grinding              32.694 KB

BQ128-64 · 128-bit residual target; aggregate Q=2^64
  Goal            Profile ID                Max presentation
  size            bq128-64-size                    53.333 KB
  balanced        bq128-64-balanced                55.124 KB
  speed           bq128-64-speed                   58.406 KB

BQ128-128 · 128-bit residual target; aggregate Q=2^128
  Goal            Profile ID                Max presentation
  size            bq128-128-size                   76.231 KB
  balanced        bq128-128-balanced               78.597 KB
  speed           bq128-128-speed                  84.099 KB

* High-grinding profiles are experimental variable-time operating points.
  Their grinding loops have no hard runtime bound.`
	assertExactLines(t, lines, want)
}

func TestLifecycleExactOutput(t *testing.T) {
	result := workflow.RunProfileResult{
		ProfileID: "wf128-speed", SetupMS: 12.3, KeyGenerationMS: 1214.5,
		MessageSigningMS: 281.5, PresentationBytes: 38604, OutputDir: "work/run",
		Issuance: workflow.PhaseSummary{Status: "pass", ProofBytes: 19699,
			ComponentsMS: map[string]float64{"proof_core": 45, "proof_verification_core": 129.7},
			Counters:     map[string]int64{"decs.native_batches": 10, "decs.scalar_tail_leaves": 1, "decs.fallback_commits": 0}},
		Showing: workflow.PhaseSummary{Status: "pass", ProofBytes: 38563,
			ComponentsMS: map[string]float64{
				"proof_prepare": 110.9, "proof_core": 173.2, "proof_self_verification": 1.1,
				"canonical_encode": .2, "canonical_decode": .3, "canonical_self_verification": 1.2,
				"external_verifier_total": 92.2,
			}, Counters: map[string]int64{"decs.native_batches": 20, "decs.scalar_tail_leaves": 2, "decs.fallback_commits": 0}},
		Security: workflow.SecuritySummary{Model: "CROM", ClaimScope: "proof-only", TamperRejected: true, ReplayRejected: true},
	}
	build := buildinfo.Info{BuildMode: "native-arm64", SHA3Backend: "arm64-sha3", FormalEvaluationBackend: "arm64-neon-u32x4", DECSLeafBackend: "arm64-neon+xkcp-shake256x4"}
	want := `SPRUCE live verified lifecycle · wf128-speed
Build                      native ARM64 · 15 workers
Paper scope                Section 5 compiled hidden-nonce statement
Timing boundary            Section 6 proof_prepare / proof_core split

Verification gates
  Issuance proof            PASS
  Showing proof             PASS
  Tamper rejection          PASS
  Replay rejection          PASS
  Security model            CROM
  Claim scope               proof-only

Operation                           Time
Issuance construction            45.0 ms
Issuance verification           129.7 ms
Showing cold preparation        110.9 ms
Showing construction            173.2 ms
Showing self-verification         1.1 ms
Presentation encoding             0.2 ms
Presentation decoding             0.3 ms
Canonical self-verification       1.2 ms
External verification            92.2 ms

Object                             Bytes   Decimal KB
Issuance proof                     19699       19.699
Showing proof                      38563       38.563
Complete presentation              38604       38.604

Supporting lifecycle
  Setup and key generation    12.3 ms
  Issuer key generation       1214.5 ms
  Message signing             281.5 ms

Backend
  SHA-3                       arm64-sha3
  Formal evaluation           arm64-neon-u32x4
  DECS leaves                 arm64-neon+xkcp-shake256x4
  Workers                     15
  Native leaf batches         issue 10 · show 20
  Scalar tail leaves          issue 1 · show 2
  Full fallback commits       issue 0 · show 0
  Workspace                   work/run

Live timings are a smoke measurement, not the accepted M5 Pro campaign.
Run ` + "`spruce results validate`" + ` for the accepted Section 6 measurements.`
	assertExactLines(t, runProfileLines(result, build, 15), want)
}

func TestBenchmarkExactOutput(t *testing.T) {
	report := measurement.Report{
		Schema: measurement.Schema, ProfileID: "wf128-speed", OptimizationGoal: credential.GoalSpeed,
		Paper:   paperinfo.NewReference([]string{paperinfo.Section5, paperinfo.Section6}, paperinfo.LiveMeasurementScope),
		Workers: 15, Backend: measurement.Backend{BuildMode: "native-arm64", SHA3: "arm64-sha3", Formal: "arm64-neon-u32x4", DECSLeaves: "arm64-neon+xkcp-shake256x4"},
		Runs: []measurement.Run{{Run: 1, Verified: true, BackendCounters: measurement.BackendCounters{
			Issuance: measurement.LeafCounters{NativeBatches: 10, ScalarTailLeaves: 1},
			Showing:  measurement.LeafCounters{NativeBatches: 20, ScalarTailLeaves: 2},
		}}},
		Summary: measurement.Summary{
			SetupMS: measurement.Statistic{Median: 12.3}, KeyGenerationMS: measurement.Statistic{Median: 1214.5}, MessageSigningMS: measurement.Statistic{Median: 281.5},
			IssuanceConstructionMS: measurement.Statistic{Median: 45, MAD: .4}, IssuanceVerificationMS: measurement.Statistic{Median: 129.7, MAD: .4},
			ShowingPreparationMS: measurement.Statistic{Median: 110.9, MAD: .7}, ShowingConstructionMS: measurement.Statistic{Median: 173.2, MAD: .7},
			ShowingSelfVerificationMS: measurement.Statistic{Median: 1.1, MAD: .1}, ShowingCanonicalEncodeMS: measurement.Statistic{Median: .2},
			ShowingCanonicalDecodeMS: measurement.Statistic{Median: .3}, ShowingCanonicalSelfVerificationMS: measurement.Statistic{Median: 1.2, MAD: .1},
			ShowingExternalVerificationMS: measurement.Statistic{Median: 92.2, MAD: .5},
			IssuanceProofBytes:            measurement.Statistic{Median: 19699}, ShowingProofBytes: measurement.Statistic{Median: 38563}, PresentationBytes: measurement.Statistic{Median: 38604},
		},
	}
	want := `SPRUCE live benchmark · wf128-speed
Build                      native ARM64 · 15 workers · 1 run
Paper scope                Section 5 compiled hidden-nonce statement
Measurement scope          live measurement; not accepted Section 6 evidence
Status                     PASS · every lifecycle verified

Operation                         Median        MAD
Issuance construction            45.0 ms     0.4 ms
Issuance verification           129.7 ms     0.4 ms
Showing cold preparation        110.9 ms     0.7 ms
Showing construction            173.2 ms     0.7 ms
Showing self-verification         1.1 ms     0.1 ms
Presentation encoding             0.2 ms     0.0 ms
Presentation decoding             0.3 ms     0.0 ms
Canonical self-verification       1.2 ms     0.1 ms
External verification            92.2 ms     0.5 ms

Object                             Bytes   Decimal KB
Issuance proof                     19699       19.699
Showing proof                      38563       38.563
Complete presentation              38604       38.604

Supporting lifecycle (median)
  Setup and key generation    12.3 ms
  Issuer key generation       1214.5 ms
  Message signing             281.5 ms

Backend
  SHA-3                       arm64-sha3
  Formal evaluation           arm64-neon-u32x4
  DECS leaves                 arm64-neon+xkcp-shake256x4
  Workers                     15
  Native leaf batches         30 total
  Scalar tail leaves          3 total
  Full fallback commits       0 total
  Report                      benchmark.json

Live timings are not the accepted M5 Pro campaign.
Run ` + "`spruce results validate`" + ` for the accepted Section 6 measurements.`
	assertExactLines(t, benchmarkLines(report, "benchmark.json"), want)
}

func TestStagedAndAcceptedValidationExactOutput(t *testing.T) {
	artifact := workflow.ArtifactResult{DurationMS: 12, Artifacts: map[string]string{"proof": "work/proof.json", "state": "work/state.json"}}
	assertExactLines(t, artifactLines("issue.prove", "construct the pre-sign proof", artifact), `SPRUCE construct the pre-sign proof: PASS
  Paper stage  Sections 3 and 5 · pre-sign proof
  time         12 ms
  proof     work/proof.json
  state     work/state.json`)
	assertExactLines(t, showCreateLines(workflow.PresentationResult{
		ProofBytes: 38563, PresentationBytes: 38604, PresentationPath: "work/presentation.json",
	}), `SPRUCE presentation: PASS
  Paper stage  Sections 4 and 5 · presentation construction
  proof        38.563 KB
  message      38.604 KB
  output       work/presentation.json`)
	assertExactLines(t, showVerifyLines(workflow.VerificationResult{DurationMS: 92.2}), `SPRUCE verification: PASS
  Paper stage  Sections 4 and 5 · presentation verification
  rate limit   PASS
  time         92 ms`)

	validation := acceptedresults.Validation{
		Profiles: 17, Runs: 119, TimingBoundarySupplement: "verified",
		SourceCommit: strings.Repeat("a", 40), AcceptedJSONSHA256: strings.Repeat("b", 64),
		CampaignManifestSHA256: strings.Repeat("c", 64),
	}
	assertExactLines(t, validationLines(validation), `SPRUCE Section 6 accepted results · PASS
Paper scope                 accepted Section 6 measurements
  Profiles                    17
  Lifecycles                  119
  Timing supplement           verified
  Source commit
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  Accepted JSON SHA-256
    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  Campaign manifest SHA-256
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
  results.md                  exact reproduction
  External reports            not supplied; aggregate evidence checked`)
}

func assertExactLines(t *testing.T, got []string, want string) {
	t.Helper()
	if actual := strings.Join(got, "\n"); actual != want {
		t.Fatalf("output changed:\n--- got ---\n%s\n--- want ---\n%s", actual, want)
	}
}

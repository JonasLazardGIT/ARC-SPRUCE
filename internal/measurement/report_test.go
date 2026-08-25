package measurement

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/paperinfo"
)

func validReport(t *testing.T) Report {
	t.Helper()
	profile, ok := credential.LookupProfile("bq96-32-balanced")
	if !ok {
		t.Fatal("missing test profile")
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("1", 64)
	run := Run{
		Run: 1, Verified: true,
		SetupMS: 1, KeyGenerationMS: 1, MessageSigningMS: 1,
		IssuanceConstructionMS: 1, IssuanceVerificationMS: 1,
		ShowingPreparationMS: 1, ShowingConstructionMS: 1, ShowingSelfVerificationMS: 1,
		ShowingCanonicalEncodeMS: 1, ShowingCanonicalDecodeMS: 1,
		ShowingCanonicalSelfVerificationMS: 1, ShowingExternalVerificationMS: 1,
		AllocatedBytes: 1, Allocations: 1,
		CanonicalSizes: CanonicalSizes{IssuanceProofBytes: 1, ShowingProofBytes: 2, PresentationBytes: 3},
		ArtifactHashes: map[string]string{"presentation": digest},
	}
	report := Report{
		Schema: Schema, Paper: paperinfo.NewReference([]string{paperinfo.Section5, paperinfo.Section6}, paperinfo.LiveMeasurementScope),
		ProfileID: profile.ID, SecurityTarget: profile.Target,
		OptimizationGoal: profile.Goal, ManifestDigest: manifestDigest,
		RecordedAt: time.Unix(1, 0).UTC().Format(time.RFC3339),
		Source:     Source{Commit: strings.Repeat("2", 40), Digest: digest}, BuildDigest: digest,
		Machine: Machine{Digest: digest, Description: "test machine"}, GoVersion: "go-test",
		Backend: Backend{BuildMode: "portable", SHA3: "generic", Formal: "scalar-u64", DECSLeaves: "go-scalar-shake256", LeafBatchWidth: 1, LeafChunkLeaves: 256, FallbackPolicy: "scalar-reference"},
		Workers: 1, Execution: "fresh-process-lifecycle", Runs: []Run{run},
	}
	report.Summary = summarizeRuns(report.Runs)
	return report
}

func TestBenchmarkReportIsStrictAndReadOnly(t *testing.T) {
	report := validReport(t)
	report.RecordedAt = "2026-08-13T12:34:56.123456789Z"
	path := filepath.Join(t.TempDir(), "benchmark.json")
	if err := writeReport(path, report); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := readReport(path)
	if err != nil || decoded.ProfileID != report.ProfileID {
		t.Fatalf("decoded=%+v error=%v", decoded, err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("read-only validation changed the report")
	}
	var raw map[string]any
	if err := json.Unmarshal(before, &raw); err != nil {
		t.Fatal(err)
	}
	raw["unknown"] = true
	bad, _ := json.Marshal(raw)
	if err := os.WriteFile(path, bad, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(path); err == nil {
		t.Fatal("unknown report field was accepted")
	}
}

func TestBenchmarkReportRejectsIdentityAndBoundaryFailures(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Report)
	}{
		{"manifest", func(report *Report) { report.ManifestDigest = strings.Repeat("a", 64) }},
		{"paper", func(report *Report) { report.Paper.MeasurementScope = paperinfo.AcceptedResultsScope }},
		{"combined boundary only", func(report *Report) { report.Runs[0].ShowingPreparationMS = 0 }},
		{"unverified", func(report *Report) { report.Runs[0].Verified = false }},
		{"portable native counters", func(report *Report) { report.Runs[0].BackendCounters.Showing.NativeBatches = 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report := validReport(t)
			test.mutate(&report)
			report.Summary = summarizeRuns(report.Runs)
			if err := report.validate(); err == nil {
				t.Fatal("invalid report was accepted")
			}
		})
	}
}

func TestNativeBenchmarkRequiresKernelAndForbidsFallback(t *testing.T) {
	report := validReport(t)
	report.Backend = Backend{
		BuildMode: "native-arm64", SHA3: "arm64-sha3", Formal: "arm64-neon-u32x4",
		DECSLeaves: "arm64-neon+xkcp-shake256x4", LeafBatchWidth: 4, LeafChunkLeaves: 256,
	}
	report.Runs[0].BackendCounters.Issuance.NativeBatches = 1
	report.Runs[0].BackendCounters.Showing.NativeBatches = 1
	report.Summary = summarizeRuns(report.Runs)
	if err := report.validate(); err != nil {
		t.Fatal(err)
	}
	report.Runs[0].BackendCounters.Showing.FallbackCommits = 1
	if err := report.validate(); err == nil {
		t.Fatal("native fallback was accepted")
	}
}

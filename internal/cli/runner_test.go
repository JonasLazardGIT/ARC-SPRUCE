package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/buildinfo"
	"arc-spruce.invalid/artifact/internal/measurement"
	"arc-spruce.invalid/artifact/internal/paperinfo"
	"arc-spruce.invalid/artifact/workflow"
)

type measurementServiceStub struct {
	benchmark func(context.Context, measurement.Request) (measurement.Result, error)
}

func (stub measurementServiceStub) Benchmark(ctx context.Context, request measurement.Request) (measurement.Result, error) {
	return stub.benchmark(ctx, request)
}

func testRunner(t *testing.T) (*Runner, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	engine, err := workflow.New(workflow.EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := new(bytes.Buffer), new(bytes.Buffer)
	return NewRunner(engine, stdout, stderr, false), stdout, stderr
}

func TestPublicHelpIsSmallAndHidesLifecycleChild(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	if code := runner.Run(context.Background(), []string{"--help"}); code != exitSuccess {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	output := stdout.String()
	for _, want := range []string{paperinfo.PaperTitle, paperinfo.ImplementationScope, "Section 3 / Section 5", "Section 4 / Section 5", "profiles", "issue", "show", "results"} {
		if !strings.Contains(output, want) {
			t.Fatalf("help missing %q: %s", want, output)
		}
	}
	if strings.Contains(output, lifecycleChildCommand) || strings.Contains(output, "measurement.lifecycle") {
		t.Fatalf("internal lifecycle child leaked into help: %s", output)
	}
}

func TestProfilesListExplainsAllRetainedChoices(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	if code := runner.Run(context.Background(), []string{"profiles", "list"}); code != exitSuccess {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	output := stdout.String()
	for _, want := range []string{"SPRUCE profiles · paper Section 6", "BQ96-32", "BQ96-96", "WF128", "BQ128-64", "BQ128-128", "bq96-32-size", "wf128-high-grinding", "experimental variable-time", "no hard runtime bound"} {
		if !strings.Contains(output, want) {
			t.Fatalf("profile list missing %q: %s", want, output)
		}
	}
}

func TestProfilesListJSONIsOneStrictEnvelope(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	if code := runner.Run(context.Background(), []string{"profiles", "list", "--format", "json"}); code != exitSuccess {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	var value struct {
		Schema string               `json:"schema"`
		Paper  *paperinfo.Reference `json:"paper"`
		Data   struct {
			Profiles []workflow.ProfileSummary `json:"profiles"`
		} `json:"data"`
	}
	decoder := json.NewDecoder(stdout)
	if err := decoder.Decode(&value); err != nil || value.Schema != envelopeSchema || len(value.Data.Profiles) != 17 || value.Paper == nil {
		t.Fatalf("value=%+v error=%v", value, err)
	}
	if value.Paper.Title != paperinfo.PaperTitle || !reflect.DeepEqual(value.Paper.Sections, []string{paperinfo.Section6}) {
		t.Fatalf("paper metadata=%+v", value.Paper)
	}
	if decoder.More() {
		t.Fatal("profile list JSON contains a second document")
	}
	if strings.Contains(stdout.String(), "\x1b") {
		t.Fatal("JSON contains terminal escapes")
	}
}

func TestOnlyFiniteLongOutputFlagsAreAccepted(t *testing.T) {
	tests := [][]string{
		{"profiles", "list", "--details"},
		{"profiles", "list", "--quiet"},
		{"profiles", "list", "--color", "never"},
		{"profiles", "list", "-h"},
		{"profiles", "list", "unexpected"},
		{"profiles", "benchmark", "--profile", "wf128-speed", "--workspace", "work", "--runs", "7", "--cache-measurement", "cold"},
	}
	for _, args := range tests {
		runner, _, _ := testRunner(t)
		if code := runner.Run(context.Background(), args); code != exitUsage {
			t.Fatalf("args=%v exit=%d", args, code)
		}
	}
}

func TestBenchmarkRequiresExplicitBoundedRunsAndRendersPaperBoundaries(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	for _, args := range [][]string{
		{"profiles", "benchmark", "--profile", "wf128-speed", "--workspace", "work"},
		{"profiles", "benchmark", "--profile", "wf128-speed", "--workspace", "work", "--runs", "10"},
	} {
		if code := runner.Run(context.Background(), args); code != exitUsage {
			t.Fatalf("args=%v exit=%d", args, code)
		}
	}
	stdout.Reset()
	stderr.Reset()
	report := measurement.Report{
		Schema: measurement.Schema, ProfileID: "wf128-speed", OptimizationGoal: credential.GoalSpeed,
		Paper:   paperinfo.NewReference([]string{paperinfo.Section5, paperinfo.Section6}, paperinfo.LiveMeasurementScope),
		Workers: 15, Backend: measurement.Backend{BuildMode: "native-arm64", SHA3: "arm64-sha3", Formal: "arm64-neon-u32x4", DECSLeaves: "arm64-neon+xkcp-shake256x4"},
		Runs: []measurement.Run{{Run: 1, Verified: true}},
		Summary: measurement.Summary{
			IssuanceConstructionMS:        measurement.Statistic{Median: 45, MAD: .4},
			IssuanceVerificationMS:        measurement.Statistic{Median: 129.7, MAD: .4},
			ShowingPreparationMS:          measurement.Statistic{Median: 110.9, MAD: .7},
			ShowingConstructionMS:         measurement.Statistic{Median: 173.2, MAD: .7},
			ShowingExternalVerificationMS: measurement.Statistic{Median: 92.2, MAD: .5},
			IssuanceProofBytes:            measurement.Statistic{Median: 19699},
			ShowingProofBytes:             measurement.Statistic{Median: 38563},
			PresentationBytes:             measurement.Statistic{Median: 38604},
		},
	}
	runner.measurement = measurementServiceStub{benchmark: func(_ context.Context, request measurement.Request) (measurement.Result, error) {
		if request.Runs != 1 || request.Workers != 15 {
			t.Fatalf("request=%+v", request)
		}
		return measurement.Result{Status: "verified", ReportPath: "benchmark.json", Report: report}, nil
	}}
	if code := runner.Run(context.Background(), []string{"profiles", "benchmark", "--profile", "wf128-speed", "--workspace", "work", "--runs", "1", "--workers", "15"}); code != exitSuccess {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	for _, want := range []string{
		"SPRUCE live benchmark", paperinfo.ImplementationScope, paperinfo.LiveMeasurementScope,
		"Showing cold preparation", "Showing construction", "Showing self-verification",
		"Presentation encoding", "Presentation decoding", "Canonical self-verification",
		"External verification", "Setup and key generation", "Decimal KB",
		"arm64-neon+xkcp-shake256x4", "Native leaf batches", "Scalar tail leaves", "Full fallback commits",
		"Live timings are not the accepted M5 Pro campaign", "spruce results validate",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("benchmark output missing %q: %s", want, stdout.String())
		}
	}
}

func TestVersionReportsBuildModeBackendsAndWorkers(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	runner.releaseInfo = func(context.Context) (buildinfo.Info, error) {
		return buildinfo.Info{BuildMode: "portable", Workers: 4, SHA3Backend: "generic", FormalEvaluationBackend: "scalar-u64", DECSLeafBackend: "go-scalar-shake256"}, nil
	}
	if code := runner.Run(context.Background(), []string{"--version"}); code != exitSuccess {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	for _, want := range []string{paperinfo.PaperTitle, paperinfo.ImplementationScope, "portable", "workers                     4", "scalar-u64", "go-scalar-shake256"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("version missing %q: %s", want, stdout.String())
		}
	}
}

func TestPublicTextHasNoANSIOrTruncatedSemanticLines(t *testing.T) {
	engine, err := workflow.New(workflow.EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := engine.ListProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	profileLines, err := profileListLines(profiles)
	if err != nil {
		t.Fatal(err)
	}
	outputs := [][]string{
		strings.Split((&Runner{}).rootHelp(), "\n"),
		profileLines,
		artifactLines("issue.prove", "construct the pre-sign proof", workflow.ArtifactResult{}),
	}
	for _, lines := range outputs {
		for _, line := range lines {
			if strings.Contains(line, "\x1b") || strings.ContainsRune(line, '…') {
				t.Fatalf("unsafe or truncated public line %q", line)
			}
			if len([]rune(line)) > maxTextLineRunes {
				t.Fatalf("public line exceeds %d characters: %q", maxTextLineRunes, line)
			}
		}
	}
}

func TestPublicJSONPathsAreRelativeOrAnonymous(t *testing.T) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	value, err := publicJSONValue(map[string]any{
		"inside":  filepath.Join(workingDirectory, "workspace", "report.json"),
		"outside": filepath.Join(string(filepath.Separator), "private", "author", "report.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := value.(map[string]any)
	if got["inside"] != "workspace/report.json" || got["outside"] != "<external>/report.json" {
		t.Fatalf("sanitized paths=%v", got)
	}
}

func TestEveryPublicJSONCommandHasPaperMetadata(t *testing.T) {
	want := map[string][]string{
		"version":            {paperinfo.Section3, paperinfo.Section4, paperinfo.Section5, paperinfo.Section6},
		"profiles.list":      {paperinfo.Section6},
		"profiles.run":       {paperinfo.Section5, paperinfo.Section6},
		"profiles.benchmark": {paperinfo.Section5, paperinfo.Section6},
		"results.validate":   {paperinfo.Section6},
		"issue.prove":        {paperinfo.Section3, paperinfo.Section5},
		"show.create":        {paperinfo.Section4, paperinfo.Section5},
	}
	for command, sections := range want {
		reference := paperReference(command)
		if reference == nil || reference.Title != paperinfo.PaperTitle || !reflect.DeepEqual(reference.Sections, sections) ||
			reference.ImplementationScope != paperinfo.ImplementationScope {
			t.Fatalf("command=%s paper=%+v", command, reference)
		}
	}
	if paperReference(lifecycleChildCommand) != nil {
		t.Fatal("hidden measurement child exposes public paper metadata")
	}
}

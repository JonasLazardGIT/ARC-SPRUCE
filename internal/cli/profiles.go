package cli

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/buildinfo"
	"arc-spruce.invalid/artifact/internal/measurement"
	"arc-spruce.invalid/artifact/internal/paperinfo"
	"arc-spruce.invalid/artifact/workflow"
)

func (r *Runner) profilesListLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce profiles list

Lists the exact seventeen retained profiles by security target and operating
goal. High-grinding entries are experimental variable-time operating points.`,
		`spruce profiles list`, commandHelpOptions{})
	return leaf{summary: "list and explain the seventeen retained profiles", usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("profiles list")
		common := addCommonFlags(set)
		options, failure := parseFlags(set, args, common)
		if failure != nil {
			return response{}, options, failure
		}
		profiles, err := r.engine.ListProfiles(ctx)
		if err != nil {
			return response{}, options, executionFailure(err, "check the retained manifest registry")
		}
		lines, err := profileListLines(profiles)
		if err != nil {
			return response{}, options, executionFailure(err, "check the retained profile catalog")
		}
		return response{Command: "profiles.list", Data: map[string]any{"profiles": profiles}, Lines: lines}, options, nil
	}}
}

func profileListLines(profiles []workflow.ProfileSummary) ([]string, error) {
	if len(profiles) != 17 {
		return nil, fmt.Errorf("profile registry has %d entries, want 17", len(profiles))
	}
	lines := []string{
		paperinfo.ArtifactName + " profiles · paper Section 6",
		"Goals: size minimizes bytes · balanced trades size for time · speed minimizes time",
	}
	current := credential.SecurityTarget("")
	for _, profile := range profiles {
		if profile.Target != current {
			current = profile.Target
			lines = append(lines,
				"",
				fmt.Sprintf("%s · %s", current, targetDescription(current)),
				fmt.Sprintf("  %-15s %-25s %16s", "Goal", "Profile ID", "Max presentation"),
			)
		}
		goal := string(profile.Goal)
		if profile.Goal == credential.GoalHighGrinding {
			goal += "*"
		}
		lines = append(lines, fmt.Sprintf("  %-15s %-25s %16s", goal, profile.ID, humanBytes(profile.PresentationMaxBytes)))
	}
	lines = append(lines,
		"",
		"* High-grinding profiles are experimental variable-time operating points.",
		"  Their grinding loops have no hard runtime bound.",
	)
	return lines, nil
}

func targetDescription(target credential.SecurityTarget) string {
	switch target {
	case credential.TargetBQ96Q32:
		return "96-bit residual target; aggregate Q=2^32"
	case credential.TargetBQ96Q96:
		return "96-bit residual target; aggregate Q=2^96"
	case credential.TargetWF128:
		return "128-bit query work-factor target; no finite Q bound"
	case credential.TargetBQ128Q64:
		return "128-bit residual target; aggregate Q=2^64"
	case credential.TargetBQ128Q128:
		return "128-bit residual target; aggregate Q=2^128"
	default:
		return "unknown security target"
	}
}

func (r *Runner) profilesRunLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce profiles run --profile <profile-id> --workspace <dir> [--workers N]

Runs one complete issuance and showing lifecycle, including tamper and replay
rejection. The workspace contains the generated protocol artifacts.`,
		`spruce profiles run --profile wf128-speed --workspace work`, commandHelpOptions{Execution: true})
	return leaf{summary: "run one verified issuance and showing lifecycle", usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("profiles run")
		common := addCommonFlags(set)
		profile := set.String("profile", "", "retained profile ID")
		workspace := set.String("workspace", "", "profile-bound workspace")
		workers := set.Int("workers", 0, "bounded worker budget; zero uses GOMAXPROCS")
		options, failure := parseFlags(set, args, common)
		if failure != nil {
			return response{}, options, failure
		}
		profileID, profileFailure := requiredProfile(*profile)
		if profileFailure != nil {
			return response{}, options, profileFailure
		}
		root, workspaceFailure := requiredWorkspace(*workspace)
		if workspaceFailure != nil {
			return response{}, options, workspaceFailure
		}
		observer := measurement.BeginProfileRun()
		result, err := r.engine.RunProfile(ctx, workflow.RunProfileRequest{ProfileID: profileID, Workspace: root, Workers: *workers})
		if err != nil {
			return response{}, options, executionFailure(err, "inspect the workspace and failing protocol stage")
		}
		observation, err := observer.Complete(result)
		if err != nil {
			return response{}, options, executionFailure(err, "inspect the generated profile artifacts")
		}
		build, err := r.releaseInfo(ctx)
		if err != nil {
			return response{}, options, executionFailure(err, "inspect the executable identity")
		}
		effectiveWorkers := *workers
		if effectiveWorkers == 0 {
			effectiveWorkers = runtime.GOMAXPROCS(0)
		}
		data := map[string]any{"lifecycle": observation, "build": build, "workers": effectiveWorkers}
		lines := runProfileLines(result, build, effectiveWorkers)
		return response{Command: "profiles.run", Data: data, Report: result.ReportPath, Lines: lines}, options, nil
	}}
}

func runProfileLines(result workflow.RunProfileResult, build buildinfo.Info, workers int) []string {
	lines := []string{
		fmt.Sprintf("%s live verified lifecycle · %s", paperinfo.ArtifactName, result.ProfileID),
		fmt.Sprintf("Build                      %s · %d workers", displayBuildMode(build.BuildMode), workers),
		"Paper scope                Section 5 compiled hidden-nonce statement",
		"Timing boundary            Section 6 proof_prepare / proof_core split",
		"",
		"Verification gates",
		fmt.Sprintf("  Issuance proof            %s", passStatus(result.Issuance.Status == "pass")),
		fmt.Sprintf("  Showing proof             %s", passStatus(result.Showing.Status == "pass")),
		fmt.Sprintf("  Tamper rejection          %s", passStatus(result.Security.TamperRejected)),
		fmt.Sprintf("  Replay rejection          %s", passStatus(result.Security.ReplayRejected)),
		"  Security model            " + result.Security.Model,
		"  Claim scope               " + result.Security.ClaimScope,
		"",
		fmt.Sprintf("%-29s %10s", "Operation", "Time"),
		fmt.Sprintf("%-29s %10s", "Issuance construction", humanDuration1(result.Issuance.ComponentsMS["proof_core"])),
		fmt.Sprintf("%-29s %10s", "Issuance verification", humanDuration1(result.Issuance.ComponentsMS["proof_verification_core"])),
		fmt.Sprintf("%-29s %10s", "Showing cold preparation", humanDuration1(result.Showing.ComponentsMS["proof_prepare"])),
		fmt.Sprintf("%-29s %10s", "Showing construction", humanDuration1(result.Showing.ComponentsMS["proof_core"])),
		fmt.Sprintf("%-29s %10s", "Showing self-verification", humanDuration1(result.Showing.ComponentsMS["proof_self_verification"])),
		fmt.Sprintf("%-29s %10s", "Presentation encoding", humanDuration1(result.Showing.ComponentsMS["canonical_encode"])),
		fmt.Sprintf("%-29s %10s", "Presentation decoding", humanDuration1(result.Showing.ComponentsMS["canonical_decode"])),
		fmt.Sprintf("%-29s %10s", "Canonical self-verification", humanDuration1(result.Showing.ComponentsMS["canonical_self_verification"])),
		fmt.Sprintf("%-29s %10s", "External verification", humanDuration1(result.Showing.ComponentsMS["external_verifier_total"])),
		"",
		fmt.Sprintf("%-29s %10s %12s", "Object", "Bytes", "Decimal KB"),
		objectLine("Issuance proof", result.Issuance.ProofBytes),
		objectLine("Showing proof", result.Showing.ProofBytes),
		objectLine("Complete presentation", result.PresentationBytes),
		"",
		"Supporting lifecycle",
		fmt.Sprintf("  Setup and key generation    %s", humanDuration1(result.SetupMS)),
		fmt.Sprintf("  Issuer key generation       %s", humanDuration1(result.KeyGenerationMS)),
		fmt.Sprintf("  Message signing             %s", humanDuration1(result.MessageSigningMS)),
		"",
		"Backend",
		fmt.Sprintf("  SHA-3                       %s", build.SHA3Backend),
		fmt.Sprintf("  Formal evaluation           %s", build.FormalEvaluationBackend),
		fmt.Sprintf("  DECS leaves                 %s", build.DECSLeafBackend),
		fmt.Sprintf("  Workers                     %d", workers),
		fmt.Sprintf("  Native leaf batches         issue %d · show %d", result.Issuance.Counters["decs.native_batches"], result.Showing.Counters["decs.native_batches"]),
		fmt.Sprintf("  Scalar tail leaves          issue %d · show %d", result.Issuance.Counters["decs.scalar_tail_leaves"], result.Showing.Counters["decs.scalar_tail_leaves"]),
		fmt.Sprintf("  Full fallback commits       issue %d · show %d", result.Issuance.Counters["decs.fallback_commits"], result.Showing.Counters["decs.fallback_commits"]),
		"  Workspace                   " + displayPath(result.OutputDir),
		"",
		"Live timings are a smoke measurement, not the accepted M5 Pro campaign.",
		"Run `spruce results validate` for the accepted Section 6 measurements.",
	}
	if profile, ok := credential.LookupProfile(result.ProfileID); ok && profile.Goal == credential.GoalHighGrinding {
		lines = append(lines, "Warning: high-grinding is experimental and variable-time; inspect per-run JSON.")
	}
	return lines
}

func passStatus(value bool) string {
	if value {
		return "PASS"
	}
	return "FAIL"
}

func (r *Runner) profilesBenchmarkLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce profiles benchmark --profile <profile-id> --workspace <dir>
    --runs N [--workers N]

Runs 1–9 complete verified lifecycles, each in a fresh process. Text reports
median and MAD; JSON retains every exact sample and backend counter.`,
		`spruce profiles benchmark --profile wf128-speed --workspace bench --runs 7`, commandHelpOptions{Execution: true})
	return leaf{summary: "benchmark one profile with fresh verified lifecycles", usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("profiles benchmark")
		common := addCommonFlags(set)
		profile := set.String("profile", "", "retained profile ID")
		workspace := set.String("workspace", "", "benchmark workspace")
		runs := set.Int("runs", 0, "fresh-process run count, from 1 through 9")
		workers := set.Int("workers", 0, "bounded worker budget; zero uses GOMAXPROCS")
		options, failure := parseFlags(set, args, common)
		if failure != nil {
			return response{}, options, failure
		}
		profileID, profileFailure := requiredProfile(*profile)
		if profileFailure != nil {
			return response{}, options, profileFailure
		}
		root, workspaceFailure := requiredWorkspace(*workspace)
		if workspaceFailure != nil {
			return response{}, options, workspaceFailure
		}
		if *runs < 1 || *runs > 9 {
			return response{}, options, usageFailure("--runs must be between 1 and 9", "choose a small explicit measurement count")
		}
		r.renderer.progress(options, fmt.Sprintf("measuring %s (%d fresh-process runs)", profileID, *runs))
		result, err := r.measurement.Benchmark(ctx, measurement.Request{
			ProfileID: profileID, Workspace: root, Runs: *runs, Workers: *workers,
			Progress: func(completed, total int) {
				r.renderer.progress(options, fmt.Sprintf("completed run %d/%d", completed, total))
			},
		})
		if err != nil {
			return response{}, options, executionFailure(err, "inspect the last completed benchmark run")
		}
		lines := benchmarkLines(result.Report, result.ReportPath)
		return response{Command: "profiles.benchmark", Data: result.Report, Report: result.ReportPath, Lines: lines}, options, nil
	}}
}

func benchmarkLines(report measurement.Report, reportPath string) []string {
	summary := report.Summary
	counters := totalBackendCounters(report)
	lines := []string{
		fmt.Sprintf("%s live benchmark · %s", paperinfo.ArtifactName, report.ProfileID),
		fmt.Sprintf("Build                      %s · %d workers · %d %s", displayBuildMode(report.Backend.BuildMode), report.Workers, len(report.Runs), runNoun(len(report.Runs))),
		"Paper scope                " + paperinfo.ImplementationScope,
		"Measurement scope          " + paperinfo.LiveMeasurementScope,
		"Status                     PASS · every lifecycle verified",
		"",
		fmt.Sprintf("%-29s %10s %10s", "Operation", "Median", "MAD"),
		statLine("Issuance construction", summary.IssuanceConstructionMS),
		statLine("Issuance verification", summary.IssuanceVerificationMS),
		statLine("Showing cold preparation", summary.ShowingPreparationMS),
		statLine("Showing construction", summary.ShowingConstructionMS),
		statLine("Showing self-verification", summary.ShowingSelfVerificationMS),
		statLine("Presentation encoding", summary.ShowingCanonicalEncodeMS),
		statLine("Presentation decoding", summary.ShowingCanonicalDecodeMS),
		statLine("Canonical self-verification", summary.ShowingCanonicalSelfVerificationMS),
		statLine("External verification", summary.ShowingExternalVerificationMS),
		"",
		fmt.Sprintf("%-29s %10s %12s", "Object", "Bytes", "Decimal KB"),
		objectStatLine("Issuance proof", summary.IssuanceProofBytes),
		objectStatLine("Showing proof", summary.ShowingProofBytes),
		objectStatLine("Complete presentation", summary.PresentationBytes),
		"",
		"Supporting lifecycle (median)",
		fmt.Sprintf("  Setup and key generation    %s", humanDuration1(summary.SetupMS.Median)),
		fmt.Sprintf("  Issuer key generation       %s", humanDuration1(summary.KeyGenerationMS.Median)),
		fmt.Sprintf("  Message signing             %s", humanDuration1(summary.MessageSigningMS.Median)),
		"",
		"Backend",
		fmt.Sprintf("  SHA-3                       %s", report.Backend.SHA3),
		fmt.Sprintf("  Formal evaluation           %s", report.Backend.Formal),
		fmt.Sprintf("  DECS leaves                 %s", report.Backend.DECSLeaves),
		fmt.Sprintf("  Workers                     %d", report.Workers),
		fmt.Sprintf("  Native leaf batches         %d total", counters.NativeBatches),
		fmt.Sprintf("  Scalar tail leaves          %d total", counters.ScalarTailLeaves),
		fmt.Sprintf("  Full fallback commits       %d total", counters.FallbackCommits),
		"  Report                      " + displayPath(reportPath),
		"",
		"Live timings are not the accepted M5 Pro campaign.",
		"Run `spruce results validate` for the accepted Section 6 measurements.",
	}
	if report.OptimizationGoal == credential.GoalHighGrinding {
		lines = append(lines, "Warning: high-grinding is experimental and variable-time; MAD does not bound its tail.")
	}
	return lines
}

func runNoun(count int) string {
	if count == 1 {
		return "run"
	}
	return "runs"
}

func totalBackendCounters(report measurement.Report) measurement.LeafCounters {
	var total measurement.LeafCounters
	for _, run := range report.Runs {
		for _, counters := range []measurement.LeafCounters{run.BackendCounters.Issuance, run.BackendCounters.Showing} {
			total.NativeBatches += counters.NativeBatches
			total.ScalarTailLeaves += counters.ScalarTailLeaves
			total.FallbackCommits += counters.FallbackCommits
		}
	}
	return total
}

func statLine(label string, statistic measurement.Statistic) string {
	return fmt.Sprintf("%-29s %10s %10s", label, humanDuration1(statistic.Median), humanDuration1(statistic.MAD))
}

func objectLine(label string, bytes int) string {
	return fmt.Sprintf("%-29s %10d %12.3f", label, bytes, float64(bytes)/1000)
}

func objectStatLine(label string, statistic measurement.Statistic) string {
	return fmt.Sprintf("%-29s %10.0f %12.3f", label, statistic.Median, statistic.Median/1000)
}

func humanDuration1(milliseconds float64) string { return fmt.Sprintf("%.1f ms", milliseconds) }

func displayBuildMode(mode string) string {
	switch mode {
	case "native-arm64":
		return "native ARM64"
	case "portable":
		return "portable"
	default:
		return strings.ReplaceAll(mode, "-", " ")
	}
}

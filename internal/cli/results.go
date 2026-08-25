package cli

import (
	"context"
	"fmt"

	"arc-spruce.invalid/artifact/internal/paperinfo"
	acceptedresults "arc-spruce.invalid/artifact/internal/results"
)

func (r *Runner) resultsValidateLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce results validate [--repository DIR] [--evidence DIR] [--write]

Validates the checked-in accepted JSON, timing-boundary supplement, profile
catalog, provenance, and exact results.md rendering. --evidence additionally
rehashes and rederives all 119 external lifecycle reports. --write updates
results.md atomically from the versioned machine-readable inputs.`,
		`spruce results validate --repository .`, commandHelpOptions{})
	return leaf{summary: "validate and reproduce the accepted results", usage: usage, run: func(_ context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("results validate")
		common := addCommonFlags(set)
		repository := set.String("repository", ".", paperinfo.ArtifactName+" repository root")
		evidence := set.String("evidence", "", "external accepted campaign directory")
		write := set.Bool("write", false, "rewrite results.md from versioned inputs")
		options, failure := parseFlags(set, args, common)
		if failure != nil {
			return response{}, options, failure
		}
		result, err := acceptedresults.Validate(acceptedresults.Request{Repository: *repository, Evidence: *evidence, Write: *write})
		if err != nil {
			return response{}, options, executionFailure(err, "inspect the accepted evidence and generated results.md")
		}
		lines := validationLines(result)
		return response{Command: "results.validate", Data: result, Lines: lines}, options, nil
	}}
}

func validationLines(result acceptedresults.Validation) []string {
	lines := []string{
		paperinfo.ArtifactName + " Section 6 accepted results · PASS",
		"Paper scope                 accepted Section 6 measurements",
		fmt.Sprintf("  Profiles                    %d", result.Profiles),
		fmt.Sprintf("  Lifecycles                  %d", result.Runs),
		"  Timing supplement           " + result.TimingBoundarySupplement,
		"  Source commit",
		"    " + result.SourceCommit,
		"  Accepted JSON SHA-256",
		"    " + result.AcceptedJSONSHA256,
		"  Campaign manifest SHA-256",
		"    " + result.CampaignManifestSHA256,
		"  results.md                  exact reproduction",
	}
	if result.ExternalEvidenceChecked {
		return append(lines, fmt.Sprintf("  External reports            %d rehashed and rederived", result.ExternalLifecycleReports))
	}
	return append(lines, "  External reports            not supplied; aggregate evidence checked")
}

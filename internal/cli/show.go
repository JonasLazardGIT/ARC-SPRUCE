package cli

import (
	"context"
	"fmt"

	"arc-spruce.invalid/artifact/internal/paperinfo"
	"arc-spruce.invalid/artifact/workflow"
)

func (r *Runner) showCreateLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce show create --profile <profile-id> --workspace <dir>
	--nonce <0..15> [--workers N]`,
		`spruce show create --profile bq96-32-balanced --workspace work \
	--nonce 0`, commandHelpOptions{Execution: true})
	return leaf{summary: "create a rate-limited presentation", usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("show create")
		common := addCommonFlags(set)
		profile := set.String("profile", "", "retained profile ID")
		workspace := set.String("workspace", "", "profile-bound workspace")
		nonce := set.Int("nonce", -1, "private holder nonce in [0,15]; not serialized")
		workers := set.Int("workers", 0, "bounded worker budget; zero uses GOMAXPROCS")
		options, failure := parseFlags(set, args, common)
		if failure != nil {
			return response{}, options, failure
		}
		profileID, failure := requiredProfile(*profile)
		if failure != nil {
			return response{}, options, failure
		}
		root, failure := requiredWorkspace(*workspace)
		if failure != nil {
			return response{}, options, failure
		}
		if *nonce < 0 || *nonce >= 16 {
			return response{}, options, usageFailure("--nonce must be in [0,15]", "choose one unused holder nonce")
		}
		result, err := r.engine.CreatePresentation(ctx, workflow.ShowRequest{
			ProfileID: profileID, Workspace: root, Nonce: *nonce, Workers: *workers,
		})
		if err != nil {
			return response{}, options, executionFailure(err, "check the workspace and unused nonce")
		}
		lines := showCreateLines(result)
		return response{Command: "show.create", Data: result, Lines: lines}, options, nil
	}}
}

func (r *Runner) showVerifyLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce show verify --profile <profile-id> --workspace <dir>
	[--workers N]`,
		`spruce show verify --profile bq96-32-balanced --workspace work`, commandHelpOptions{Execution: true})
	return leaf{summary: "verify a rate-limited presentation", usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("show verify")
		common := addCommonFlags(set)
		profile := set.String("profile", "", "retained profile ID")
		workspace := set.String("workspace", "", "profile-bound workspace")
		workers := set.Int("workers", 0, "bounded worker budget; zero uses GOMAXPROCS")
		options, failure := parseFlags(set, args, common)
		if failure != nil {
			return response{}, options, failure
		}
		profileID, failure := requiredProfile(*profile)
		if failure != nil {
			return response{}, options, failure
		}
		root, failure := requiredWorkspace(*workspace)
		if failure != nil {
			return response{}, options, failure
		}
		result, err := r.engine.VerifyPresentation(ctx, workflow.VerifyRequest{
			ProfileID: profileID, Workspace: root, Workers: *workers,
		})
		if err != nil {
			return response{}, options, executionFailure(err, "check accepted-tag state and profile identity")
		}
		lines := showVerifyLines(result)
		return response{Command: "show.verify", Data: result, Lines: lines}, options, nil
	}}
}

func showCreateLines(result workflow.PresentationResult) []string {
	return []string{
		paperinfo.ArtifactName + " presentation: PASS",
		"  Paper stage  Sections 4 and 5 · presentation construction",
		fmt.Sprintf("  proof        %s", humanBytes(result.ProofBytes)),
		fmt.Sprintf("  message      %s", humanBytes(result.PresentationBytes)),
		"  output       " + displayPath(result.PresentationPath),
	}
}

func showVerifyLines(result workflow.VerificationResult) []string {
	return []string{
		paperinfo.ArtifactName + " verification: PASS",
		"  Paper stage  Sections 4 and 5 · presentation verification",
		"  rate limit   PASS",
		fmt.Sprintf("  time         %s", humanDuration(result.DurationMS)),
	}
}

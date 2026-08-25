package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/paperinfo"
	"arc-spruce.invalid/artifact/workflow"
)

func (r *Runner) setupPublicLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce issue setup-public --profile <profile-id> --workspace <dir>`,
		`spruce issue setup-public --profile bq96-32-balanced --workspace work`, commandHelpOptions{})
	return artifactLeaf("issue.setup-public", "generate credential public parameters", usage,
		func(ctx context.Context, profile credential.ProfileID, workspace string) (workflow.ArtifactResult, error) {
			return r.engine.SetupPublic(ctx, workflow.SetupPublicRequest{ProfileID: profile, Workspace: workspace})
		})
}

func (r *Runner) setupKeysLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce issue setup-keys --profile <profile-id> --workspace <dir>`,
		`spruce issue setup-keys --profile bq96-32-balanced --workspace work`, commandHelpOptions{})
	return artifactLeaf("issue.setup-keys", "generate issuer NTRU keys", usage,
		func(ctx context.Context, profile credential.ProfileID, workspace string) (workflow.ArtifactResult, error) {
			return r.engine.SetupKeys(ctx, workflow.SetupKeysRequest{ProfileID: profile, Workspace: workspace})
		})
}

func (r *Runner) commitLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce issue commit --profile <profile-id> --workspace <dir>`,
		`spruce issue commit --profile bq96-32-balanced --workspace work`, commandHelpOptions{})
	return artifactLeaf("issue.commit", "create holder commitment artifacts", usage,
		func(ctx context.Context, profile credential.ProfileID, workspace string) (workflow.ArtifactResult, error) {
			return r.engine.Commit(ctx, workflow.CommitRequest{ProfileID: profile, Workspace: workspace})
		})
}

func (r *Runner) proveLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce issue prove --profile <profile-id> --workspace <dir> [--workers N]`,
		`spruce issue prove --profile bq96-32-balanced --workspace work`, commandHelpOptions{Execution: true})
	return leaf{summary: "construct the pre-sign proof", usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet("issue prove")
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
		result, err := r.engine.ProveIssuance(ctx, workflow.ProveRequest{ProfileID: profileID, Workspace: root, Workers: *workers})
		return artifactResponse("issue.prove", "construct the pre-sign proof", result.ArtifactResult, options, err)
	}}
}

func (r *Runner) signLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce issue sign --profile <profile-id> --workspace <dir>`,
		`spruce issue sign --profile bq96-32-balanced --workspace work`, commandHelpOptions{})
	return artifactLeaf("issue.sign", "verify the pre-sign proof and sign", usage,
		func(ctx context.Context, profile credential.ProfileID, workspace string) (workflow.ArtifactResult, error) {
			return r.engine.SignIssuance(ctx, workflow.SignRequest{ProfileID: profile, Workspace: workspace})
		})
}

func (r *Runner) finalizeLeaf() leaf {
	usage := commandHelp(`Usage:
  spruce issue finalize --profile <profile-id> --workspace <dir>`,
		`spruce issue finalize --profile bq96-32-balanced --workspace work`, commandHelpOptions{})
	return artifactLeaf("issue.finalize", "verify and persist credential state", usage,
		func(ctx context.Context, profile credential.ProfileID, workspace string) (workflow.ArtifactResult, error) {
			return r.engine.FinalizeIssuance(ctx, workflow.FinalizeRequest{ProfileID: profile, Workspace: workspace})
		})
}

func artifactLeaf(command, summary, usage string, operation func(context.Context, credential.ProfileID, string) (workflow.ArtifactResult, error)) leaf {
	return leaf{summary: summary, usage: usage, run: func(ctx context.Context, args []string) (response, outputOptions, *commandError) {
		set := newFlagSet(strings.ReplaceAll(command, ".", " "))
		common := addCommonFlags(set)
		profile := set.String("profile", "", "retained profile ID")
		workspace := set.String("workspace", "", "profile-bound workspace")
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
		result, err := operation(ctx, profileID, root)
		return artifactResponse(command, summary, result, options, err)
	}}
}

func artifactResponse(command, label string, result workflow.ArtifactResult, options outputOptions, err error) (response, outputOptions, *commandError) {
	if err != nil {
		return response{}, options, executionFailure(err, "check the workspace, inputs, and profile binding")
	}
	return response{Command: command, Data: result, Lines: artifactLines(command, label, result)}, options, nil
}

func artifactLines(command, label string, result workflow.ArtifactResult) []string {
	lines := []string{
		fmt.Sprintf("%s %s: PASS", paperinfo.ArtifactName, label),
		"  Paper stage  " + issuePaperStage(command),
		fmt.Sprintf("  time         %s", humanDuration(result.DurationMS)),
	}
	roles := make([]string, 0, len(result.Artifacts))
	for role := range result.Artifacts {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	for _, role := range roles {
		lines = append(lines, fmt.Sprintf("  %-9s %s", role, displayPath(result.Artifacts[role])))
	}
	return lines
}

func issuePaperStage(command string) string {
	switch command {
	case "issue.prove":
		return "Sections 3 and 5 · pre-sign proof"
	case "issue.sign":
		return "Section 3 · verification and signing"
	default:
		return "Section 3 · staged issuance"
	}
}

func requiredProfile(value string) (credential.ProfileID, *commandError) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", usageFailure("missing --profile", "run spruce profiles list")
	}
	id := credential.ProfileID(value)
	if _, ok := credential.LookupProfile(id); ok {
		return id, nil
	}
	candidates := make([]string, 0, len(credential.Profiles()))
	for _, profile := range credential.Profiles() {
		candidates = append(candidates, string(profile.ID))
	}
	hint := "run spruce profiles list"
	if suggestion := uniqueSuggestion(value, candidates); suggestion != "" {
		hint = "did you mean " + suggestion + "?"
	}
	return "", usageFailure(fmt.Sprintf("unknown profile %q", value), hint)
}

package cli

import (
	"strings"

	"arc-spruce.invalid/artifact/internal/paperinfo"
)

func (r *Runner) commandTree() map[string]map[string]leaf {
	return map[string]map[string]leaf{
		"results": {
			"validate": r.resultsValidateLeaf(),
		},
		"profiles": {
			"list":      r.profilesListLeaf(),
			"run":       r.profilesRunLeaf(),
			"benchmark": r.profilesBenchmarkLeaf(),
		},
		"issue": {
			"setup-public": r.setupPublicLeaf(),
			"setup-keys":   r.setupKeysLeaf(),
			"commit":       r.commitLeaf(),
			"prove":        r.proveLeaf(),
			"sign":         r.signLeaf(),
			"finalize":     r.finalizeLeaf(),
		},
		"show": {
			"create": r.showCreateLeaf(),
			"verify": r.showVerifyLeaf(),
		},
	}
}

type commandHelpOptions struct {
	Execution bool
}

func commandHelp(usage, example string, options commandHelpOptions) string {
	var builder strings.Builder
	builder.WriteString(strings.TrimSpace(usage))
	builder.WriteString("\n\nOutput options:\n")
	builder.WriteString("  --format text|json\n")
	if options.Execution {
		builder.WriteString("\nExecution options:\n")
		builder.WriteString("  --workers N  (0 uses the bounded GOMAXPROCS value)\n")
	}
	builder.WriteString("\nExample:\n  ")
	builder.WriteString(strings.TrimSpace(example))
	return builder.String()
}

func paperReference(command string) *paperinfo.Reference {
	var reference paperinfo.Reference
	switch {
	case command == "version":
		reference = paperinfo.NewReference([]string{paperinfo.Section3, paperinfo.Section4, paperinfo.Section5, paperinfo.Section6}, "")
	case command == "profiles.list":
		reference = paperinfo.NewReference([]string{paperinfo.Section6}, "")
	case command == "profiles.run", command == "profiles.benchmark":
		reference = paperinfo.NewReference([]string{paperinfo.Section5, paperinfo.Section6}, paperinfo.LiveMeasurementScope)
	case command == "results.validate":
		reference = paperinfo.NewReference([]string{paperinfo.Section6}, paperinfo.AcceptedResultsScope)
	case strings.HasPrefix(command, "issue."):
		reference = paperinfo.NewReference([]string{paperinfo.Section3, paperinfo.Section5}, "")
	case strings.HasPrefix(command, "show."):
		reference = paperinfo.NewReference([]string{paperinfo.Section4, paperinfo.Section5}, "")
	default:
		return nil
	}
	return &reference
}

package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"arc-spruce.invalid/artifact/internal/buildinfo"
	internalfailure "arc-spruce.invalid/artifact/internal/failure"
	"arc-spruce.invalid/artifact/internal/measurement"
	"arc-spruce.invalid/artifact/internal/paperinfo"
	"arc-spruce.invalid/artifact/workflow"
)

const (
	exitSuccess = 0
	exitFailure = 1
	exitUsage   = 2
)

// Runner owns command dispatch and terminal rendering.
type Runner struct {
	engine      *workflow.Engine
	measurement measurementService
	renderer    renderer
	commands    map[string]map[string]leaf
	releaseInfo func(context.Context) (buildinfo.Info, error)
}

type measurementService interface {
	Benchmark(context.Context, measurement.Request) (measurement.Result, error)
}

type leaf struct {
	summary string
	usage   string
	run     func(context.Context, []string) (response, outputOptions, *commandError)
}

type commandError struct {
	Code    int
	Message string
	Hint    string
	help    bool
}

func usageFailure(message, hint string) *commandError {
	return &commandError{Code: exitUsage, Message: message, Hint: hint}
}

func executionFailure(err error, hint string) *commandError {
	code := exitFailure
	kind := internalfailure.KindOf(err)
	if kind == internalfailure.Usage {
		code = exitUsage
	}
	if kind == internalfailure.Canceled {
		hint = ""
	}
	return &commandError{Code: code, Message: err.Error(), Hint: hint}
}

func helpRequested() *commandError { return &commandError{Code: exitSuccess, help: true} }

// NewRunner constructs the command tree around a workflow engine.
func NewRunner(engine *workflow.Engine, stdout, stderr io.Writer, terminal bool) *Runner {
	measurementService := measurement.New()
	runner := &Runner{engine: engine, measurement: measurementService, renderer: newRenderer(stdout, stderr, terminal), releaseInfo: buildinfo.Read}
	runner.commands = runner.commandTree()
	return runner
}

// Run dispatches one command and returns a process exit code.
func (r *Runner) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		failure := usageFailure("missing command", "run spruce --help")
		r.renderer.failure("", failure, outputOptionsFromArgs(args))
		return failure.Code
	}
	if args[0] == lifecycleChildCommand {
		return r.runLifecycleChild(ctx, args[1:])
	}
	if args[0] == "help" {
		return r.runRoutedHelp(args[1:])
	}
	if args[0] == "--version" {
		return r.runVersion(ctx, args[1:])
	}
	if args[0] == "--help" {
		if len(args) != 1 {
			failure := usageFailure("--help does not accept arguments", "run spruce help <group> [command]")
			r.renderer.failure("help", failure, outputOptionsFromArgs(args[1:]))
			return failure.Code
		}
		return r.renderHelp(r.rootHelp())
	}
	group, ok := r.commands[args[0]]
	if !ok {
		failure := r.unknown("command", args[0], sortedKeys(r.commands))
		r.renderer.failure(args[0], failure, outputOptionsFromArgs(args))
		return failure.Code
	}
	if len(args) == 1 || isHelp(args[1]) {
		if len(args) == 1 {
			failure := usageFailure(fmt.Sprintf("missing %s subcommand", args[0]), fmt.Sprintf("run spruce %s --help", args[0]))
			r.renderer.failure(args[0], failure, outputOptionsFromArgs(args))
			return failure.Code
		}
		if len(args) != 2 {
			failure := usageFailure(fmt.Sprintf("%s --help does not accept arguments", args[0]), fmt.Sprintf("run spruce help %s [command]", args[0]))
			r.renderer.failure(args[0], failure, outputOptionsFromArgs(args[2:]))
			return failure.Code
		}
		return r.renderHelp(r.groupHelp(args[0], group))
	}
	command, ok := group[args[1]]
	commandName := args[0] + "." + args[1]
	if !ok {
		failure := r.unknown(args[0]+" subcommand", args[1], sortedKeys(group))
		r.renderer.failure(commandName, failure, outputOptionsFromArgs(args[2:]))
		return failure.Code
	}
	result, options, failure := command.run(ctx, args[2:])
	if failure != nil {
		if failure.help {
			return r.renderHelp(command.usage)
		}
		r.renderer.failure(commandName, failure, optionsOrDetected(options, args[2:]))
		return failure.Code
	}
	if err := r.renderer.success(result, options); err != nil {
		r.renderer.failure(commandName, executionFailure(err, "check the output stream"), options)
		return exitFailure
	}
	return exitSuccess
}

func (r *Runner) runVersion(ctx context.Context, args []string) int {
	const usage = `Usage:
  spruce --version [--format text|json]`
	set := newFlagSet("version")
	common := addCommonFlags(set)
	options, failure := parseFlags(set, args, common)
	if failure != nil {
		if failure.help {
			return r.renderHelp(usage)
		}
		r.renderer.failure("version", failure, optionsOrDetected(options, args))
		return failure.Code
	}
	info, err := r.releaseInfo(ctx)
	if err != nil {
		failure := executionFailure(err, "run from a complete release source checkout")
		r.renderer.failure("version", failure, options)
		return failure.Code
	}
	result := response{
		Command: "version",
		Data:    info,
		Lines: []string{
			paperinfo.ArtifactName + " artifact build",
			"Paper",
			"  " + paperinfo.PaperTitle,
			"Implementation scope",
			"  " + paperinfo.ImplementationScope,
			"Release",
			"  commit                      " + info.ReleaseCommit,
			fmt.Sprintf("  dirty                       %t", info.Dirty),
			"  source digest",
			"    " + info.SourceDigest,
			"  executable digest",
			"    " + info.BuildDigest,
			"Build",
			fmt.Sprintf("  mode                        %s", info.BuildMode),
			fmt.Sprintf("  workers                     %d", info.Workers),
			"Backends",
			"  SHA-3                       " + info.SHA3Backend,
			"  formal evaluation           " + info.FormalEvaluationBackend,
			"  DECS leaves                 " + info.DECSLeafBackend,
			fmt.Sprintf("  leaf batch / chunk          %d / %d", info.DECSLeafBatchWidth, info.DECSChunkLeaves),
			"  fallback policy             " + info.NativeFallbackPolicy,
		},
	}
	if err := r.renderer.success(result, options); err != nil {
		r.renderer.failure("version", executionFailure(err, "check the output stream"), options)
		return exitFailure
	}
	return exitSuccess
}

func (r *Runner) runRoutedHelp(path []string) int {
	if len(path) == 0 || (len(path) == 1 && path[0] == "--help") {
		return r.renderHelp(r.rootHelp())
	}
	options := outputOptions{Format: "text"}
	group, ok := r.commands[path[0]]
	if !ok {
		failure := r.unknown("command", path[0], sortedKeys(r.commands))
		r.renderer.failure("help", failure, options)
		return failure.Code
	}
	if len(path) == 1 {
		return r.renderHelp(r.groupHelp(path[0], group))
	}
	if len(path) > 2 {
		failure := usageFailure("help accepts at most a group and command", "run spruce help "+path[0])
		r.renderer.failure("help", failure, options)
		return failure.Code
	}
	command, ok := group[path[1]]
	if !ok {
		failure := r.unknown(path[0]+" subcommand", path[1], sortedKeys(group))
		r.renderer.failure("help."+path[0], failure, options)
		return failure.Code
	}
	return r.renderHelp(command.usage)
}

func (r *Runner) renderHelp(help string) int {
	options := outputOptions{Format: "text"}
	if err := r.renderer.success(response{Help: help}, options); err != nil {
		r.renderer.failure("help", executionFailure(err, "check the output stream"), options)
		return exitFailure
	}
	return exitSuccess
}

func optionsOrDetected(options outputOptions, args []string) outputOptions {
	if options.Format == "" {
		return outputOptionsFromArgs(args)
	}
	return options
}

func isHelp(value string) bool { return value == "help" || value == "--help" }

func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (r *Runner) unknown(kind, value string, candidates []string) *commandError {
	hint := "run spruce --help"
	if suggestion := uniqueSuggestion(value, candidates); suggestion != "" {
		hint = "did you mean " + suggestion + "?"
	}
	return usageFailure(fmt.Sprintf("unknown %s %q", kind, value), hint)
}

func uniqueSuggestion(value string, candidates []string) string {
	best, bestDistance, ties := "", 3, 0
	for _, candidate := range candidates {
		distance := editDistance(value, candidate)
		if distance < bestDistance {
			best, bestDistance, ties = candidate, distance, 1
		} else if distance == bestDistance {
			ties++
		}
	}
	if bestDistance <= 2 && ties == 1 {
		return best
	}
	return ""
}

func editDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for i := range previous {
		previous[i] = i
	}
	for i, a := range left {
		current := make([]int, len(right)+1)
		current[0] = i + 1
		for j, b := range right {
			cost := 0
			if a != b {
				cost = 1
			}
			current[j+1] = min(current[j]+1, previous[j+1]+1, previous[j]+cost)
		}
		previous = current
	}
	return previous[len(right)]
}

func min(values ...int) int {
	best := values[0]
	for _, value := range values[1:] {
		if value < best {
			best = value
		}
	}
	return best
}

func (r *Runner) rootHelp() string {
	return strings.TrimSpace(fmt.Sprintf(`%s research artifact

Paper:
  %s

Implementation scope:
  %s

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

Use "spruce help <group> [command]" or "spruce <group> --help" for help.`,
		paperinfo.ArtifactName,
		paperinfo.PaperTitle,
		paperinfo.ImplementationScope,
	))
}

func (r *Runner) groupHelp(name string, group map[string]leaf) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "Usage:\n  spruce %s <command> [options]\n\nCommands:\n", name)
	for _, command := range sortedKeys(group) {
		fmt.Fprintf(&builder, "  %-16s %s\n", command, group[command].summary)
	}
	return strings.TrimSpace(builder.String())
}

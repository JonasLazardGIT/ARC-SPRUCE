package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

type commonFlags struct {
	format *string
}

func addCommonFlags(set *flag.FlagSet) commonFlags {
	return commonFlags{
		format: set.String("format", "text", "output format: text or json"),
	}
}

func (flags commonFlags) options() (outputOptions, error) {
	options := outputOptions{Format: strings.ToLower(strings.TrimSpace(*flags.format))}
	if options.Format != "text" && options.Format != "json" {
		return outputOptions{}, fmt.Errorf("unsupported --format %q", options.Format)
	}
	return options, nil
}

func newFlagSet(name string) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	return set
}

func parseFlags(set *flag.FlagSet, args []string, common commonFlags) (outputOptions, *commandError) {
	for _, arg := range args {
		if arg == "--help" {
			if len(args) != 1 {
				return outputOptions{}, usageFailure("--help does not accept other options or arguments", "run the command with --help only")
			}
			return outputOptions{}, helpRequested()
		}
	}
	if err := rejectShortFlags(args); err != nil {
		return outputOptions{}, usageFailure(err.Error(), "use long-form flags such as --profile")
	}
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return outputOptions{}, helpRequested()
		}
		return outputOptions{}, usageFailure(cleanFlagError(err.Error()), "run the command with --help")
	}
	if set.NArg() != 0 {
		return outputOptions{}, usageFailure("unexpected positional arguments", "all command options use named --flags")
	}
	options, err := common.options()
	if err != nil {
		return outputOptions{}, usageFailure(err.Error(), "run the command with --help")
	}
	return options, nil
}

func rejectShortFlags(args []string) error {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			return fmt.Errorf("short-form flag %q is not supported", arg)
		}
	}
	return nil
}

func cleanFlagError(message string) string {
	message = strings.TrimPrefix(message, "flag provided but not defined: ")
	message = strings.TrimPrefix(message, "invalid value ")
	return strings.TrimSpace(message)
}

func outputOptionsFromArgs(args []string) outputOptions {
	options := outputOptions{Format: "text"}
	for i, arg := range args {
		format := ""
		if strings.HasPrefix(arg, "--format=") {
			format = strings.TrimPrefix(arg, "--format=")
		} else if arg == "--format" && i+1 < len(args) {
			format = args[i+1]
		}
		if strings.EqualFold(strings.TrimSpace(format), "json") {
			options.Format = "json"
		}
	}
	return options
}

func requiredWorkspace(value string) (string, *commandError) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", usageFailure("missing --workspace", "choose a dedicated workspace directory")
	}
	return value, nil
}

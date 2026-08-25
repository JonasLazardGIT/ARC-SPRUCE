// Command spruce is the single user-facing SPRUCE executable.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"arc-spruce.invalid/artifact/internal/buildinfo"
	"arc-spruce.invalid/artifact/internal/cli"
	"arc-spruce.invalid/artifact/workflow"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if err := buildinfo.ValidateRuntime(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	engine, err := workflow.New(workflow.EngineOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: initialize workflow engine: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	terminal := false
	if info, statErr := os.Stdout.Stat(); statErr == nil {
		terminal = info.Mode()&os.ModeCharDevice != 0
	}
	return cli.NewRunner(engine, os.Stdout, os.Stderr, terminal).Run(ctx, args)
}

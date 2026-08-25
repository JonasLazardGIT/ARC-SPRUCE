package cli

import (
	"context"
	"strings"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/measurement"
	"arc-spruce.invalid/artifact/workflow"
)

const lifecycleChildCommand = "_lifecycle-child"

// runLifecycleChild is hidden from normal help. The benchmark service is its
// only supported caller and starts one complete verified lifecycle per process.
func (r *Runner) runLifecycleChild(ctx context.Context, args []string) int {
	options := outputOptions{Format: "json"}
	set := newFlagSet(lifecycleChildCommand)
	profile := set.String("profile", "", "bound profile ID")
	workspace := set.String("workspace", "", "benchmark-owned workspace")
	workers := set.Int("workers", 0, "bounded worker budget")
	if err := rejectShortFlags(args); err != nil {
		failure := usageFailure(err.Error(), "lifecycle child arguments are internal")
		r.renderer.failure("measurement.lifecycle", failure, options)
		return failure.Code
	}
	if err := set.Parse(args); err != nil || set.NArg() != 0 {
		failure := usageFailure("invalid lifecycle child arguments", "run through profiles benchmark")
		r.renderer.failure("measurement.lifecycle", failure, options)
		return failure.Code
	}
	observer := measurement.BeginProfileRun()
	result, err := r.engine.RunProfile(ctx, workflow.RunProfileRequest{
		ProfileID: credential.ProfileID(strings.TrimSpace(*profile)),
		Workspace: strings.TrimSpace(*workspace), Workers: *workers,
	})
	if err != nil {
		failure := executionFailure(err, "run this child only through profiles benchmark")
		r.renderer.failure("measurement.lifecycle", failure, options)
		return failure.Code
	}
	observation, err := observer.Complete(result)
	if err != nil {
		failure := executionFailure(err, "inspect the generated lifecycle artifacts")
		r.renderer.failure("measurement.lifecycle", failure, options)
		return failure.Code
	}
	if err := r.renderer.success(response{Command: "measurement.lifecycle", Data: observation, Report: result.ReportPath}, options); err != nil {
		failure := executionFailure(err, "check the measurement output stream")
		r.renderer.failure("measurement.lifecycle", failure, options)
		return failure.Code
	}
	return exitSuccess
}

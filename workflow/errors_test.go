package workflow

import (
	"context"
	"errors"
	"testing"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/failure"
)

func TestWorkflowBoundaryErrorKinds(t *testing.T) {
	engine, err := New(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	profileID := credential.ProfileID("bq96-32-size")
	tests := []struct {
		name string
		want failure.Kind
		run  func() error
	}{
		{
			name: "unknown profile", want: failure.Usage,
			run: func() error {
				_, err := engine.RunProfile(context.Background(), RunProfileRequest{ProfileID: "unknown"})
				return err
			},
		},
		{
			name: "missing verification context", want: failure.Usage,
			run: func() error {
				_, err := engine.VerifyPresentation(context.Background(), VerifyRequest{ProfileID: profileID})
				return err
			},
		},
		{
			name: "missing presentation input", want: failure.InvalidArtifact,
			run: func() error {
				dir := t.TempDir()
				_, err := engine.VerifyPresentation(context.Background(), VerifyRequest{
					ProfileID: profileID, Workspace: dir,
				})
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.run()
			if err == nil || failure.KindOf(err) != test.want {
				t.Fatalf("kind=%d error=%v, want %d", failure.KindOf(err), err, test.want)
			}
		})
	}
}

func TestCanceledWorkflowErrorPreservesContextCause(t *testing.T) {
	engine, err := New(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = engine.ListProfiles(ctx)
	if failure.KindOf(err) != failure.Canceled || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error kind=%d error=%v", failure.KindOf(err), err)
	}
}

func TestWorkflowFailureWrappersCoverOperationalCategories(t *testing.T) {
	cause := errors.New("classified")
	tests := []struct {
		name string
		want failure.Kind
		wrap func(error) error
	}{
		{"usage", failure.Usage, usageFailure},
		{"artifact", failure.InvalidArtifact, artifactFailure},
		{"verification", failure.Verification, verificationFailure},
		{"rate-limit", failure.RateLimit, rateLimitFailure},
		{"internal", failure.Internal, internalFailure},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.wrap(cause)
			if failure.KindOf(err) != test.want || !errors.Is(err, cause) {
				t.Fatalf("kind=%d error=%v, want %d with preserved cause", failure.KindOf(err), err, test.want)
			}
		})
	}
}

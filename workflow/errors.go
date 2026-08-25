package workflow

import "arc-spruce.invalid/artifact/internal/failure"

func usageFailure(err error) error {
	return failure.Wrap(failure.Usage, err)
}

func artifactFailure(err error) error {
	return failure.Wrap(failure.InvalidArtifact, err)
}

func verificationFailure(err error) error {
	return failure.Wrap(failure.Verification, err)
}

func rateLimitFailure(err error) error {
	return failure.Wrap(failure.RateLimit, err)
}

func internalFailure(err error) error {
	return failure.Wrap(failure.Internal, err)
}

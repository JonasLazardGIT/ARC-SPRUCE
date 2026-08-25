package failure

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestWrapPreservesTextCauseAndFirstClassification(t *testing.T) {
	cause := errors.New("bad artifact")
	err := Wrap(InvalidArtifact, fmt.Errorf("decode: %w", cause))
	if got := KindOf(err); got != InvalidArtifact {
		t.Fatalf("kind=%d, want %d", got, InvalidArtifact)
	}
	if err.Error() != "decode: bad artifact" || !errors.Is(err, cause) {
		t.Fatalf("wrapped error lost text or cause: %v", err)
	}
	if got := KindOf(Wrap(Internal, err)); got != InvalidArtifact {
		t.Fatalf("outer wrap replaced authoritative kind: %d", got)
	}
}

func TestCancellationOverridesOrdinaryClassification(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		err := Wrap(Internal, fmt.Errorf("stage: %w", cause))
		if got := KindOf(err); got != Canceled {
			t.Fatalf("kind=%d, want %d", got, Canceled)
		}
		if !errors.Is(err, cause) {
			t.Fatalf("cancellation cause was not preserved: %v", err)
		}
	}
}

// Package failure classifies user-facing workflow failures without changing
// their text or their errors.Is/errors.As chains.
package failure

import (
	"context"
	"errors"
)

// Kind identifies the stable, non-secret category of a workflow failure.
type Kind uint8

const (
	// Unknown means that an error has not crossed a classified boundary.
	Unknown Kind = iota
	// Usage identifies invalid requests or runtime configuration.
	Usage
	// InvalidArtifact identifies malformed, stale, or mismatched persisted input.
	InvalidArtifact
	// Verification identifies a cryptographic verification failure.
	Verification
	// RateLimit identifies nonce reuse or accepted-tag replay rejection.
	RateLimit
	// Internal identifies an operational or implementation failure.
	Internal
	// Canceled identifies context cancellation or deadline expiry.
	Canceled
)

type classifiedError struct {
	kind Kind
	err  error
}

func (err *classifiedError) Error() string { return err.err.Error() }
func (err *classifiedError) Unwrap() error { return err.err }

// Wrap assigns kind to err. Existing classifications are preserved, while
// context cancellation always receives the Canceled kind.
func Wrap(kind Kind, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		kind = Canceled
	}
	var existing *classifiedError
	if errors.As(err, &existing) {
		if kind != Canceled || existing.kind == Canceled {
			return err
		}
	}
	if kind == Unknown {
		return err
	}
	return &classifiedError{kind: kind, err: err}
}

// KindOf returns the first classification in err's wrapping chain. Plain
// context cancellation is classified even when it has not crossed Wrap.
func KindOf(err error) Kind {
	if err == nil {
		return Unknown
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return Canceled
	}
	var classified *classifiedError
	if errors.As(err, &classified) {
		return classified.kind
	}
	return Unknown
}

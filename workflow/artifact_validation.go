package workflow

import (
	"fmt"
	"slices"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/piop"
)

func validatePersistedProofParameters(kind string, ncols, lvcsNCols, nLeaves int, omega []uint64, spec *persistedProofParameters) error {
	if spec == nil {
		return fmt.Errorf("%s is missing its profile proof parameters; rerun setup and issuance", kind)
	}
	if ncols <= 0 || lvcsNCols < ncols || nLeaves <= 0 {
		return fmt.Errorf("%s has invalid proof geometry ncols=%d lvcs_ncols=%d nleaves=%d", kind, ncols, lvcsNCols, nLeaves)
	}
	if spec.NCols != ncols || spec.LVCSNCols != lvcsNCols || spec.NLeaves != nLeaves {
		return fmt.Errorf("%s outer and bound proof geometry differ", kind)
	}
	if len(omega) != ncols {
		return fmt.Errorf("%s omega length=%d want exact ncols=%d", kind, len(omega), ncols)
	}
	if spec.Ell <= 0 || spec.EllPrime <= 0 || spec.Eta <= 0 || spec.Theta <= 0 || spec.Rho <= 0 {
		return fmt.Errorf("%s has incomplete proof relation geometry", kind)
	}
	if _, _, err := credential.ResolveIntGenISISTranscript(spec.TranscriptMode); err != nil {
		return fmt.Errorf("%s transcript identity: %w", kind, err)
	}
	if _, err := credential.ResolveIntGenISISTranscriptOmission(spec.TranscriptOmissionMode); err != nil {
		return fmt.Errorf("%s transcript omission identity: %w", kind, err)
	}
	if !spec.FixedTranscriptSize {
		return fmt.Errorf("%s must use the fixed retained transcript shape", kind)
	}
	profile, ok := credential.LookupProfile(spec.ProfileID)
	if !ok {
		return fmt.Errorf("%s names unknown profile %q", kind, spec.ProfileID)
	}
	expected, err := piop.NewIssuanceProfileConfig(profile)
	if err != nil {
		return fmt.Errorf("%s profile binding: %w", kind, err)
	}
	expectedSpec, err := persistedProofParametersFromConfig(expected)
	if err != nil {
		return fmt.Errorf("%s profile binding: %w", kind, err)
	}
	if *spec != *expectedSpec {
		return fmt.Errorf("%s persisted parameters do not match profile %s", kind, profile.ID)
	}
	return nil
}

func validatePersistedOmega(kind string, persisted, expected []uint64) error {
	if !slices.Equal(persisted, expected) {
		return fmt.Errorf("%s omega does not match the independently resolved profile transcript", kind)
	}
	return nil
}

func validateMatchingProofParameters(leftKind string, left *persistedProofParameters, rightKind string, right *persistedProofParameters) error {
	if left == nil || right == nil || *left != *right {
		return fmt.Errorf("%s and %s profile proof parameters differ", leftKind, rightKind)
	}
	return nil
}

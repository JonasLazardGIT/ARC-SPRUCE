package piop

import (
	"bytes"
	"fmt"
	"io"

	decs "arc-spruce.invalid/artifact/decs"
)

func sampleProofSalt(opts proofConfig) ([]byte, error) {
	if _, err := opts.protocolBinding(); err != nil {
		return nil, err
	}
	salt := make([]byte, fsSaltBytesForOpts(opts))
	if len(salt) < decs.MinSaltBytes || len(salt) > decs.MaxSaltBytes {
		return nil, fmt.Errorf("PIOP: salt width=%d outside DECS range %d..%d", len(salt), decs.MinSaltBytes, decs.MaxSaltBytes)
	}
	if _, err := io.ReadFull(proofEntropy(opts.Entropy), salt); err != nil {
		return nil, fmt.Errorf("PIOP: sample proof-global salt: %w", err)
	}
	return salt, nil
}

func commitmentContext(opts proofConfig, salt []byte, role decs.CommitmentRole) (decs.CommitmentContext, error) {
	binding, err := opts.protocolBinding()
	if err != nil {
		return decs.CommitmentContext{}, err
	}
	ctx := decs.CommitmentContext{Identity: binding, Role: role, Salt: append([]byte(nil), salt...)}
	if err := ctx.Validate(); err != nil {
		return decs.CommitmentContext{}, err
	}
	return ctx, nil
}

func commitmentContextForProof(proof *Proof, role decs.CommitmentRole) (decs.CommitmentContext, error) {
	binding, err := proof.protocolBinding()
	if err != nil {
		return decs.CommitmentContext{}, err
	}
	ctx := decs.CommitmentContext{Identity: binding, Role: role, Salt: append([]byte(nil), proof.Salt...)}
	if err := ctx.Validate(); err != nil {
		return decs.CommitmentContext{}, err
	}
	return ctx, nil
}

func newMainCommitmentContext(opts proofConfig, salt []byte) (decs.CommitmentContext, error) {
	return commitmentContext(opts, salt, decs.CommitmentRoleMain)
}

func mainCommitmentContextForProof(proof *Proof) (decs.CommitmentContext, error) {
	return commitmentContextForProof(proof, decs.CommitmentRoleMain)
}

func validateProfileConfig(opts proofConfig) error {
	if err := opts.ExecutionPolicy.Validate(); err != nil {
		return err
	}
	if err := validateProfileDerivedOptions(opts); err != nil {
		return err
	}
	return validateProtocolWidths(opts)
}

func validateProverCommitmentContext(actual, expected decs.CommitmentContext) error {
	if err := actual.Validate(); err != nil {
		return err
	}
	if actual.Identity != expected.Identity || actual.Role != expected.Role || !bytes.Equal(actual.Salt, expected.Salt) {
		return fmt.Errorf("PIOP: prover commitment context does not match proof context")
	}
	return nil
}

func validateOpeningRole(open *decs.DECSOpening, role decs.CommitmentRole) error {
	if open == nil {
		return fmt.Errorf("PIOP: missing opening")
	}
	if open.Role != role {
		return fmt.Errorf("PIOP: opening role is not canonical")
	}
	if !decs.IsSupportedTapeBytes(open.TapeBytes) || len(open.Tapes) != open.EntryCount() {
		return fmt.Errorf("PIOP: malformed selective tape payload")
	}
	for i, tape := range open.Tapes {
		if len(tape) != open.TapeBytes {
			return fmt.Errorf("PIOP: tape %d width=%d want=%d", i, len(tape), open.TapeBytes)
		}
	}
	return nil
}

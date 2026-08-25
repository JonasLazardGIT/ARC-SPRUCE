package piop

import (
	"fmt"
	"slices"

	swDomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

// validateAndResolve validates the prepared build and resolves immutable
// domains and widths. It consumes no entropy.
func (pipeline credentialProofPipeline) validateAndResolve() (*credentialProofBuildState, error) {
	pub, wit, set := pipeline.public, pipeline.witness, pipeline.constraints
	opts, prepared := pipeline.options, pipeline.prepared
	if err := validateProfileConfig(opts); err != nil {
		return nil, err
	}
	if err := validateAggregateROQueryBudget(opts); err != nil {
		return nil, err
	}
	if prepared == nil {
		return nil, fmt.Errorf("credential proof construction requires prepared rows and domain")
	}
	if prepared.preparedDomain == nil {
		return nil, fmt.Errorf("prepared credential build has no immutable domain")
	}
	if !prepared.authenticatedRowProvenance {
		return nil, fmt.Errorf("prepared credential build lacks authenticated row provenance")
	}
	if !pub.IntGenISIS {
		return nil, fmt.Errorf("only the retained IntGenISIS credential relation is supported")
	}
	if opts.Phase == protocolid.PhaseShowing && wit.CoeffNativeShowing == nil {
		return nil, fmt.Errorf("retained showing relation requires a showing witness")
	}
	if opts.Phase == protocolid.PhaseIssuance && wit.CoeffNativeShowing != nil {
		return nil, fmt.Errorf("issuance relation rejects a showing witness")
	}

	ringQ := prepared.ringQ
	if ringQ == nil || len(ringQ.Modulus) != 1 {
		return nil, fmt.Errorf("prepared credential build has invalid ring")
	}
	nLeaves := opts.NLeaves
	if nLeaves <= 0 {
		return nil, fmt.Errorf("invalid retained leaf count %d", nLeaves)
	}
	ncols := opts.LVCSNCols
	if ncols <= 0 {
		return nil, fmt.Errorf("invalid retained LVCS column count %d", ncols)
	}
	binding := swDomain.Binding{Q: ringQ.Modulus[0], NLeaves: nLeaves, OmegaSize: ncols, Ell: opts.Ell}
	if err := prepared.preparedDomain.ValidateBinding(binding); err != nil {
		return nil, fmt.Errorf("prepared credential domain: %w", err)
	}
	if prepared.relationIdentity != pub.HashRelation {
		return nil, fmt.Errorf("prepared credential relation mismatch: got %q want %q", prepared.relationIdentity, pub.HashRelation)
	}
	omega := prepared.preparedDomain.CopyRange(0, ncols)
	if len(prepared.omega) != ncols || !slices.Equal(prepared.omega, omega) {
		return nil, fmt.Errorf("prepared credential omega differs from immutable domain")
	}
	domainPoints := prepared.domainPoints
	if len(domainPoints) != nLeaves {
		return nil, fmt.Errorf("prepared credential domain cache len=%d want %d", len(domainPoints), nLeaves)
	}
	var err error
	pub, err = publicInputsWithRingDegree(pub, int(ringQ.N))
	if err != nil {
		return nil, err
	}
	witnessNCols := opts.NCols
	if witnessNCols <= 0 {
		return nil, fmt.Errorf("invalid retained witness column count %d", witnessNCols)
	}
	if ncols < witnessNCols || len(omega) < witnessNCols {
		return nil, fmt.Errorf("witness width=%d exceeds lvcs/domain width=%d/%d", witnessNCols, ncols, len(omega))
	}
	if set.ParallelCount <= 0 || set.AggregateCount <= 0 {
		return nil, fmt.Errorf("invalid retained constraint counts parallel=%d aggregate=%d", set.ParallelCount, set.AggregateCount)
	}
	if prepared.witnessNCols <= 0 {
		return nil, fmt.Errorf("prepared credential witness width is not positive")
	}
	witnessNCols = prepared.witnessNCols
	if ncols < witnessNCols {
		return nil, fmt.Errorf("prepared lvcs omega len=%d < witness ncols=%d", ncols, witnessNCols)
	}
	if len(prepared.omegaWitness) != witnessNCols || !slices.Equal(prepared.omegaWitness, omega[:witnessNCols]) {
		return nil, fmt.Errorf("prepared credential witness omega differs from immutable domain")
	}
	if required := requiredExplicitPCSNColsForRows(ringQ, prepared.rowInputs, opts.Ell); required > ncols {
		return nil, fmt.Errorf("explicit pcs width %d is too small for committed row degree; need at least %d", ncols, required)
	}
	statement, err := canonicalPublicStatementWithLayoutBytes(pub, prepared.rowLayout)
	if err != nil {
		return nil, fmt.Errorf("canonical public statement: %w", err)
	}
	return &credentialProofBuildState{
		public: pub, constraints: set, options: opts, prepared: prepared,
		ringQ: ringQ, omega: omega, omegaWitness: prepared.omegaWitness,
		domainPoints: domainPoints, witnessNCols: witnessNCols,
		rows: prepared.rows, rowInputs: prepared.rowInputs, rowLayout: prepared.rowLayout,
		witnessCount:         prepared.witnessCount,
		publicStatementBytes: statement,
	}, nil
}

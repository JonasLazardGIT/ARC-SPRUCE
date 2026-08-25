package piop

import (
	"fmt"
	"time"

	decs "arc-spruce.invalid/artifact/decs"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	lvcs "arc-spruce.invalid/artifact/lvcs"
)

// preparePCSRows samples the retained K masks, constructs the physical PCS
// rows, and authenticates every direct row head. Its two entropy calls remain
// in their canonical order.
func (state *credentialProofBuildState) preparePCSRows() error {
	set, opts := state.constraints, state.options
	degree, err := deriveMaskDegree(state.ringQ, opts, set.ParallelAlgDeg, set.AggregatedAlgDeg, state.omegaWitness)
	if err != nil {
		return fmt.Errorf("derive mask degree: %w", err)
	}
	if opts.Eta <= 0 {
		return fmt.Errorf("invalid Eta=%d", opts.Eta)
	}
	state.maskDegree = degree
	state.decsParams = applyDECSCollisionWidth(decs.Params{Degree: degree, Eta: opts.Eta, TapeBytes: 16}, opts)

	rho := opts.Rho
	if rho <= 0 {
		return fmt.Errorf("invalid retained rho=%d", rho)
	}
	logical, err := normalizePreparedCredentialLogicalRows(
		state.ringQ, state.public, state.rows, state.rowInputs, state.rowLayout,
		state.witnessCount, state.omegaWitness, state.witnessNCols,
	)
	if err != nil {
		return fmt.Errorf("normalize logical rows: %w", err)
	}
	field, err := deriveSmallFieldParamsNoRows(state.ringQ, state.omegaWitness, opts.Theta)
	if err != nil {
		return fmt.Errorf("small-field params: %w", err)
	}
	if field.K == nil {
		return fmt.Errorf("missing K field for theta=%d", opts.Theta)
	}
	state.smallField = field.K
	state.smallOmegaS1 = append([]uint64(nil), field.OmegaS1.Limb...)
	state.smallMuInv = append([]uint64(nil), field.MuInv.Limb...)
	state.smallNCols = len(state.omega)

	masks, err := sampleIndependentMaskPolynomialsK(
		state.ringQ, state.smallField, rho, degree, state.omegaWitness, opts.Entropy,
	)
	if err != nil {
		return fmt.Errorf("sample extension-field masks: %w", err)
	}
	if len(masks) != rho {
		return fmt.Errorf("expected %d K masks, got %d", rho, len(masks))
	}
	pcsRows, err := buildSmallFieldPCSRowsFromLiteralInputs(
		state.ringQ, state.omegaWitness, len(state.omega), opts.Ell,
		state.smallField, kf.Elem{Limb: append([]uint64(nil), state.smallOmegaS1...)},
		logical.RowInputs, masks, degree, opts.Entropy,
	)
	if err != nil {
		return fmt.Errorf("small-field pcs rows: %w", err)
	}
	state.rowInputs = pcsRows.RowInputs
	state.witnessCount = pcsRows.WitnessCount
	state.maskRowOffset = pcsRows.MaskRowOffset
	state.maskRowCount = pcsRows.MaskRowCount
	state.pcsGeometry = pcsRows.pcsGeometry
	if rowDegree := rowOracleDegreeFloor(state.ringQ, state.rowInputs, opts.Ell); rowDegree >= 0 {
		state.decsParams.Degree = rowDegree
	}
	for rowIndex := range state.rowInputs {
		row := state.rowInputs[rowIndex]
		if row.Poly == nil && len(row.PolyCoeffs) == 0 {
			continue
		}
		authenticated, err := lvcs.AuthenticateDirectRowHead(state.ringQ, state.prepared.preparedDomain, row)
		if err != nil {
			return fmt.Errorf("authenticate retained row %d: %w", rowIndex, err)
		}
		state.rowInputs[rowIndex] = authenticated
	}
	return nil
}

// commitRows samples the proof salt and commits the authenticated rows. No
// later stage may consume entropy before this method returns.
func (state *credentialProofBuildState) commitRows() error {
	opts := state.options
	proofSalt, err := sampleProofSalt(opts)
	if err != nil {
		return err
	}
	context, err := newMainCommitmentContext(opts, proofSalt)
	if err != nil {
		return err
	}
	start := phaseTimingStart(opts.PhaseRecorder)
	root, key, layout, err := commitRows(
		state.ringQ, state.rowInputs, opts.Ell, state.decsParams,
		state.witnessCount, state.maskRowOffset, state.maskRowCount,
		state.prepared.preparedDomain, context, opts.PhaseRecorder, opts.Entropy,
		opts.ExecutionPolicy,
	)
	if opts.PhaseRecorder != nil {
		opts.PhaseRecorder.RecordDuration(phasePrefixForRowLayout(state.rowLayout)+".lvcs_commit_total", time.Since(start))
	}
	if err != nil {
		return fmt.Errorf("commit rows: %w", err)
	}
	state.proofSalt, state.rootHash = proofSalt, root
	state.proverKey, state.oracleLayout = key, layout
	state.pcsGeometry.OracleLayout = layout

	prepared := state.prepared
	prepared.builtPK = key
	prepared.rowInputs = state.rowInputs
	prepared.rowLayout = state.rowLayout
	prepared.decsParams = state.decsParams
	prepared.maskRowOffset = state.maskRowOffset
	prepared.witnessCount = state.witnessCount
	prepared.domainPoints = state.domainPoints
	return nil
}

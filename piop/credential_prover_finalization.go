package piop

import "fmt"

// finalizeProof constructs the retained semantic relation and runs the four
// Fiat--Shamir rounds, Q construction, and canonical opening stages.
func (state *credentialProofBuildState) finalizeProof() (*Proof, error) {
	set, opts := state.constraints, state.options
	factory, err := intGenISISSemanticKFactory(
		state.ringQ, state.smallField, state.public, state.rowLayout,
		state.omegaWitness, state.domainPoints, opts, state.prepared.showingReplay,
	)
	if err != nil {
		return nil, fmt.Errorf("semantic relation: %w", err)
	}
	input := maskingFSInput{
		RingQ:                      state.ringQ,
		Opts:                       opts,
		Omega:                      state.omega,
		OmegaWitness:               state.omegaWitness,
		DomainPoints:               state.domainPoints,
		RootHash:                   state.rootHash,
		Salt:                       append([]byte(nil), state.proofSalt...),
		PK:                         state.proverKey,
		OracleLayout:               state.oracleLayout,
		rowLayout:                  state.rowLayout,
		ParallelConstraintCount:    set.ParallelCount,
		AggregateConstraintCount:   set.AggregateCount,
		PRFTagPublic:               append([]int64(nil), state.public.Tag...),
		HashRelation:               state.public.HashRelation,
		RowInputs:                  state.rowInputs,
		MaskRowOffset:              state.maskRowOffset,
		MaskRowCount:               state.maskRowCount,
		pcsGeometry:                state.pcsGeometry,
		MaskDegreeBound:            state.maskDegree,
		NCols:                      state.witnessNCols,
		PCSNCols:                   state.smallNCols,
		DecsParams:                 state.decsParams,
		PublicStatementBytes:       state.publicStatementBytes,
		SmallFieldOmegaS1:          state.smallOmegaS1,
		SmallFieldMuInv:            state.smallMuInv,
		SmallFieldK:                state.smallField,
		SemanticKConstraintFactory: factory,
	}
	proof, err := runMaskingFS(input)
	if err != nil {
		return nil, fmt.Errorf("masking stage: %w", err)
	}
	proof.HashRelation = state.public.HashRelation
	return proof, nil
}

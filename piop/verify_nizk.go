package piop

import (
	"errors"
	"fmt"

	decs "arc-spruce.invalid/artifact/decs"
	swDomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/protocolid"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// verifyNIZKWithReplay replays the verifier transcript and constraint checks.
func verifyNIZKWithReplay(proof *Proof, replay *constraintReplay) (okLin, okEq4, okSum bool, err error) {
	return verifyNIZK(proof, replay)
}

// verifierRowDegreeBound derives the sole admissible LVCS row-degree cap from
// trusted verifier geometry. The serialized field is only a consistency check;
// editing it cannot raise the verifier's degree budget.
func verifierRowDegreeBound(proof *Proof, lvcsNCols, ell int) (int, error) {
	if proof == nil {
		return 0, errors.New("nil proof")
	}
	if lvcsNCols <= 0 || ell <= 0 {
		return 0, fmt.Errorf("invalid trusted row geometry ncols=%d ell=%d", lvcsNCols, ell)
	}
	maxInt := int(^uint(0) >> 1)
	if lvcsNCols > maxInt-ell+1 {
		return 0, fmt.Errorf("trusted row geometry overflows int: ncols=%d ell=%d", lvcsNCols, ell)
	}
	expected := lvcsNCols + ell - 1
	if proof.RowDegreeBound != expected {
		return 0, fmt.Errorf("row degree bound=%d want verifier-derived %d", proof.RowDegreeBound, expected)
	}
	return expected, nil
}

func validateRetainedVerifierBounds(proof *Proof) error {
	if proof == nil {
		return errors.New("VerifyNIZK: nil proof")
	}
	if err := validateIntGenISISDegreeCaps(proof.MaskDegreeBound, proof.QDegreeBound, IntGenISISRelationDegreeBounds().DQ); err != nil {
		return fmt.Errorf("VerifyNIZK: %w", err)
	}
	return nil
}

type nizkVerifierPipeline struct {
	identity            protocolid.Binding
	ringQ               *ring.Ring
	q                   uint64
	ncols, witnessNCols int
	pcsNCols, ell       int
	vTargets, barSets   [][]uint64
	preparedDomain      *swDomain.Prepared
	omega, domainPoints []uint64
	pcsOpening          *decs.DECSOpening
	rRows, eta          int
}

// prepareNIZKVerifier validates the proof envelope, immutable identity, domain,
// geometry, and opening shape before any Fiat--Shamir replay is attempted.
func prepareNIZKVerifier(proof *Proof) (*nizkVerifierPipeline, error) {
	if proof == nil {
		return nil, errors.New("VerifyNIZK: nil proof")
	}
	if proof.Theta <= 1 {
		return nil, fmt.Errorf("VerifyNIZK: retained proof requires theta>1, got %d", proof.Theta)
	}
	if err := validateRetainedVerifierBounds(proof); err != nil {
		return nil, err
	}
	identity, err := proof.protocolBinding()
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	vTargets := proof.VTargetsMatrix()
	if len(vTargets) == 0 || len(vTargets[0]) == 0 {
		return nil, errors.New("VerifyNIZK: missing VTargets")
	}
	barSets := proof.BarSetsMatrix()
	if len(barSets) == 0 || len(barSets[0]) == 0 {
		return nil, errors.New("VerifyNIZK: missing BarSets")
	}
	if proof.PCSOpening == nil {
		return nil, errors.New("VerifyNIZK: missing PCS opening")
	}
	if len(proof.Digests[0]) == 0 || len(proof.Digests[1]) == 0 || len(proof.Digests[3]) == 0 {
		return nil, errors.New("VerifyNIZK: incomplete transcript digests")
	}
	if err := validateProofFSDigestWidths(proof); err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	ringQ, err := loadParamsRingForOpts(proofConfig{RingDegree: proof.RingDegree})
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: load parameters: %w", err)
	}
	if err := validateProofRingDegree(proof, int(ringQ.N)); err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	q := ringQ.Modulus[0]
	ncols := proof.LVCSNColsUsed
	if ncols <= 0 || len(vTargets[0]) != ncols {
		return nil, fmt.Errorf("VerifyNIZK: invalid or mismatched lvcs_ncols=%d vtarget_cols=%d", ncols, len(vTargets[0]))
	}
	witnessNCols, pcsNCols := proof.NColsUsed, proof.PCSNColsUsed
	if witnessNCols <= 0 {
		return nil, errors.New("VerifyNIZK: missing witness ncols")
	}
	if pcsNCols <= 0 || pcsNCols != ncols || pcsNCols < witnessNCols {
		return nil, fmt.Errorf("VerifyNIZK: invalid pcs_ncols=%d (lvcs=%d witness=%d)", pcsNCols, ncols, witnessNCols)
	}
	if proof.pcsGeometry.Kind != pcsGeometryKindSmallFieldMatrix {
		return nil, fmt.Errorf("VerifyNIZK: retained proof requires %s geometry, got %q", pcsGeometryKindSmallFieldMatrix, proof.pcsGeometry.Kind)
	}
	if proof.pcsGeometry.SmallFieldSource != pcsGeometrySmallFieldSourceLiteralRows {
		return nil, fmt.Errorf("VerifyNIZK: retained proof requires small-field source %q, got %q", pcsGeometrySmallFieldSourceLiteralRows, proof.pcsGeometry.SmallFieldSource)
	}
	layerSize := witnessNCols + proof.Theta
	if proof.pcsGeometry.ReplayWitnessRows <= 0 || proof.pcsGeometry.ReplayWitnessRows%layerSize != 0 {
		return nil, fmt.Errorf("VerifyNIZK: invalid small-field replay rows=%d layer_size=%d", proof.pcsGeometry.ReplayWitnessRows, layerSize)
	}
	if err := validateSmallFieldProof(proof); err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	ell := len(proof.Tail)
	if proof.domainMode != domainModeExplicit || proof.NLeavesUsed <= 0 {
		return nil, fmt.Errorf("VerifyNIZK: invalid explicit domain mode=%d leaves=%d", proof.domainMode, proof.NLeavesUsed)
	}
	if pcsNCols+ell > proof.NLeavesUsed {
		return nil, fmt.Errorf("VerifyNIZK: explicit domain requires pcs_ncols+ell <= nleaves (pcs_ncols=%d, ell=%d, nleaves=%d)", pcsNCols, ell, proof.NLeavesUsed)
	}
	preparedDomain, _, err := prepareRetainedDomain(identity, q, proof.NLeavesUsed, witnessNCols, pcsNCols, ell)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: explicit domain: %w", err)
	}
	omega := preparedDomain.CopyRange(0, pcsNCols)
	if err := checkOmega(omega, q); err != nil {
		return nil, fmt.Errorf("VerifyNIZK: invalid Ω: %w", err)
	}
	if err := validateOpeningRole(proof.PCSOpening, decs.CommitmentRoleMain); err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	return &nizkVerifierPipeline{
		identity: identity, ringQ: ringQ, q: q, ncols: ncols, witnessNCols: witnessNCols, pcsNCols: pcsNCols, ell: ell,
		vTargets: vTargets, barSets: barSets, preparedDomain: preparedDomain, omega: omega,
		domainPoints: preparedDomain.CopyPoints(), pcsOpening: proof.PCSOpening,
		rRows: proof.PCSOpening.R, eta: proof.PCSOpening.Eta,
	}, nil
}

type nizkFSLVCSState struct {
	fs       *fsTranscript
	verifier *lvcs.VerifierState
}

type nizkChallengeState struct {
	coeffMatrix [][]uint64
	round4      []byte
}

type nizkOpeningState struct {
	qPayload [][]uint64
}

func verifyNIZK(proof *Proof, replay *constraintReplay) (okLin, okEq4, okSum bool, err error) {
	pipeline, err := prepareNIZKVerifier(proof)
	if err != nil {
		return false, false, false, err
	}
	fsState, err := pipeline.replayFSAndBindLVCS(proof, replay)
	if err != nil {
		return false, false, false, err
	}
	challengeState, err := pipeline.replayChallengesAndQTranscript(proof, fsState.fs)
	if err != nil {
		return false, false, false, err
	}
	openingState, linearAccepted, err := pipeline.verifyTailAndOpenings(proof, fsState.verifier, challengeState)
	if err != nil {
		return linearAccepted, false, false, err
	}
	if err := pipeline.replayRetainedConstraints(proof, replay, openingState); err != nil {
		return true, false, false, err
	}
	return true, true, true, nil
}

// replayFSAndBindLVCS verifies round zero and binds its Gamma challenge and
// response polynomials to the main commitment before later rounds are read.
func (pipeline *nizkVerifierPipeline) replayFSAndBindLVCS(proof *Proof, replay *constraintReplay) (*nizkFSLVCSState, error) {
	fs, err := newFSForProof(proof)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: Fiat-Shamir policy: %w", err)
	}
	rootBytes := append([]byte(nil), proofRootBytes(proof)...)
	if !decs.IsSupportedHashBytes(len(rootBytes)) {
		return nil, fmt.Errorf("VerifyNIZK: invalid full retained root width %d", len(rootBytes))
	}
	mainCtx, err := mainCommitmentContextForProof(proof)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	if replay == nil || len(replay.PublicStatementBytes) == 0 {
		return nil, errors.New("VerifyNIZK: missing verifier-reconstructed public statement")
	}
	material := [][]byte{rootBytes, replay.PublicStatementBytes}
	h1, err := verifyRoundDigest(fs, 0, proof.Ctr[0], material, proof.Digests[0], proof.Kappa[0])
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: Fiat-Shamir round 0: %w", err)
	}
	gammaRNG, err := newFSRNGForBinding(pipeline.identity, protocolid.PurposeGamma, h1)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: expand Fiat-Shamir round 0: %w", err)
	}
	gamma, err := sampleFSMatrix(pipeline.eta, pipeline.rRows, pipeline.q, gammaRNG)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: expand Fiat-Shamir round 0: %w", err)
	}
	if len(proof.R) != pipeline.eta {
		return nil, fmt.Errorf("VerifyNIZK: expected %d R-polynomials, got %d", pipeline.eta, len(proof.R))
	}
	rowDegreeBound, err := verifierRowDegreeBound(proof, pipeline.ncols, pipeline.ell)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	params := decs.Params{
		Degree: rowDegreeBound, Eta: pipeline.eta,
		TapeBytes: pipeline.pcsOpening.TapeBytes, HashBytes: len(rootBytes),
	}
	verifier, err := lvcs.NewPreparedVerifier(
		pipeline.ringQ,
		pipeline.rRows,
		params,
		pipeline.ncols,
		pipeline.preparedDomain,
		mainCtx,
		lvcs.VerifierTranscript{
			RootHash:            rootBytes,
			Gamma:               gamma,
			ResponsePolynomials: proof.R,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: build LVCS verifier: %w", err)
	}
	return &nizkFSLVCSState{fs: fs, verifier: verifier}, nil
}

// replayChallengesAndQTranscript verifies rounds one through three in order.
// Round two binds the canonical compact-Q transcript before the coefficient
// plan and final direct small-field payloads are accepted.
func (pipeline *nizkVerifierPipeline) replayChallengesAndQTranscript(proof *Proof, fs *fsTranscript) (*nizkChallengeState, error) {
	profileBytes, err := smallFieldProfileTranscriptBytes(pipeline.q, proof.Theta)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: %w", err)
	}
	h2, err := verifyRoundDigest(
		fs, 1, proof.Ctr[1], [][]byte{bytesFromUint64Matrix(proof.R), profileBytes}, proof.Digests[1], proof.Kappa[1],
	)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: Fiat-Shamir round 1: %w", err)
	}
	if len(proof.GammaPrimeK) == 0 {
		return nil, errors.New("VerifyNIZK: missing GammaPrimeK")
	}
	rows, cols := len(proof.GammaPrimeK), len(proof.GammaPrimeK[0])
	gammaPrimeRNG, err := newFSRNGForBinding(pipeline.identity, protocolid.PurposeParallelChallenge, h2)
	if err != nil {
		return nil, err
	}
	gammaPrime, err := sampleFSPolyTensorK(rows, cols, pipeline.witnessNCols, proof.Theta, pipeline.q, gammaPrimeRNG)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: expand parallel challenges: %w", err)
	}
	if !kTensor3Equal(gammaPrime, proof.GammaPrimeK) {
		return nil, errors.New("VerifyNIZK: GammaPrimeK mismatch")
	}
	aggRows, aggCols := len(proof.GammaAggK), 0
	if aggRows > 0 {
		aggCols = len(proof.GammaAggK[0])
	}
	gammaAggregateRNG, err := newFSRNGForBinding(pipeline.identity, protocolid.PurposeAggregateChallenge, h2, []byte{1})
	if err != nil {
		return nil, err
	}
	gammaAggregate, err := sampleFSVectorK(aggRows, aggCols, proof.Theta, pipeline.q, gammaAggregateRNG)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: expand aggregate challenges: %w", err)
	}
	if !kMatrixEqual(gammaAggregate, proof.GammaAggK) {
		return nil, errors.New("VerifyNIZK: GammaAggK mismatch")
	}
	omegaWitness := pipeline.omega[:pipeline.witnessNCols]
	qTranscript, err := canonicalQKernelTranscriptFromFull(proof.QPayloadMatrix(), omegaWitness, pipeline.q)
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: frame compact QPayload for Fiat-Shamir round 2: %w", err)
	}
	h3, err := verifyRoundDigest(fs, 2, proof.Ctr[2], [][]byte{qTranscript}, proof.Digests[2], proof.Kappa[2])
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: Fiat-Shamir round 2: %w", err)
	}
	if len(proof.CoeffMatrix) == 0 || len(proof.KPoint) == 0 {
		return nil, errors.New("VerifyNIZK: missing retained coefficient matrix or K points")
	}
	coeffMatrix := copyMatrix(proof.CoeffMatrix)
	if proofUsesSmallFieldLVCS(proof) {
		if err := verifySmallFieldCoeffPlan(proof, pipeline.ringQ, omegaWitness, pipeline.rRows, h3); err != nil {
			return nil, fmt.Errorf("VerifyNIZK: %w", err)
		}
	}
	transcript4 := smallFieldRound4DirectPayloads(proof)
	metadata, err := smallFieldTranscriptBytes(proof.SmallField)
	if err != nil {
		return nil, err
	}
	transcript4 = append(transcript4, metadata)
	h4, err := verifyRoundDigest(fs, 3, proof.Ctr[3], transcript4, proof.Digests[3], proof.Kappa[3])
	if err != nil {
		return nil, fmt.Errorf("VerifyNIZK: Fiat-Shamir round 3: %w", err)
	}
	return &nizkChallengeState{coeffMatrix: coeffMatrix, round4: h4}, nil
}

// verifyTailAndOpenings checks the sampled tail, the reduced LVCS opening,
// the bound Q payload, and the retained sum-over-Omega equation in that order.
func (pipeline *nizkVerifierPipeline) verifyTailAndOpenings(
	proof *Proof,
	verifier *lvcs.VerifierState,
	challenge *nizkChallengeState,
) (*nizkOpeningState, bool, error) {
	tailStart := pipeline.ncols + pipeline.ell
	tailLength := len(pipeline.domainPoints) - tailStart
	if tailLength < pipeline.ell {
		return nil, false, errors.New("VerifyNIZK: insufficient tail region")
	}
	if err := verifyTailChallenge(pipeline.identity, challenge.round4, proof.Tail, tailStart, tailLength, pipeline.ell); err != nil {
		return nil, false, fmt.Errorf("VerifyNIZK: %w", err)
	}
	if err := validateDistinctIndicesInRange(proof.Tail, tailStart, tailStart+tailLength); err != nil {
		return nil, false, fmt.Errorf("VerifyNIZK: invalid tail indices: %w", err)
	}
	if pipeline.pcsOpening.EntryCount() != len(proof.Tail) {
		return nil, false, fmt.Errorf("VerifyNIZK: positional opening entries=%d want %d", pipeline.pcsOpening.EntryCount(), len(proof.Tail))
	}
	input := smallFieldEvalInput(proof, pipeline.pcsOpening, challenge.coeffMatrix, pipeline.vTargets, pipeline.barSets)
	_, ok := verifier.VerifyReducedEvaluationOpening(input)
	if !ok {
		return nil, false, errors.New("VerifyNIZK: LVCS reduced evaluation rejected")
	}
	rhoQ := proofQRowsExpected(proof)
	if rhoQ <= 0 {
		return nil, true, errors.New("VerifyNIZK: invalid rho for Q commitment")
	}
	qPayload, err := resolveProofQPayloadRows(proof, rhoQ, proof.QDegreeBound, pipeline.q)
	if err != nil {
		return nil, true, fmt.Errorf("VerifyNIZK: Q payload: %w", err)
	}
	okSum, badRow, badSum := verifySumOnQPayload(qPayload, pipeline.witnessNCols, pipeline.domainPoints, pipeline.q)
	if _, err := buildQPayloadTailOpening(qPayload, proof.Tail, pipeline.domainPoints, pipeline.q); err != nil {
		return nil, true, fmt.Errorf("VerifyNIZK: Q payload tail view: %w", err)
	}
	if !okSum {
		return nil, true, fmt.Errorf("VerifyNIZK: ΣΩ failed (row=%d sum=%d)", badRow, badSum)
	}
	return &nizkOpeningState{qPayload: qPayload}, true, nil
}

// replayRetainedConstraints reconstructs the fixed extension field and split
// Q polynomial before invoking the retained issuance/showing relation replay.
func (pipeline *nizkVerifierPipeline) replayRetainedConstraints(
	proof *Proof,
	replay *constraintReplay,
	opening *nizkOpeningState,
) error {
	params, err := deriveSmallFieldParamsNoRows(
		pipeline.ringQ, pipeline.omega[:pipeline.witnessNCols], proof.Theta,
	)
	if err != nil {
		return fmt.Errorf("VerifyNIZK: fixed field profile: %w", err)
	}
	qK := restoreKPolysFromSplitCoeffRows(opening.qPayload, proof.Theta, pipeline.q)
	if len(qK) == 0 {
		return errors.New("VerifyNIZK: invalid split Q coefficient rows for theta>1")
	}
	if len(opening.qPayload) != proof.Theta {
		return fmt.Errorf("VerifyNIZK: QPayload rows=%d want theta=%d", len(opening.qPayload), proof.Theta)
	}
	return verifyNIZKConstraintReplay(nizkConstraintReplayInput{
		Proof: proof, Replay: replay,
		Field: params.K, QK: qK, NCols: pipeline.ncols,
	})
}

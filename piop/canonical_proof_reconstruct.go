package piop

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func reconstructCanonicalProof(g *canonicalProofGeometry, root, salt []byte, counters [4]uint64, matrices canonicalProofMatrices) (*Proof, error) {
	return constructCanonicalProof(g, root, salt, &counters, matrices, true)
}

// reconstructCanonicalProofEnvelope rebuilds only the transcript-derived
// envelope needed to authenticate an already-materialized prover proof. The
// matrix arguments remain borrowed and read-only for the duration of the
// call. Decode and public reconstruction continue to use the owning path.
func reconstructCanonicalProofEnvelope(g *canonicalProofGeometry, root, salt []byte, counters [4]uint64, matrices canonicalProofMatrices) (*Proof, error) {
	return constructCanonicalProof(g, root, salt, &counters, matrices, false)
}

// grindCanonicalProof is used by prover-side integration and focused codec
// tests to obtain the first accepted counter in each unchanged-kappa round.
// It is deliberately not used by decoding: a decoder authenticates the four
// counters supplied by the wire and never performs hidden extra grinding.
func constructCanonicalProof(g *canonicalProofGeometry, root, salt []byte, counters *[4]uint64, matrices canonicalProofMatrices, materializeMatrices bool) (*Proof, error) {
	if g == nil {
		return nil, errors.New("PIOP: canonical proof: nil geometry")
	}
	if len(root) != g.hashBytes || len(salt) != g.saltBytes {
		return nil, errors.New("PIOP: canonical proof: root or salt width mismatch")
	}
	if err := validateCanonicalProofMatrices(g, matrices); err != nil {
		return nil, err
	}
	proofFSOutputBits := g.opts.FSOutputBits
	rMatrix := matrices.r
	if materializeMatrices {
		rMatrix = copyMatrix(matrices.r)
	}
	proof := &Proof{
		ProfileID:           g.opts.ProfileID,
		ManifestDigest:      g.opts.ManifestDigest,
		Phase:               g.opts.Phase,
		RelationID:          g.opts.RelationID,
		LayoutID:            g.opts.LayoutID,
		RootHash:            append([]byte(nil), root...),
		RingDegree:          g.pub.RingDegree,
		HashRelation:        g.pub.HashRelation,
		FSOutputBits:        proofFSOutputBits,
		FixedTranscriptSize: true,
		Salt:                append([]byte(nil), salt...),
		Lambda:              g.opts.Lambda,
		Kappa:               g.opts.Kappa,
		Theta:               g.opts.Theta,
		R:                   rMatrix,
		QDegreeBound:        g.dQ,
		rowLayout:           g.layout,
		MaskRowOffset:       g.replayRows,
		MaskRowCount:        g.maskRows,
		RowDegreeBound:      g.rowDegree,
		MaskDegreeBound:     g.dQ,
		NColsUsed:           g.opts.NCols,
		PCSNColsUsed:        g.opts.LVCSNCols,
		LVCSNColsUsed:       g.opts.LVCSNCols,
		domainMode:          domainModeExplicit,
		NLeavesUsed:         g.opts.NLeaves,
		pcsGeometry: pcsGeometry{
			Kind:                pcsGeometryKindSmallFieldMatrix,
			SmallFieldSource:    pcsGeometrySmallFieldSourceLiteralRows,
			WitnessPackingCols:  g.opts.NCols,
			PCSNCols:            g.opts.LVCSNCols,
			Theta:               g.opts.Theta,
			Ell:                 g.opts.Ell,
			BlockCount:          g.witnessLayers,
			LogicalWitnessPolys: g.logicalRows,
			WitnessRows:         g.replayRows,
			ReplayWitnessRows:   g.replayRows,
			MaskRows:            g.maskRows,
		},
	}
	if counters != nil {
		proof.Ctr = *counters
	}
	proof.pcsGeometry.OracleLayout.Witness.Offset = 0
	proof.pcsGeometry.OracleLayout.Witness.Count = g.replayRows
	proof.pcsGeometry.OracleLayout.Mask.Offset = g.replayRows
	proof.pcsGeometry.OracleLayout.Mask.Count = g.maskRows
	if materializeMatrices {
		setCanonicalProofVTargets20(proof, matrices.vTargets)
		setCanonicalProofBarSets20(proof, matrices.barSets)
	} else {
		setCanonicalProofVTargets20Borrowed(proof, matrices.vTargets)
		setCanonicalProofBarSets20Borrowed(proof, matrices.barSets)
	}

	var (
		qCompact [][]uint64
		err      error
	)
	if len(matrices.qPayload) > 0 {
		qCompact, err = canonicalQKernelCompactWithWeights(matrices.qPayload, g.qConstantWeights, g.q)
		if err != nil {
			return nil, fmt.Errorf("PIOP: canonical proof: compact QPayload: %w", err)
		}
	}
	if len(matrices.qCompact) > 0 {
		if len(qCompact) > 0 && !reflect.DeepEqual(qCompact, matrices.qCompact) {
			return nil, errors.New("PIOP: canonical proof: full and compact QPayload representations disagree")
		}
		qCompact = matrices.qCompact
		if materializeMatrices {
			qCompact = copyMatrix(matrices.qCompact)
		}
	}
	if len(qCompact) != g.qRows || len(qCompact[0]) != g.qWireCols {
		return nil, errors.New("PIOP: canonical proof: missing or malformed compact QPayload")
	}
	// Restore the only omitted coordinate before h3 is derived.  This is a
	// deterministic function of the already-transmitted tail and Omega; it has
	// no access to the later evaluation challenge or Eq. (4) target.
	if materializeMatrices || len(matrices.qPayload) > 0 {
		reconstructedQ, reconstructErr := canonicalQKernelReconstructWithWeights(qCompact, g.qConstantWeights, g.q)
		if reconstructErr != nil {
			return nil, fmt.Errorf("PIOP: canonical proof: reconstruct QPayload: %w", reconstructErr)
		}
		if len(matrices.qPayload) > 0 && !reflect.DeepEqual(reconstructedQ, matrices.qPayload) {
			return nil, errors.New("PIOP: canonical proof: QPayload violates the pre-challenge support identity")
		}
		if materializeMatrices {
			setCanonicalProofQPayload20(proof, reconstructedQ)
		}
	}

	fs, err := newFSForProof(proof)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: Fiat-Shamir policy: %w", err)
	}
	_, err = deriveCanonicalProofRound(fs, proof, 0, counters, [][]byte{proof.RootHash, g.publicStatement})
	if err != nil {
		return nil, err
	}
	profileBytes, err := smallFieldProfileTranscriptBytes(g.q, g.opts.Theta)
	if err != nil {
		return nil, err
	}
	h2, err := deriveCanonicalProofRound(fs, proof, 1, counters, [][]byte{bytesFromUint64Matrix(proof.R), profileBytes})
	if err != nil {
		return nil, err
	}
	if g.fparCount <= 0 || g.faggCount <= 0 {
		return nil, errors.New("PIOP: canonical proof: missing prepared constraint-family geometry")
	}
	gammaPrimeRNG, err := newFSRNGForBinding(fs.params.Identity, protocolid.PurposeParallelChallenge, h2)
	if err != nil {
		return nil, err
	}
	proof.GammaPrimeK, err = sampleFSPolyTensorK(1, g.fparCount, g.opts.NCols, g.opts.Theta, g.q, gammaPrimeRNG)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: expand parallel challenges: %w", err)
	}
	gammaAggregateRNG, err := newFSRNGForBinding(fs.params.Identity, protocolid.PurposeAggregateChallenge, h2, []byte{1})
	if err != nil {
		return nil, err
	}
	proof.GammaAggK, err = sampleFSVectorK(1, g.faggCount, g.opts.Theta, g.q, gammaAggregateRNG)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: expand aggregate challenges: %w", err)
	}
	var qTranscript []byte
	if len(matrices.qCompactWire) > 0 {
		qTranscript, err = canonicalQKernelTranscriptPayloadBytes(len(qCompact), len(qCompact[0]), g.omegaWitness, g.q, matrices.qCompactWire)
	} else {
		qTranscript, err = canonicalQKernelTranscriptBytes(qCompact, g.omegaWitness, g.q)
	}
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: frame compact QPayload: %w", err)
	}
	h3, err := deriveCanonicalProofRound(fs, proof, 2, counters, [][]byte{qTranscript})
	if err != nil {
		return nil, err
	}
	kPointRNG, err := newFSRNGForBinding(fs.params.Identity, protocolid.PurposeEvaluationPoint, h3)
	if err != nil {
		return nil, err
	}
	kPointLimbs, kPoints, err := sampleSmallFieldKPoints(g.K, g.omegaWitness, 1, kPointRNG)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: derive K point: %w", err)
	}
	rows := make([][]uint64, g.totalRows)
	for i := range rows {
		rows[i] = make([]uint64, g.opts.LVCSNCols)
	}
	plan, err := buildSmallFieldCoeffPlan(
		g.ringQ, g.K, g.omegaWitness, rows, kPoints[0], g.omegaExtra, g.muInv,
		g.replayRows, g.replayRows, g.maskRows, g.dQ,
		g.opts.ExecutionPolicy.semanticWorkerCount(),
	)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: derive coefficient plan: %w", err)
	}
	if plan.QueryCount != g.queryCount || plan.WitnessLayers != g.witnessLayers {
		return nil, errors.New("PIOP: canonical proof: compiler/query geometry disagreement")
	}
	proof.KPoint = kPointLimbs
	proof.CoeffMatrix = plan.C
	if err := attachSmallFieldProof(proof, plan, g.opts.Eta, smallFieldTranscriptOmissionMode); err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: rebuild small-field metadata: %w", err)
	}
	transcript4 := smallFieldRound4DirectPayloads(proof)
	metadata, err := smallFieldTranscriptBytes(proof.SmallField)
	if err != nil {
		return nil, err
	}
	transcript4 = append(transcript4, metadata)
	h4, err := deriveCanonicalProofRound(fs, proof, 3, counters, transcript4)
	if err != nil {
		return nil, err
	}
	tailStart := g.opts.LVCSNCols + g.opts.Ell
	tailLen := len(g.domainPoints) - tailStart
	if tailLen < g.opts.Ell {
		return nil, errors.New("PIOP: canonical proof: insufficient tail domain")
	}
	tailRNG, err := newFSRNGForBinding(fs.params.Identity, protocolid.PurposeTailChallenge, h4)
	if err != nil {
		return nil, err
	}
	proof.Tail, err = sampleDistinctIndices(tailStart, tailLen, g.opts.Ell, tailRNG)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: sample tail challenges: %w", err)
	}
	return proof, nil
}

func deriveCanonicalProofRound(fs *fsTranscript, proof *Proof, round int, counters *[4]uint64, material [][]byte) ([]byte, error) {
	if counters != nil {
		return setCanonicalProofRound(fs, proof, round, (*counters)[round], material)
	}
	digest, counter, err := fs.grindAndDerive(round, material)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: derive Fiat-Shamir round %d: %w", round, err)
	}
	proof.Ctr[round] = counter
	proof.Digests[round] = append([]byte(nil), digest...)
	return digest, nil
}

func canonicalConstraintFamilyCounts(g *canonicalProofGeometry) (int, int, error) {
	if g == nil || g.K == nil {
		return 0, 0, errors.New("PIOP: canonical proof: missing relation compiler context")
	}
	relation, err := canonicalConstraintRelation(g)
	if err != nil {
		return 0, 0, err
	}
	rowVals := make([]kf.Elem, g.logicalRows)
	for i := range rowVals {
		rowVals[i] = g.K.Zero()
	}
	if relation.EvalParallel != nil {
		fpar, err := relation.EvalParallel(g.K.Zero(), rowVals)
		if err != nil {
			return 0, 0, fmt.Errorf("PIOP: canonical proof: evaluate parallel relation shape: %w", err)
		}
		if relation.AggregateDot == nil || relation.AggregateCount <= 0 {
			return 0, 0, errors.New("PIOP: canonical proof: incomplete direct aggregate relation shape")
		}
		return len(fpar), relation.AggregateCount, nil
	}
	fpar, fagg, err := relation.Eval(g.K.Zero(), rowVals)
	if err != nil {
		return 0, 0, fmt.Errorf("PIOP: canonical proof: evaluate relation shape: %w", err)
	}
	return len(fpar), len(fagg), nil
}

func canonicalConstraintRelation(g *canonicalProofGeometry) (semanticKRelation, error) {
	if g == nil || g.K == nil {
		return semanticKRelation{}, errors.New("PIOP: canonical proof: missing relation compiler context")
	}
	var relation semanticKRelation
	if g.ctx.Kind == canonicalProofIssuance {
		cfg, err := newIntGenISISPreSignReplayConfig(g.ringQ, g.pub, g.layout, g.omegaWitness, g.domainPoints)
		if err != nil {
			return semanticKRelation{}, fmt.Errorf("PIOP: canonical proof: pre-sign evaluator: %w", err)
		}
		relation, err = cfg.SemanticKRelation(g.K)
		if err != nil {
			return semanticKRelation{}, err
		}
	} else {
		cfg, err := newIntGenISISShowingReplayConfig(g.ringQ, g.pub, g.layout, g.omegaWitness, g.domainPoints, g.opts.ExecutionPolicy.semanticWorkerCount())
		if err != nil {
			return semanticKRelation{}, fmt.Errorf("PIOP: canonical proof: showing evaluator: %w", err)
		}
		relation.Eval, err = cfg.CoreKEvaluator(g.K)
		if err != nil {
			return semanticKRelation{}, err
		}
	}
	return relation, nil
}

func setCanonicalProofRound(fs *fsTranscript, proof *Proof, round int, counter uint64, material [][]byte) ([]byte, error) {
	if fs == nil || proof == nil || round < 0 || round >= 4 {
		return nil, errors.New("PIOP: canonical proof: invalid Fiat-Shamir round")
	}
	digest, err := fs.expandRoundAt(round, material, counter)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: expand Fiat-Shamir round %d: %w", round, err)
	}
	if !hasZeroPrefix(digest, proof.Kappa[round]) {
		return nil, fmt.Errorf("PIOP: canonical proof: grinding predicate failed in round %d", round)
	}
	fs.h[round] = append([]byte(nil), digest...)
	fs.ctr[round] = counter
	proof.Digests[round] = append([]byte(nil), digest...)
	return digest, nil
}

func validateCanonicalProofMatrices(g *canonicalProofGeometry, m canonicalProofMatrices) error {
	checks := []struct {
		name       string
		matrix     [][]uint64
		rows, cols int
	}{
		{"R", m.r, g.rRows, g.rCols},
		{"VTargets", m.vTargets, g.vRows, g.vCols},
		{"BarSets", m.barSets, g.barRows, g.barCols},
	}
	for _, check := range checks {
		if len(check.matrix) != check.rows {
			return fmt.Errorf("PIOP: canonical proof: %s rows=%d want=%d", check.name, len(check.matrix), check.rows)
		}
		for i, row := range check.matrix {
			if len(row) != check.cols {
				return fmt.Errorf("PIOP: canonical proof: %s row %d width=%d want=%d", check.name, i, len(row), check.cols)
			}
			for j, value := range row {
				if value >= g.q {
					return fmt.Errorf("PIOP: canonical proof: %s[%d][%d]=%d is noncanonical", check.name, i, j, value)
				}
			}
		}
	}
	if len(m.qPayload) == 0 && len(m.qCompact) == 0 {
		return errors.New("PIOP: canonical proof: missing QPayload representation")
	}
	qChecks := []struct {
		name       string
		matrix     [][]uint64
		rows, cols int
	}{
		{"QPayload", m.qPayload, g.qRows, g.qCols},
		{"QCompact", m.qCompact, g.qRows, g.qWireCols},
	}
	for _, check := range qChecks {
		if len(check.matrix) == 0 {
			continue
		}
		if len(check.matrix) != check.rows {
			return fmt.Errorf("PIOP: canonical proof: %s rows=%d want=%d", check.name, len(check.matrix), check.rows)
		}
		for i, row := range check.matrix {
			if len(row) != check.cols {
				return fmt.Errorf("PIOP: canonical proof: %s row %d width=%d want=%d", check.name, i, len(row), check.cols)
			}
			for j, value := range row {
				if value >= g.q {
					return fmt.Errorf("PIOP: canonical proof: %s[%d][%d]=%d is noncanonical", check.name, i, j, value)
				}
			}
		}
	}
	return nil
}

func rejectCanonicalProofForbidden(proof *Proof) error {
	if _, err := proof.protocolBinding(); err != nil {
		return fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	if err := validateProofFSDigestWidths(proof); err != nil {
		return fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	return nil
}

func validateCanonicalProofEnvelope(got, want *Proof, g *canonicalProofGeometry) error {
	if got == nil || want == nil {
		return errors.New("PIOP: canonical proof: nil envelope")
	}
	if got.ProfileID != want.ProfileID || got.ManifestDigest != want.ManifestDigest ||
		got.Phase != want.Phase || got.RelationID != want.RelationID || got.LayoutID != want.LayoutID || got.FSOutputBits != want.FSOutputBits ||
		got.RingDegree != want.RingDegree || got.HashRelation != want.HashRelation || got.FixedTranscriptSize != want.FixedTranscriptSize ||
		got.Lambda != want.Lambda || got.Kappa != want.Kappa || got.Theta != want.Theta || got.Ctr != want.Ctr ||
		got.NColsUsed != want.NColsUsed || got.PCSNColsUsed != want.PCSNColsUsed || got.LVCSNColsUsed != want.LVCSNColsUsed || got.NLeavesUsed != want.NLeavesUsed ||
		got.domainMode != want.domainMode || got.RowDegreeBound != want.RowDegreeBound || got.MaskDegreeBound != want.MaskDegreeBound || got.QDegreeBound != want.QDegreeBound ||
		got.MaskRowOffset != want.MaskRowOffset || got.MaskRowCount != want.MaskRowCount {
		return errors.New("PIOP: canonical proof: envelope metadata does not match trusted context")
	}
	if !bytes.Equal(proofRootBytes(got), want.RootHash) || !bytes.Equal(got.Salt, want.Salt) || !reflect.DeepEqual(got.rowLayout, want.rowLayout) || !reflect.DeepEqual(got.pcsGeometry, want.pcsGeometry) {
		return errors.New("PIOP: canonical proof: root, salt, relation layout, or PCS geometry mismatch")
	}
	for i := range got.Digests {
		if !bytes.Equal(got.Digests[i], want.Digests[i]) {
			return fmt.Errorf("PIOP: canonical proof: Fiat-Shamir digest %d is not context-derived", i)
		}
	}
	if !reflect.DeepEqual(got.Tail, want.Tail) || !reflect.DeepEqual(got.KPoint, want.KPoint) || !reflect.DeepEqual(got.CoeffMatrix, want.CoeffMatrix) {
		return errors.New("PIOP: canonical proof: challenge metadata is not canonical")
	}
	if got.SmallField == nil || !reflect.DeepEqual(got.SmallField, want.SmallField) {
		return errors.New("PIOP: canonical proof: SmallField metadata is not canonical")
	}
	if !reflect.DeepEqual(got.GammaPrimeK, want.GammaPrimeK) || !reflect.DeepEqual(got.GammaAggK, want.GammaAggK) {
		return errors.New("PIOP: canonical proof: reconstructed constraint challenges mismatch")
	}
	if len(got.RootHash) != g.hashBytes || len(got.Salt) != g.saltBytes {
		return errors.New("PIOP: canonical proof: configured-width binding mismatch")
	}
	if got.PCSOpening == nil {
		return errors.New("PIOP: canonical proof: authoritative opening is missing")
	}
	return nil
}

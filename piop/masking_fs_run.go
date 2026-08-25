package piop

import (
	"fmt"
	"time"
)

// runMaskFS executes the four transcript rounds in canonical order. Each
// stage owns one explicit output so timing hooks cannot alter protocol state.
func runMaskFS(args maskFSArgs) (maskFSOutput, error) {
	var out maskFSOutput
	initial, err := prepareMaskFS(args)
	if err != nil {
		return out, err
	}
	args = initial.args
	stage := func(label string, fn func() error) error {
		start := phaseTimingStart(initial.opts.PhaseRecorder)
		err := fn()
		if initial.opts.PhaseRecorder != nil {
			initial.opts.PhaseRecorder.RecordDuration(label, time.Since(start))
		}
		return err
	}

	var responseTranscript []byte
	if err := stage("RunMaskFS.Round1Gamma", func() error {
		var roundErr error
		responseTranscript, roundErr = deriveMaskFSRound1(
			args, initial.opts, initial.proof, initial.fs, initial.rootBytes, initial.q,
		)
		return roundErr
	}); err != nil {
		return out, err
	}

	var round2 maskFSRound2Result
	if err := stage("RunMaskFS.Round2GammaPrime", func() error {
		var roundErr error
		round2, roundErr = deriveMaskFSRound2(
			&args, initial.proof, initial.fs, responseTranscript, initial.q,
		)
		return roundErr
	}); err != nil {
		return out, err
	}

	out.proof = initial.proof

	if err := stage("RunMaskFS.BuildQAndMasks", func() error {
		return buildMaskFSQ(&args, initial, round2)
	}); err != nil {
		return out, err
	}
	if err := stage("RunMaskFS.Round3Eval", func() error {
		return deriveMaskFSEvaluationRound(&args, &out, initial)
	}); err != nil {
		return out, err
	}
	if err := stage("RunMaskFS.Round4TailOpen", func() error {
		return finalizeMaskFSTailOpening(&args, &out, initial)
	}); err != nil {
		return out, err
	}

	return out, nil
}

// buildMaskFSQ materializes the compact extension-field Q payload after the
// second challenge. The mask rows were already committed as part of the PCS.
func buildMaskFSQ(args *maskFSArgs, initial maskFSInitialization, round2 maskFSRound2Result) error {
	qCoeffs, err := buildMaskFSQCoefficients(args, initial, round2)
	if err != nil {
		return err
	}
	qDegree := args.maskDegreeBound
	if err := validateCanonicalSemanticQCoefficients(qCoeffs, qDegree); err != nil {
		return err
	}
	initial.proof.QDegreeBound = qDegree
	initial.proof.setQPayload(qCoeffs)
	if initial.proof.QPayloadCols != qDegree+1 {
		return fmt.Errorf("semantic Q coefficient width=%d want %d", initial.proof.QPayloadCols, qDegree+1)
	}
	if len(initial.domainPoints) == 0 {
		return fmt.Errorf("explicit-domain mode requires non-empty Q domain points")
	}
	return nil
}

func validateCanonicalSemanticQCoefficients(qCoeffs [][]uint64, qDegree int) error {
	canonicalDQ := IntGenISISRelationDegreeBounds().DQ
	if qDegree != canonicalDQ {
		return fmt.Errorf("semantic Q degree cap=%d want canonical relation dQ=%d", qDegree, canonicalDQ)
	}
	for row, coeffs := range qCoeffs {
		if len(coeffs) > canonicalDQ+1 {
			return fmt.Errorf("semantic Q row %d has %d coefficients above canonical capacity %d", row, len(coeffs), canonicalDQ+1)
		}
	}
	if degree := maxDegreeFromCoeffRows(qCoeffs); degree > canonicalDQ {
		return fmt.Errorf("semantic Q degree=%d exceeds canonical relation dQ=%d", degree, canonicalDQ)
	}
	return nil
}

func buildMaskFSQCoefficients(args *maskFSArgs, initial maskFSInitialization, round2 maskFSRound2Result) ([][]uint64, error) {
	if args.semanticKConstraintFactory == nil {
		return nil, fmt.Errorf("retained credential relation requires a shared semantic K evaluator")
	}
	relationK, err := args.semanticKConstraintFactory(initial.proof, round2.SemanticSeed)
	if err != nil {
		return nil, fmt.Errorf("build semantic evaluator: %w", err)
	}
	qK, err := buildSemanticQK(semanticQBuildInput{
		Ring:                initial.ringQ,
		K:                   args.smallFieldK,
		OmegaWitness:        args.omegaWitness,
		OmegaExtra:          args.smallFieldOmegaS1,
		MuInv:               args.smallFieldMuInv,
		PhysicalRows:        args.rows,
		ReplayWitnessRows:   args.pcsGeometry.ReplayWitnessRows,
		LogicalWitnessCount: args.pcsGeometry.LogicalWitnessPolys,
		MaskRowOffset:       args.maskRowOffset,
		MaskRowCount:        args.maskRowCount,
		MaskDegreeBound:     args.maskDegreeBound,
		DegreeBound:         args.maskDegreeBound,
		Eval:                relationK.Eval,
		EvalParallel:        relationK.EvalParallel,
		AggregateDot:        relationK.AggregateDot,
		EvalInto:            relationK.EvalInto,
		EvalParallelInto:    relationK.EvalParallelInto,
		AggregateDotInto:    relationK.AggregateDotInto,
		AggregateCount:      relationK.AggregateCount,
		GammaPrimeK:         round2.GammaPrimeK,
		GammaAggK:           round2.GammaAggK,
		PhaseRecorder:       initial.opts.PhaseRecorder,
		PhasePrefix:         phasePrefixForRowLayout(args.rowLayout),
		ExecutionPolicy:     initial.opts.ExecutionPolicy,
	})
	if err != nil {
		return nil, err
	}
	coeffs := splitKPolysToCoeffRows(qK, initial.proof.Theta, initial.q)
	if len(coeffs) != args.rho*initial.proof.Theta {
		return nil, fmt.Errorf("split Q rows=%d want rho*theta=%d", len(coeffs), args.rho*initial.proof.Theta)
	}
	return coeffs, nil
}

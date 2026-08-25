package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
	lvcs "arc-spruce.invalid/artifact/lvcs"
)

type maskFSEvaluationRound struct {
	args     *maskFSArgs
	out      *maskFSOutput
	initial  maskFSInitialization
	ellPrime int
}

func deriveMaskFSEvaluationRound(args *maskFSArgs, out *maskFSOutput, initial maskFSInitialization) error {
	ellPrime := args.ellPrime
	if ellPrime <= 0 {
		ellPrime = 1
	}
	if args.ncolsOverride > 0 && args.ncolsOverride < len(args.omega) {
		args.omega = append([]uint64(nil), args.omega[:args.ncolsOverride]...)
	}
	omegaWitness := args.omega
	if args.witnessNCols > 0 && len(omegaWitness) > args.witnessNCols {
		omegaWitness = omegaWitness[:args.witnessNCols]
	}
	qTranscript, err := canonicalQKernelTranscriptFromFull(initial.proof.QPayloadMatrix(), omegaWitness, initial.q)
	if err != nil {
		return fmt.Errorf("frame compact QPayload for round 3: %w", err)
	}
	round, err := fsRound(
		initial.fs, initial.proof, 2, protocolid.PurposeEvaluationPoint,
		qTranscript,
	)
	if err != nil {
		return fmt.Errorf("derive Fiat-Shamir round 3: %w", err)
	}
	state := maskFSEvaluationRound{args: args, out: out, initial: initial, ellPrime: ellPrime}
	return state.deriveExtensionField(round.RNG)
}

func (round maskFSEvaluationRound) deriveExtensionField(pointRNG *fsRNG) error {
	args, out, initial := round.args, round.out, round.initial
	coeffMatrix := make([][]uint64, 0, round.ellPrime*initial.proof.Theta)
	kPointLimbs := make([][]uint64, 0, round.ellPrime)
	smallFieldEvals := make([]kf.Elem, 0, round.ellPrime)
	var strictPlan smallFieldCoeffPlan

	for len(smallFieldEvals) < round.ellPrime {
		candidate, err := sampleMaskFSExtensionPoint(args, initial, pointRNG, smallFieldEvals)
		if err != nil {
			return err
		}
		if candidate.Limb == nil {
			continue
		}
		omegaWitness := args.omegaWitness
		if len(omegaWitness) == 0 {
			omegaWitness = args.omega
		}
		plan, err := buildSmallFieldCoeffPlan(
			initial.ringQ, args.smallFieldK, omegaWitness, args.rows, candidate,
			args.smallFieldOmegaS1, args.smallFieldMuInv,
			args.pcsGeometry.ReplayWitnessRows, args.maskRowOffset,
			args.maskRowCount, args.maskDegreeBound,
			initial.opts.ExecutionPolicy.semanticWorkerCount(),
		)
		if err != nil {
			return fmt.Errorf("build smallfield coefficient plan: %w", err)
		}
		strictPlan = plan
		coeffMatrix = append(coeffMatrix, plan.C...)
		smallFieldEvals = append(smallFieldEvals, candidate)
		kPointLimbs = append(kPointLimbs, append([]uint64(nil), candidate.Limb...))
	}

	barSets, err := lvcs.EvaluateTailLinearForms(initial.ringQ, args.PK, coeffMatrix)
	if err != nil {
		return fmt.Errorf("EvaluateTailLinearForms: %w", err)
	}
	vTargets := computeVTargets(initial.q, args.rows, coeffMatrix, initial.opts.ExecutionPolicy.semanticWorkerCount())
	initial.proof.setBarSets(barSets)
	initial.proof.setVTargets(vTargets)
	initial.proof.CoeffMatrix = copyMatrix(coeffMatrix)
	initial.proof.KPoint = copyMatrix(kPointLimbs)
	if len(strictPlan.C) == 0 {
		return fmt.Errorf("missing smallfield coefficient plan")
	}
	if err := attachSmallFieldProof(initial.proof, strictPlan, args.decsParams.Eta, smallFieldTranscriptOmissionMode); err != nil {
		return err
	}
	out.coeffMatrix = coeffMatrix
	return nil
}

func sampleMaskFSExtensionPoint(args *maskFSArgs, initial maskFSInitialization, rng *fsRNG, previous []kf.Elem) (kf.Elem, error) {
	limbs := make([]uint64, initial.proof.Theta)
	for i := range limbs {
		value, err := rng.nextMod(initial.q)
		if err != nil {
			return kf.Elem{}, fmt.Errorf("sample extension-field evaluation point: %w", err)
		}
		limbs[i] = value
	}
	candidate := args.smallFieldK.Phi(limbs)
	omegaWitness := args.omegaWitness
	if len(omegaWitness) == 0 {
		omegaWitness = args.omega
	}
	for _, point := range omegaWitness {
		if elemEqual(args.smallFieldK, candidate, args.smallFieldK.EmbedF(point%initial.q)) {
			return kf.Elem{}, nil
		}
	}
	for _, point := range previous {
		if elemEqual(args.smallFieldK, candidate, point) {
			return kf.Elem{}, nil
		}
	}
	return candidate, nil
}

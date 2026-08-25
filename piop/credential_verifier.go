package piop

import (
	"fmt"
	"reflect"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func verifyCredentialProof(proof *Proof, pub publicInputs, opts proofConfig, preparedShowing ...*intGenISISShowingReplayConfig) (bool, error) {
	// Stage 1: validate the envelope and bind the expected protocol identity.
	if err := validateProfileConfig(opts); err != nil {
		return false, err
	}
	identity, err := opts.protocolBinding()
	if err != nil {
		return false, err
	}
	if err := validateAggregateROQueryBudget(opts); err != nil {
		return false, err
	}
	if proof == nil {
		return false, fmt.Errorf("nil proof")
	}
	if opts.SaltBits > 0 && len(proof.Salt) != fsSaltBytesForOpts(opts) {
		return false, fmt.Errorf("proof salt length=%d bytes, want %d for salt_bits=%d", len(proof.Salt), fsSaltBytesForOpts(opts), opts.SaltBits)
	}
	if !pub.IntGenISIS {
		return false, fmt.Errorf("only the retained IntGenISIS credential relation is supported")
	}
	// Stage 2: reconstruct the canonical statement and evaluation domain.
	ringQ, _, _, err := loadParamsAndOmega(opts)
	if err != nil {
		return false, fmt.Errorf("load params for replay: %w", err)
	}
	if err := validateProofRingDegree(proof, int(ringQ.N)); err != nil {
		return false, err
	}
	pub, err = publicInputsWithRingDegree(pub, int(ringQ.N))
	if err != nil {
		return false, err
	}
	publicStatementBytes, err := canonicalPublicStatementWithLayoutBytes(pub, proof.rowLayout)
	if err != nil {
		return false, fmt.Errorf("canonical public statement: %w", err)
	}
	var domainPoints []uint64
	witnessNCols := opts.NCols
	lvcsNCols := opts.LVCSNCols
	if witnessNCols <= 0 {
		return false, fmt.Errorf("invalid witness ncols=%d for replay", witnessNCols)
	}
	if lvcsNCols <= 0 {
		return false, fmt.Errorf("invalid lvcs ncols=%d for replay", lvcsNCols)
	}
	if lvcsNCols < witnessNCols {
		return false, fmt.Errorf("invalid replay ncols: lvcs=%d < witness=%d", lvcsNCols, witnessNCols)
	}
	if proof.domainMode != domainModeExplicit {
		return false, fmt.Errorf("credential proof requires the explicit evaluation domain")
	}
	ell := opts.Ell
	nLeaves := opts.NLeaves
	if lvcsNCols+ell > nLeaves {
		return false, fmt.Errorf("explicit domain: need lvcsNCols+ell <= nleaves (lvcsNCols=%d ell=%d nleaves=%d)", lvcsNCols, ell, nLeaves)
	}
	preparedDomain, omegaWitness, derr := prepareRetainedDomain(identity, ringQ.Modulus[0], nLeaves, witnessNCols, lvcsNCols, ell)
	if derr != nil {
		return false, fmt.Errorf("explicit domain: %w", derr)
	}
	omega := preparedDomain.CopyRange(0, lvcsNCols)
	domainPoints = preparedDomain.CopyPoints()
	if len(omega) == 0 || len(domainPoints) == 0 {
		return false, fmt.Errorf("explicit replay config requires non-empty omega and domain points")
	}
	if len(omega) < witnessNCols {
		return false, fmt.Errorf("witness omega len=%d < witness ncols=%d", len(omega), witnessNCols)
	}
	if len(omegaWitness) < witnessNCols {
		return false, fmt.Errorf("witness omega len=%d < witness ncols=%d", len(omegaWitness), witnessNCols)
	}
	if len(omegaWitness) > witnessNCols {
		omegaWitness = append([]uint64(nil), omegaWitness[:witnessNCols]...)
	}
	// Stage 3: select the single retained issuance or showing evaluator.
	var (
		eval           constraintEvaluator
		evalK          kConstraintEvaluator
		evalKParallel  kParallelConstraintEvaluator
		aggregateDotK  kAggregateDotFactory
		aggregateCount int
		rowCount       int
		K              *kf.Field
	)
	if proof.Theta > 1 {
		params, err := deriveSmallFieldParamsNoRows(ringQ, omegaWitness, proof.Theta)
		if err != nil {
			return false, fmt.Errorf("fixed K profile: %w", err)
		}
		K = params.K
	}
	// Build the post-sign evaluator when A is present.
	if len(pub.A) > 0 {
		if len(preparedShowing) != 1 || preparedShowing[0] == nil {
			return false, fmt.Errorf("prepared IntGenISIS showing verifier context is required")
		}
		cfgShow := preparedShowing[0]
		if proof.rowLayout.IntGenISISShowing == nil || cfgShow.Ring == nil || cfgShow.Ring.N != ringQ.N ||
			!reflect.DeepEqual(cfgShow.Ring.Modulus, ringQ.Modulus) ||
			!reflect.DeepEqual(cfgShow.Layout, *proof.rowLayout.IntGenISISShowing) {
			return false, fmt.Errorf("prepared IntGenISIS showing verifier context mismatch")
		}
		eval = cfgShow.CoreEvaluator()
		if proof.Theta > 1 && K != nil {
			ek, err := cfgShow.CoreKEvaluator(K)
			if err != nil {
				return false, err
			}
			evalK = ek
		}
		rowCount = proof.rowLayout.SigCount
		if cfgShow.Layout.WitnessRows() > rowCount {
			rowCount = cfgShow.Layout.WitnessRows()
		}
	} else if len(pub.Com) > 0 && len(pub.CM) > 0 && len(pub.AS) > 0 {
		cfgPre, cerr := newIntGenISISPreSignReplayConfig(ringQ, pub, proof.rowLayout, omegaWitness, domainPoints)
		if cerr != nil {
			return false, cerr
		}
		eval = cfgPre.CoreEvaluator()
		if proof.Theta > 1 && K != nil {
			relation, err := cfgPre.SemanticKRelation(K, opts.ExecutionPolicy)
			if err != nil {
				return false, err
			}
			evalK = relation.Eval
			evalKParallel = relation.EvalParallel
			aggregateDotK = relation.AggregateDot
			aggregateCount = relation.AggregateCount
		}
		rowCount = cfgPre.source.Layout.WitnessRows()
	} else {
		return false, fmt.Errorf("retained IntGenISIS proof has no issuance or showing relation")
	}
	// Stages 4–6: replay Fiat-Shamir, verify LVCS/DECS and Q/sum equations, then
	// verify canonical openings and relation bindings.
	replay := &constraintReplay{
		Eval:                 eval,
		EvalK:                evalK,
		EvalKParallel:        evalKParallel,
		AggregateDotK:        aggregateDotK,
		AggregateCount:       aggregateCount,
		RowCount:             rowCount,
		PublicStatementBytes: publicStatementBytes,
	}

	okLin, okEq4, okSum, err := verifyNIZKWithReplay(proof, replay)
	if err != nil || !(okLin && okEq4 && okSum) {
		return okLin && okEq4 && okSum, err
	}
	return true, nil
}

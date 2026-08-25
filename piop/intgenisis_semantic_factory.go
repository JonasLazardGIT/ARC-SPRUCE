package piop

import (
	"fmt"
	"reflect"

	kf "arc-spruce.invalid/artifact/internal/kfield"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type semanticKRelation struct {
	Eval             kConstraintEvaluator
	EvalParallel     kParallelConstraintEvaluator
	AggregateDot     kAggregateDotFactory
	EvalInto         *semanticKConstraintInto
	EvalParallelInto *semanticKConstraintInto
	AggregateDotInto semanticKAggregateDotFactoryInto
	AggregateCount   int
}

type semanticKRelationFactory func(*Proof, []byte) (semanticKRelation, error)

// intGenISISSemanticKFactory constructs the prover-side Eq. (4) evaluator
// from the same relation configurations consumed by VerifyWithConstraints.
// It intentionally has no formal-coefficient fallback.
func intGenISISSemanticKFactory(
	ringQ *ring.Ring,
	K *kf.Field,
	pub publicInputs,
	layout rowLayout,
	omegaWitness, domainPoints []uint64,
	opts proofConfig,
	preparedShowing *intGenISISShowingReplayConfig,
) (semanticKRelationFactory, error) {
	if ringQ == nil || K == nil || !pub.IntGenISIS {
		return nil, fmt.Errorf("retained semantic factory requires IntGenISIS ring and field")
	}
	var relation semanticKRelation
	switch {
	case len(pub.A) > 0 && len(pub.B) > 0 && len(pub.CM) > 0 && len(pub.AS) > 0:
		cfg := preparedShowing
		if cfg == nil {
			return nil, fmt.Errorf("retained showing relation requires a prepared replay plan")
		}
		if layout.IntGenISISShowing == nil || cfg.Ring != ringQ || !reflect.DeepEqual(cfg.Layout, *layout.IntGenISISShowing) {
			return nil, fmt.Errorf("retained prepared showing replay binding mismatch")
		}
		var err error
		relation.Eval, err = cfg.CoreKEvaluator(K)
		if err != nil {
			return nil, err
		}
		relation.EvalInto, err = cfg.CoreKIntoEvaluator(K)
		if err != nil {
			return nil, err
		}
	case len(pub.Com) > 0 && len(pub.CM) > 0 && len(pub.AS) > 0:
		cfg, err := newIntGenISISPreSignReplayConfig(ringQ, pub, layout, omegaWitness, domainPoints)
		if err != nil {
			return nil, err
		}
		relation, err = cfg.SemanticKRelation(K, opts.ExecutionPolicy)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported retained IntGenISIS relation shape")
	}
	if relation.Eval == nil {
		return nil, fmt.Errorf("retained semantic relation produced no K evaluator")
	}
	return func(proof *Proof, _ []byte) (semanticKRelation, error) {
		if proof == nil {
			return semanticKRelation{}, fmt.Errorf("semantic evaluator factory requires a retained proof")
		}
		return relation, nil
	}, nil
}

package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"github.com/tuneinsight/lattigo/v4/ring"
)

// intGenISISPreSignReplayConfig keeps the common verifier call sites small
// while exposing only the retained source-only issuance relation.
type intGenISISPreSignReplayConfig struct {
	source *intGenISISPreSignSourceOnlyReplayConfig
}

func newIntGenISISPreSignReplayConfig(ringQ *ring.Ring, pub publicInputs, layout rowLayout, omegaWitness, domainPoints []uint64) (*intGenISISPreSignReplayConfig, error) {
	if layout.IntGenISISPreSign == nil || layout.IntGenISISPreSign.LayoutKind != intGenISISPreSignLayoutSourceOnlyCarrier {
		return nil, fmt.Errorf("retained issuance requires the source-only carrier layout")
	}
	source, err := newIntGenISISPreSignSourceOnlyReplayConfig(ringQ, pub, layout, omegaWitness, domainPoints)
	if err != nil {
		return nil, err
	}
	return &intGenISISPreSignReplayConfig{source: source}, nil
}

func (cfg *intGenISISPreSignReplayConfig) CoreEvaluator() constraintEvaluator {
	if cfg == nil || cfg.source == nil {
		return func(uint64, []uint64) ([]uint64, []uint64, error) {
			return nil, nil, fmt.Errorf("nil retained issuance replay config")
		}
	}
	return cfg.source.CoreEvaluator()
}

func (cfg *intGenISISPreSignReplayConfig) SemanticKRelation(K *kf.Field, execution ...ExecutionPolicy) (semanticKRelation, error) {
	if cfg == nil || cfg.source == nil {
		return semanticKRelation{}, fmt.Errorf("nil retained issuance replay config")
	}
	eval, err := cfg.source.CoreKEvaluator(K)
	if err != nil {
		return semanticKRelation{}, err
	}
	parallel, err := cfg.source.ParallelKEvaluator(K)
	if err != nil {
		return semanticKRelation{}, err
	}
	parallelInto, err := cfg.source.ParallelKIntoEvaluator(K)
	if err != nil {
		return semanticKRelation{}, err
	}
	aggregate, err := cfg.source.AggregateDotFactoryK(K, execution...)
	if err != nil {
		return semanticKRelation{}, err
	}
	aggregateInto, err := cfg.source.AggregateDotIntoFactoryK(K, execution...)
	if err != nil {
		return semanticKRelation{}, err
	}
	return semanticKRelation{
		Eval: eval, EvalParallel: parallel, EvalParallelInto: parallelInto,
		AggregateDot: aggregate, AggregateDotInto: aggregateInto,
		AggregateCount: cfg.source.AggregateConstraintCount(),
	}, nil
}

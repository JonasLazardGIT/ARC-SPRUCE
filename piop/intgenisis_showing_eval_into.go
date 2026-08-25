package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func (cfg *intGenISISShowingReplayConfig) CoreKEvaluator(K *kf.Field) (kConstraintEvaluator, error) {
	return cfg.coreKEvaluator(K, nil, nil, nil)
}

type intGenISISShowingKIntoScratch struct {
	evaluator        kConstraintEvaluator
	fparBase         *uint64
	faggBase         *uint64
	coreTemps        []kf.Elem
	prfEvaluator     *prfInputTraceKIntoEvaluator
	prfScratch       *prfInputTraceKIntoScratch
	projected        *intGenISISProjectedKScratch
	bridgeSpecs      []intGenISISShowingBridgeSpec
	bridgeTransformK []kf.Elem
	bridgeLagrangeK  []kf.Elem
	bridgeTransformF []uint64
	bridgeLagrangeF  []uint64
	bridgeSources    [][]kf.Elem
}

func newIntGenISISShowingKIntoScratch(cfg *intGenISISShowingReplayConfig, K *kf.Field, prfEvaluator *prfInputTraceKIntoEvaluator) *intGenISISShowingKIntoScratch {
	scratch := &intGenISISShowingKIntoScratch{
		coreTemps:    makeKElementBuffer(3, K.Theta),
		prfEvaluator: prfEvaluator,
		projected:    newIntGenISISProjectedKScratch(cfg, K),
	}
	if prfEvaluator != nil {
		scratch.prfScratch = prfEvaluator.NewScratch()
	}
	if cfg == nil || cfg.BridgeBasis == nil {
		return scratch
	}
	scratch.bridgeSpecs = cfg.bridgeSpecs()
	lanes := len(cfg.BridgeBasis.LagrangeBasis)
	total := cfg.Layout.ViewRowsPerPoly * lanes
	scratch.bridgeTransformK = makeKElementBuffer(total, K.Theta)
	scratch.bridgeLagrangeK = makeKElementBuffer(lanes, K.Theta)
	scratch.bridgeTransformF = make([]uint64, total)
	scratch.bridgeLagrangeF = make([]uint64, lanes)
	maxComponents := 0
	for _, bridge := range scratch.bridgeSpecs {
		if bridge.components > maxComponents {
			maxComponents = bridge.components
		}
	}
	scratch.bridgeSources = makeKElementMatrixBuffer(maxComponents, cfg.Layout.ViewRowsPerPoly, K.Theta)
	return scratch
}

func kElementBufferBase(values []kf.Elem) *uint64 {
	if len(values) == 0 || len(values[0].Limb) == 0 {
		return nil
	}
	return &values[0].Limb[0]
}

// CoreKIntoEvaluator is the strict allocation-aware showing evaluator. Its
// output buffers are owned by one semantic worker and are bound on first use;
// reusing the scratch object with different buffers fails closed.
func (cfg *intGenISISShowingReplayConfig) CoreKIntoEvaluator(K *kf.Field) (*semanticKConstraintInto, error) {
	if cfg == nil || cfg.Ring == nil {
		return nil, fmt.Errorf("nil IntGenISIS showing replay config")
	}
	if K == nil {
		return nil, fmt.Errorf("nil K field")
	}
	var prfEvaluator *prfInputTraceKIntoEvaluator
	if cfg.PRFInputTrace != nil {
		var err error
		prfEvaluator, err = cfg.PRFInputTrace.KIntoEvaluator(K)
		if err != nil {
			return nil, err
		}
	}
	fparCount, faggCount, err := cfg.semanticConstraintShape()
	if err != nil {
		return nil, err
	}
	return &semanticKConstraintInto{
		ParallelCount:  fparCount,
		AggregateCount: faggCount,
		NewScratch: func() any {
			return newIntGenISISShowingKIntoScratch(cfg, K, prfEvaluator)
		},
		EvalInto: func(e kf.Elem, rows, fpar, fagg []kf.Elem, rawScratch any) error {
			if len(fpar) != fparCount || len(fagg) != faggCount {
				return fmt.Errorf("showing K Into output shape=(%d,%d) want (%d,%d)", len(fpar), len(fagg), fparCount, faggCount)
			}
			scratch, ok := rawScratch.(*intGenISISShowingKIntoScratch)
			if !ok || scratch == nil {
				return fmt.Errorf("showing K Into scratch has unexpected type %T", rawScratch)
			}
			fparBase := kElementBufferBase(fpar)
			faggBase := kElementBufferBase(fagg)
			if scratch.evaluator == nil {
				evaluator, evalErr := cfg.coreKEvaluator(K, fpar, fagg, scratch)
				if evalErr != nil {
					return evalErr
				}
				scratch.evaluator = evaluator
				scratch.fparBase = fparBase
				scratch.faggBase = faggBase
			} else if scratch.fparBase != fparBase || scratch.faggBase != faggBase {
				return fmt.Errorf("showing K Into scratch reused with different output storage")
			}
			gotFpar, gotFagg, err := scratch.evaluator(e, rows)
			if err != nil {
				return err
			}
			if len(gotFpar) != fparCount || len(gotFagg) != faggCount || kElementBufferBase(gotFpar) != fparBase || kElementBufferBase(gotFagg) != faggBase {
				return fmt.Errorf("showing K Into evaluator escaped prepared output storage")
			}
			return nil
		},
	}, nil
}

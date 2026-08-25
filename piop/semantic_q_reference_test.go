package piop

import kf "arc-spruce.invalid/artifact/internal/kfield"

func (plan *semanticQDirectPlan) witnessValues(e kf.Elem) ([]kf.Elem, error) {
	scratch := newSemanticQPointScratch(plan, 1)
	if err := plan.witnessValuesInto(scratch.rowValues, e, scratch); err != nil {
		return nil, err
	}
	return scratch.rowValues, nil
}

func (plan *semanticQDirectPlan) maskValue(e kf.Elem) (kf.Elem, error) {
	scratch := newSemanticQPointScratch(plan, 1)
	if err := plan.maskValueInto(&scratch.mask, e, scratch); err != nil {
		return kf.Elem{}, err
	}
	return scratch.mask, nil
}

func semanticEq4Values(in semanticQBuildInput, e kf.Elem) ([]kf.Elem, error) {
	plan, err := newSemanticQDirectPlan(in)
	if err != nil {
		return nil, err
	}
	return semanticEq4ValuesWithPlan(in, plan, e)
}

func semanticEq4ValuesWithPlan(in semanticQBuildInput, plan *semanticQDirectPlan, e kf.Elem) ([]kf.Elem, error) {
	if err := prepareSemanticQAggregateDots(&in); err != nil {
		return nil, err
	}
	rho := len(in.GammaPrimeK)
	if rho == 0 {
		rho = len(in.GammaAggK)
	}
	scratch := newSemanticQPointScratch(plan, rho)
	return semanticEq4ValuesWithPlanInto(in, plan, e, scratch)
}

package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/prf"
)

type prfInputTraceKSelectedPlan struct {
	slot  coeffSlot
	power uint8
}

type prfInputTraceKLinearTerm struct {
	selected int
	scalar   uint64
}

// Every PRF reference is linear in selector-weighted witness values after the
// S-box powers have been materialized.  constant is the coefficient of the
// first Lagrange selector; terms address the dense selected-value table.
type prfInputTraceKRefPlan struct {
	constant uint64
	terms    []prfInputTraceKLinearTerm
	coeffs   []uint64
}

type prfInputTraceKConstraintPlan struct {
	refs   []int
	coeffs []uint64
}

type prfInputTraceKPlan struct {
	relation       *prfInputTraceRelation
	barycentric    []uint64
	selected       []prfInputTraceKSelectedPlan
	refs           []prfInputTraceKRefPlan
	constraints    []prfInputTraceKConstraintPlan
	booleanLinear  []int
	booleanSquare  []int
	usedRows       []int
	maxLinearTerms int
}

type prfInputTraceKSelectedKey struct {
	slot  coeffSlot
	power uint8
}

type prfInputTraceKRefKey struct {
	ref   prf.InputTraceRef
	power uint8
}

// newPRFInputTraceKPlan validates and compiles the relation into immutable,
// indexed tables.  Maps are intentionally confined to this one-time build;
// semantic-point execution below contains neither maps nor growing slices.
func newPRFInputTraceKPlan(relation *prfInputTraceRelation) (*prfInputTraceKPlan, error) {
	if relation == nil || relation.IR == nil || relation.Payload == nil || relation.Q == 0 || len(relation.Lagrange) == 0 {
		return nil, fmt.Errorf("invalid PRF input-trace K relation")
	}
	plan := &prfInputTraceKPlan{relation: relation}
	if len(relation.Omega) == len(relation.Lagrange) {
		plan.barycentric = make([]uint64, len(relation.Lagrange))
		for i, coeff := range relation.Lagrange {
			if len(coeff) != len(relation.Omega) {
				plan.barycentric = nil
				break
			}
			plan.barycentric[i] = coeff[len(coeff)-1] % relation.Q
		}
	}
	selectedIndex := make(map[prfInputTraceKSelectedKey]int, len(relation.Payload.SBoxInputSlots)*2+64)
	usedRows := make(map[int]struct{}, len(relation.Payload.SBoxInputSlots)+len(relation.KeySourceSlots))
	addSelected := func(slot coeffSlot, power uint8) (int, error) {
		if slot.Row < 0 || slot.Coeff < 0 || slot.Coeff >= len(relation.Lagrange) {
			return 0, fmt.Errorf("PRF K selected slot %+v outside selector width=%d", slot, len(relation.Lagrange))
		}
		if power < 1 || power > 3 {
			return 0, fmt.Errorf("unsupported PRF K selected power %d", power)
		}
		key := prfInputTraceKSelectedKey{slot: slot, power: power}
		if idx, ok := selectedIndex[key]; ok {
			return idx, nil
		}
		idx := len(plan.selected)
		selectedIndex[key] = idx
		plan.selected = append(plan.selected, prfInputTraceKSelectedPlan{slot: slot, power: power})
		usedRows[slot.Row] = struct{}{}
		return idx, nil
	}

	plan.booleanLinear = make([]int, len(relation.BooleanBitSlots))
	plan.booleanSquare = make([]int, len(relation.BooleanBitSlots))
	for i, slot := range relation.BooleanBitSlots {
		var err error
		plan.booleanLinear[i], err = addSelected(slot, 1)
		if err != nil {
			return nil, err
		}
		plan.booleanSquare[i], err = addSelected(slot, 2)
		if err != nil {
			return nil, err
		}
	}

	refIndex := make(map[prfInputTraceKRefKey]int, relation.IR.SBoxCount*2+relation.IR.KeyCount+relation.IR.NonceCount+2*relation.IR.TagCount)
	addRef := func(ref prf.InputTraceRef, power uint8) (int, error) {
		key := prfInputTraceKRefKey{ref: ref, power: power}
		if idx, ok := refIndex[key]; ok {
			return idx, nil
		}
		refPlan := prfInputTraceKRefPlan{}
		addTerm := func(slot coeffSlot, selectedPower uint8, scalar uint64) error {
			idx, err := addSelected(slot, selectedPower)
			if err != nil {
				return err
			}
			refPlan.terms = append(refPlan.terms, prfInputTraceKLinearTerm{selected: idx, scalar: scalar % relation.Q})
			return nil
		}
		switch ref.Kind {
		case prf.InputTraceRefKey:
			if ref.Index < 0 || ref.Index >= relation.IR.KeyCount || power != 1 {
				return 0, fmt.Errorf("invalid K key ref/power=%d/%d", ref.Index, power)
			}
			pow := uint64(1)
			for digit := 0; digit < credential.IntGenISISPRFCarrierDigitsPerLane; digit++ {
				if err := addTerm(relation.KeySourceSlots[ref.Index*credential.IntGenISISPRFCarrierDigitsPerLane+digit], 1, pow); err != nil {
					return 0, err
				}
				pow = modMul(pow, uint64(credential.IntGenISISPRFCarrierBase), relation.Q)
			}
		case prf.InputTraceRefNonce:
			if power != 1 || ref.Index < 0 || ref.Index >= relation.IR.NonceCount {
				return 0, fmt.Errorf("invalid K nonce ref/power=%d/%d", ref.Index, power)
			}
			if ref.Index < prf.FixedZeroLaneCount {
				refPlan.constant = 0
			} else if ref.Index == prf.FixedZeroLaneCount {
				for bit, slot := range relation.BooleanBitSlots {
					if err := addTerm(slot, 1, uint64(1<<bit)); err != nil {
						return 0, err
					}
				}
			} else {
				return 0, fmt.Errorf("unsupported hidden K nonce ref %d", ref.Index)
			}
		case prf.InputTraceRefSBoxInput:
			if ref.Index < 0 || ref.Index >= len(relation.Payload.SBoxInputSlots) {
				return 0, fmt.Errorf("k s-box ref %d out of range", ref.Index)
			}
			if err := addTerm(relation.Payload.SBoxInputSlots[ref.Index], power, 1); err != nil {
				return 0, err
			}
		case prf.InputTraceRefFinalTagState:
			if ref.Index < 4 || ref.Index >= relation.IR.TagCount || power != 1 {
				return 0, fmt.Errorf("invalid K retained terminal ref/power=%d/%d", ref.Index, power)
			}
			if err := addTerm(relation.Payload.FinalTagSlots[ref.Index-4], 1, 1); err != nil {
				return 0, err
			}
		case prf.InputTraceRefPublicTag:
			if ref.Index < 0 || ref.Index >= len(relation.Tag) || power != 1 {
				return 0, fmt.Errorf("invalid K public tag ref/power=%d/%d", ref.Index, power)
			}
			refPlan.constant = relation.Tag[ref.Index] % relation.Q
		default:
			return 0, fmt.Errorf("unsupported PRF K ref kind %d", ref.Kind)
		}
		// coeffs is aligned with the scratch source vector [selector0, terms...].
		refPlan.coeffs = make([]uint64, 1+len(refPlan.terms))
		refPlan.coeffs[0] = refPlan.constant
		for i := range refPlan.terms {
			refPlan.coeffs[i+1] = refPlan.terms[i].scalar
		}
		if len(refPlan.coeffs) > plan.maxLinearTerms {
			plan.maxLinearTerms = len(refPlan.coeffs)
		}
		idx := len(plan.refs)
		refIndex[key] = idx
		plan.refs = append(plan.refs, refPlan)
		return idx, nil
	}

	plan.constraints = make([]prfInputTraceKConstraintPlan, len(relation.Constraints))
	for i, constraint := range relation.Constraints {
		constraintPlan := &plan.constraints[i]
		constraintPlan.refs = make([]int, len(constraint.Terms))
		constraintPlan.coeffs = make([]uint64, 1+len(constraint.Terms))
		constraintPlan.coeffs[0] = uint64(constraint.Constant) % relation.Q
		for j, term := range constraint.Terms {
			idx, err := addRef(term.Ref, term.Power)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", constraint.Label, err)
			}
			constraintPlan.refs[j] = idx
			constraintPlan.coeffs[j+1] = uint64(term.Coeff) % relation.Q
		}
		if len(constraintPlan.coeffs) > plan.maxLinearTerms {
			plan.maxLinearTerms = len(constraintPlan.coeffs)
		}
	}
	plan.usedRows = make([]int, 0, len(usedRows))
	for row := range usedRows {
		plan.usedRows = append(plan.usedRows, row)
	}
	// Stable ordering makes validation and profiles reproducible even though the
	// build-only set above is a map.
	for i := 1; i < len(plan.usedRows); i++ {
		for j := i; j > 0 && plan.usedRows[j] < plan.usedRows[j-1]; j-- {
			plan.usedRows[j], plan.usedRows[j-1] = plan.usedRows[j-1], plan.usedRows[j]
		}
	}
	return plan, nil
}

type prfInputTraceKIntoEvaluator struct {
	K              *kf.Field
	plan           *prfInputTraceKPlan
	AggregateCount int
}

type prfInputTraceKIntoScratch struct {
	evaluator    *prfInputTraceKIntoEvaluator
	bound        bool
	rowsBase     *uint64
	rowsLen      int
	outputBase   *uint64
	lagrangeK    []kf.Elem
	lagrangeF    []uint64
	lagrangeProd []uint64
	selected     []kf.Elem
	refs         []kf.Elem
	linearValues []kf.Elem
	temps        []kf.Elem
}

func (evaluator *prfInputTraceKIntoEvaluator) NewScratch() *prfInputTraceKIntoScratch {
	if evaluator == nil || evaluator.K == nil || evaluator.plan == nil {
		return nil
	}
	return &prfInputTraceKIntoScratch{
		evaluator:    evaluator,
		lagrangeK:    makeKElementBuffer(len(evaluator.plan.relation.Lagrange), evaluator.K.Theta),
		lagrangeF:    make([]uint64, len(evaluator.plan.relation.Lagrange)),
		lagrangeProd: make([]uint64, len(evaluator.plan.relation.Lagrange)),
		selected:     makeKElementBuffer(len(evaluator.plan.selected), evaluator.K.Theta),
		refs:         makeKElementBuffer(len(evaluator.plan.refs), evaluator.K.Theta),
		linearValues: make([]kf.Elem, evaluator.plan.maxLinearTerms),
		temps:        makeKElementBuffer(3, evaluator.K.Theta),
	}
}

// evalEmbeddedLagrangeInto evaluates the fixed 32-point Lagrange basis with a
// barycentric batch inversion.  Generic Horner evaluation needs 32*32 modular
// multiplications at every semantic point; this path needs one base-field
// inversion and O(32) products.  Points in the original domain are handled as
// exact Kronecker deltas, avoiding the zero denominator.
func (evaluator *prfInputTraceKIntoEvaluator) evalEmbeddedLagrangeInto(x uint64, scratch *prfInputTraceKIntoScratch) {
	plan := evaluator.plan
	relation := plan.relation
	x %= relation.Q
	if len(plan.barycentric) != len(relation.Lagrange) || len(relation.Omega) != len(relation.Lagrange) {
		for i, coeff := range relation.Lagrange {
			scratch.lagrangeF[i] = evalPoly(coeff, x, relation.Q) % relation.Q
		}
		return
	}
	for i, omega := range relation.Omega {
		if x == omega%relation.Q {
			clear(scratch.lagrangeF)
			scratch.lagrangeF[i] = 1 % relation.Q
			return
		}
	}
	product := uint64(1)
	for i, omega := range relation.Omega {
		difference := modSub(x, omega%relation.Q, relation.Q)
		scratch.lagrangeF[i] = difference
		scratch.lagrangeProd[i] = product
		product = modMul(product, difference, relation.Q)
	}
	inverseTail := powMod(product, relation.Q-2, relation.Q)
	for i := len(relation.Omega) - 1; i >= 0; i-- {
		difference := scratch.lagrangeF[i]
		inverseDifference := modMul(scratch.lagrangeProd[i], inverseTail, relation.Q)
		scratch.lagrangeF[i] = modMul(modMul(plan.barycentric[i], product, relation.Q), inverseDifference, relation.Q)
		inverseTail = modMul(inverseTail, difference, relation.Q)
	}
}

func (relation *prfInputTraceRelation) KIntoEvaluator(K *kf.Field) (*prfInputTraceKIntoEvaluator, error) {
	if relation == nil || K == nil || K.Q != relation.Q {
		return nil, fmt.Errorf("nil/mismatched PRF input-trace K relation")
	}
	plan := relation.KPlan
	if plan == nil {
		var err error
		plan, err = newPRFInputTraceKPlan(relation)
		if err != nil {
			return nil, err
		}
	}
	return &prfInputTraceKIntoEvaluator{
		K:              K,
		plan:           plan,
		AggregateCount: len(relation.BooleanBitSlots) + len(relation.Constraints),
	}, nil
}

// EvalInto evaluates the complete PRF relation into caller-owned output.  Once
// NewScratch has returned, successful calls allocate no heap objects for the
// maintained fields (theta <= 16).  The scratch is deliberately evaluator-
// bound and must remain owned by one semantic worker.
func (evaluator *prfInputTraceKIntoEvaluator) EvalInto(e kf.Elem, rows, dst []kf.Elem, scratch *prfInputTraceKIntoScratch) error {
	if evaluator == nil || evaluator.K == nil || evaluator.plan == nil || scratch == nil || scratch.evaluator != evaluator {
		return fmt.Errorf("PRF K Into scratch/evaluator mismatch")
	}
	K := evaluator.K
	plan := evaluator.plan
	if len(e.Limb) != K.Theta || len(dst) != evaluator.AggregateCount {
		return fmt.Errorf("PRF K Into point/output shape=%d/%d want %d/%d", len(e.Limb), len(dst), K.Theta, evaluator.AggregateCount)
	}
	if !scratch.bound {
		for _, row := range plan.usedRows {
			if row < 0 || row >= len(rows) || len(rows[row].Limb) != K.Theta {
				return fmt.Errorf("PRF K Into row %d outside rows/theta=%d/%d", row, len(rows), K.Theta)
			}
		}
		for i := range dst {
			if len(dst[i].Limb) != K.Theta {
				return fmt.Errorf("PRF K Into destination %d has theta=%d want %d", i, len(dst[i].Limb), K.Theta)
			}
		}
		if len(rows) > 0 && len(rows[0].Limb) > 0 {
			scratch.rowsBase = &rows[0].Limb[0]
		}
		if len(dst) > 0 && len(dst[0].Limb) > 0 {
			scratch.outputBase = &dst[0].Limb[0]
		}
		scratch.rowsLen = len(rows)
		scratch.bound = true
	} else {
		var rowsBase, outputBase *uint64
		if len(rows) > 0 && len(rows[0].Limb) > 0 {
			rowsBase = &rows[0].Limb[0]
		}
		if len(dst) > 0 && len(dst[0].Limb) > 0 {
			outputBase = &dst[0].Limb[0]
		}
		if len(rows) != scratch.rowsLen || rowsBase != scratch.rowsBase || outputBase != scratch.outputBase {
			return fmt.Errorf("PRF K Into scratch reused with different row/output storage")
		}
	}

	basePoint, embeddedPoint := embeddedFqValue(K, e)
	if embeddedPoint {
		evaluator.evalEmbeddedLagrangeInto(basePoint, scratch)
		K.EmbedFInto(&scratch.temps[0], scratch.lagrangeF[0])
	} else {
		for i, coeff := range plan.relation.Lagrange {
			K.EvalFPolyAtKInto(&scratch.lagrangeK[i], coeff, e)
		}
	}
	selector0 := scratch.temps[0]
	if !embeddedPoint {
		selector0 = scratch.lagrangeK[0]
	}

	for i, selected := range plan.selected {
		row := rows[selected.slot.Row]
		powered := row
		switch selected.power {
		case 1:
		case 2:
			K.SquareInto(&scratch.temps[1], row)
			powered = scratch.temps[1]
		case 3:
			K.SquareInto(&scratch.temps[1], row)
			K.MulInto(&scratch.temps[2], scratch.temps[1], row)
			powered = scratch.temps[2]
		default:
			return fmt.Errorf("unsupported prepared PRF K power %d", selected.power)
		}
		if embeddedPoint {
			K.ScaleBaseInto(&scratch.selected[i], powered, scratch.lagrangeF[selected.slot.Coeff])
		} else {
			K.MulInto(&scratch.selected[i], scratch.lagrangeK[selected.slot.Coeff], powered)
		}
	}

	for i, ref := range plan.refs {
		values := scratch.linearValues[:len(ref.coeffs)]
		values[0] = selector0
		for j, term := range ref.terms {
			values[j+1] = scratch.selected[term.selected]
		}
		K.LinearCombinationBaseInto(&scratch.refs[i], values, ref.coeffs)
	}

	out := 0
	for i := range plan.booleanLinear {
		K.SubInto(&dst[out], scratch.selected[plan.booleanSquare[i]], scratch.selected[plan.booleanLinear[i]])
		out++
	}
	for _, constraint := range plan.constraints {
		values := scratch.linearValues[:len(constraint.coeffs)]
		values[0] = selector0
		for i, ref := range constraint.refs {
			values[i+1] = scratch.refs[ref]
		}
		K.LinearCombinationBaseInto(&dst[out], values, constraint.coeffs)
		out++
	}
	if out != len(dst) {
		return fmt.Errorf("PRF K Into output count=%d want %d", out, len(dst))
	}
	return nil
}

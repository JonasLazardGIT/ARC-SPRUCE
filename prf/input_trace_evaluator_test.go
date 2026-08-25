package prf

import "fmt"

func inputTracePow(f field, value Elem, power uint8) (Elem, error) {
	switch power {
	case 1:
		return value, nil
	case 3:
		return f.mul(f.mul(value, value), value), nil
	default:
		return 0, fmt.Errorf("unsupported input-trace power %d", power)
	}
}

func (ir *InputTraceIR) validateWitnessShape(key, nonce []Elem, trace *InputTrace, publicTag []Elem) error {
	if ir == nil {
		return fmt.Errorf("nil input-trace IR")
	}
	if trace == nil {
		return fmt.Errorf("nil input-trace witness")
	}
	if len(key) != ir.KeyCount || len(nonce) != ir.NonceCount {
		return fmt.Errorf("input-trace key/nonce widths=(%d,%d) want (%d,%d)", len(key), len(nonce), ir.KeyCount, ir.NonceCount)
	}
	if len(trace.SBoxInputs) != ir.SBoxCount {
		return fmt.Errorf("input-trace S-box inputs=%d want %d", len(trace.SBoxInputs), ir.SBoxCount)
	}
	if len(trace.FinalTagState) != ir.TagCount || len(publicTag) != ir.TagCount {
		return fmt.Errorf("input-trace tag widths=(%d,%d) want %d", len(trace.FinalTagState), len(publicTag), ir.TagCount)
	}
	for i, want := range ir.Schedule {
		got := trace.SBoxInputs[i]
		if got.Round != want.Round || got.Lane != want.Lane {
			return fmt.Errorf("input-trace schedule[%d]=r%d/l%d want r%d/l%d", i, got.Round, got.Lane, want.Round, want.Lane)
		}
	}
	for _, group := range []struct {
		name string
		vals []Elem
	}{{"key", key}, {"nonce", nonce}, {"final_tag_state", trace.FinalTagState}, {"public_tag", publicTag}} {
		for i, value := range group.vals {
			if uint64(value) >= ir.Q {
				return fmt.Errorf("%s[%d]=%d is not canonical modulo %d", group.name, i, value, ir.Q)
			}
		}
	}
	for i, item := range trace.SBoxInputs {
		if uint64(item.Input) >= ir.Q {
			return fmt.Errorf("sbox_input[%d]=%d is not canonical modulo %d", i, item.Input, ir.Q)
		}
	}
	return nil
}

// Evaluate is the test-only differential evaluator for the production IR.
func (ir *InputTraceIR) Evaluate(key, nonce []Elem, trace *InputTrace, publicTag []Elem) ([]Elem, error) {
	if err := ir.validateWitnessShape(key, nonce, trace, publicTag); err != nil {
		return nil, err
	}
	resolve := func(ref InputTraceRef) (Elem, error) {
		var values []Elem
		switch ref.Kind {
		case InputTraceRefKey:
			values = key
		case InputTraceRefNonce:
			values = nonce
		case InputTraceRefSBoxInput:
			if ref.Index < 0 || ref.Index >= len(trace.SBoxInputs) {
				return 0, fmt.Errorf("s-box input ref %d out of range", ref.Index)
			}
			return trace.SBoxInputs[ref.Index].Input, nil
		case InputTraceRefFinalTagState:
			values = trace.FinalTagState
		case InputTraceRefPublicTag:
			values = publicTag
		default:
			return 0, fmt.Errorf("unsupported input-trace ref kind %d", ref.Kind)
		}
		if ref.Index < 0 || ref.Index >= len(values) {
			return 0, fmt.Errorf("input-trace ref kind=%d index=%d out of range %d", ref.Kind, ref.Index, len(values))
		}
		return values[ref.Index], nil
	}
	f := newField(ir.Q)
	out := make([]Elem, len(ir.Constraints))
	for i, constraint := range ir.Constraints {
		acc := constraint.Constant
		for _, term := range constraint.Terms {
			value, err := resolve(term.Ref)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", constraint.Label, err)
			}
			powered, err := inputTracePow(f, value, term.Power)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", constraint.Label, err)
			}
			acc = f.add(acc, f.mul(term.Coeff, powered))
		}
		out[i] = acc
	}
	return out, nil
}

// EvaluateNonce adds the hidden-nonce Boolean and recomposition checks to
// the test-only recurrence evaluator.
func (ir *InputTraceIR) EvaluateNonce(key []Elem, nonce Elem, bits [4]Elem, trace *InputTrace, publicTag []Elem) ([]Elem, error) {
	if uint64(nonce) >= NonceSpaceSize {
		return nil, fmt.Errorf("nonce=%d is outside [0,%d)", nonce, NonceSpaceSize)
	}
	f := newField(ir.Q)
	residuals := make([]Elem, 0, 5+len(ir.Constraints))
	recomposed := Elem(0)
	weight := Elem(1)
	for i, bit := range bits {
		if uint64(bit) >= ir.Q {
			return nil, fmt.Errorf("nonce bit[%d]=%d is not canonical modulo %d", i, bit, ir.Q)
		}
		residuals = append(residuals, f.mul(bit, f.add(bit, inputTraceNeg(f, 1))))
		recomposed = f.add(recomposed, f.mul(weight, bit))
		weight = f.add(weight, weight)
	}
	residuals = append(residuals, f.add(nonce, inputTraceNeg(f, recomposed)))
	input := make([]Elem, FixedZeroLaneCount+1)
	input[FixedZeroLaneCount] = nonce
	core, err := ir.Evaluate(key, input, trace, publicTag)
	if err != nil {
		return nil, err
	}
	return append(residuals, core...), nil
}

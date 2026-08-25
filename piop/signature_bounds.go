package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func initializeShiftedLinfReconstructionF(q uint64, spec linfSpec) (uint64, error) {
	if q != spec.Q || spec.Offset < 0 || spec.ExactBound != uint64(spec.Offset) {
		return 0, fmt.Errorf("invalid shifted reconstruction field/bound q=%d spec_q=%d offset=%d bound=%d", q, spec.Q, spec.Offset, spec.ExactBound)
	}
	return liftToField(q, -spec.Offset), nil
}

func initializeShiftedLinfReconstructionK(field *kf.Field, dst *kf.Elem, spec linfSpec) error {
	if field == nil || dst == nil || field.Q != spec.Q {
		return fmt.Errorf("invalid shifted reconstruction extension field")
	}
	start, err := initializeShiftedLinfReconstructionF(field.Q, spec)
	if err != nil {
		return err
	}
	field.EmbedFInto(dst, start)
	return nil
}

func evaluateLinfTailGuardF(spec linfSpec, digits []uint64) (uint64, error) {
	if spec.Guard == nil || len(digits) != spec.L {
		return 0, fmt.Errorf("invalid shifted mixed-radix tail guard inputs")
	}
	leftIndex, rightIndex := spec.Guard.Left.DigitIndex, spec.Guard.Right.DigitIndex
	if leftIndex < 0 || leftIndex >= len(digits) || rightIndex < 0 || rightIndex >= len(digits) {
		return 0, fmt.Errorf("shifted mixed-radix tail guard digit index out of range")
	}
	left := evalPoly(spec.Guard.Left.Coeffs, digits[leftIndex]%spec.Q, spec.Q)
	right := evalPoly(spec.Guard.Right.Coeffs, digits[rightIndex]%spec.Q, spec.Q)
	return modMul(left, right, spec.Q), nil
}

func evaluateLinfTailGuardKInto(field *kf.Field, dst, left, right *kf.Elem, spec linfSpec, digits []kf.Elem) error {
	if field == nil || dst == nil || left == nil || right == nil || field.Q != spec.Q || spec.Guard == nil || len(digits) != spec.L {
		return fmt.Errorf("invalid shifted mixed-radix extension-field tail guard inputs")
	}
	leftIndex, rightIndex := spec.Guard.Left.DigitIndex, spec.Guard.Right.DigitIndex
	if leftIndex < 0 || leftIndex >= len(digits) || rightIndex < 0 || rightIndex >= len(digits) {
		return fmt.Errorf("shifted mixed-radix extension-field tail guard digit index out of range")
	}
	field.EvalFPolyAtKInto(left, spec.Guard.Left.Coeffs, digits[leftIndex])
	field.EvalFPolyAtKInto(right, spec.Guard.Right.Coeffs, digits[rightIndex])
	field.MulInto(dst, *left, *right)
	return nil
}

func decomposeLinfDigitsShifted(value int64, spec linfSpec) ([]int64, error) {
	if spec.Offset < 0 || spec.ExactBound != uint64(spec.Offset) {
		return nil, fmt.Errorf("invalid shifted interval offset=%d bound=%d", spec.Offset, spec.ExactBound)
	}
	if value < -spec.Offset || value > spec.Offset {
		return nil, fmt.Errorf("value %d outside exact interval [-%d,%d]", value, spec.Offset, spec.Offset)
	}
	if len(spec.Radices) != spec.L || len(spec.Weights) != spec.L {
		return nil, fmt.Errorf("invalid mixed-radix dimensions radices=%d weights=%d digits=%d", len(spec.Radices), len(spec.Weights), spec.L)
	}
	remaining := uint64(value + spec.Offset)
	digits := make([]int64, spec.L)
	for i := 0; i < spec.L; i++ {
		radix := spec.Radices[i]
		if radix <= 1 {
			return nil, fmt.Errorf("invalid radix[%d]=%d", i, radix)
		}
		digit := remaining % radix
		lo := int64(spec.DigitLo[i])
		hi := int64(spec.DigitHi[i])
		if int64(digit) < lo || int64(digit) > hi {
			return nil, fmt.Errorf("digit %d out of range: %d not in [%d,%d]", i, digit, lo, hi)
		}
		digits[i] = int64(digit)
		remaining /= radix
	}
	if remaining != 0 {
		return nil, fmt.Errorf("leftover carry %d after shifted mixed-radix decomposition", remaining)
	}
	if spec.L > 5 {
		return nil, fmt.Errorf("unsupported shifted mixed-radix digit count %d", spec.L)
	}
	var unsigned [5]uint64
	for i := range digits {
		unsigned[i] = uint64(digits[i])
	}
	guard, err := evaluateLinfTailGuardF(spec, unsigned[:spec.L])
	if err != nil {
		return nil, err
	}
	if guard != 0 {
		return nil, fmt.Errorf("shifted mixed-radix decomposition violates tail guard")
	}
	return digits, nil
}

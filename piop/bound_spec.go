package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
)

type linfGuardFactorKind string

const (
	linfGuardFactorBinomial          linfGuardFactorKind = "binomial"
	linfGuardFactorLagrangeIndicator linfGuardFactorKind = "lagrange-indicator"
	linfGuardFactorIdentity          linfGuardFactorKind = "identity"
)

type linfGuardFactorDescriptor struct {
	DigitIndex int
	Kind       linfGuardFactorKind
	Parameter  int
}

type linfTailGuardDescriptor struct {
	GuardID string
	Left    linfGuardFactorDescriptor
	Right   linfGuardFactorDescriptor
}

type shiftedMixedRadixDescriptor struct {
	EncodingID string
	Radices    []uint64
	Guard      *linfTailGuardDescriptor
}

type linfGuardFactorSpec struct {
	DigitIndex int
	Kind       linfGuardFactorKind
	Parameter  int
	Coeffs     []uint64
}

type linfTailGuardSpec struct {
	GuardID string
	Left    linfGuardFactorSpec
	Right   linfGuardFactorSpec
	Degree  int
}

// linfSpec holds parameters for the membership-chain ℓ∞ bound proof.
type linfSpec struct {
	Q   uint64 // modulus q
	L   int    // number of digits
	Ell int    // blinding points per row
	// UsesAbsRow controls the reconstruction form:
	//   - true:  |P| chain with M row and constraints {M^2-P^2, M-recon(D)}
	//   - false: shifted mixed-radix digits reconstructing P exactly
	UsesAbsRow bool
	EncodingID string     // closed protocol encoding identity
	Radices    []uint64   // per-digit mixed radices
	Weights    []uint64   // products of preceding radices, reduced modulo q
	DigitLo    []int      // per-digit lower bound
	DigitHi    []int      // per-digit upper bound
	PDi        [][]uint64 // membership polynomial coefficients per digit
	Guard      *linfTailGuardSpec
	Offset     int64  // P = -Offset + sum_i Weights[i]*D_i
	ExactBound uint64 // exact accepted interval is [-ExactBound,+ExactBound]
}

// buildMembershipPolyRange returns ∏_{u=lo}^{hi} (X-u), with roots lifted to F_q.
func buildMembershipPolyRange(q uint64, lo, hi int) []uint64 {
	if lo > hi {
		return []uint64{1}
	}
	P := []uint64{1}
	for u := lo; u <= hi; u++ {
		var root uint64
		if u >= 0 {
			root = uint64(u) % q
		} else {
			root = q - uint64(-u)%q
		}
		P = polyMul(P, []uint64{modSub(0, root, q), 1}, q)
	}
	return P
}

func closedShiftedMixedRadixDescriptor(encodingID string) (shiftedMixedRadixDescriptor, error) {
	if credential.SigShortnessEncoding(encodingID) == credential.IntGenISISShortnessEncoding5 {
		return shiftedMixedRadixDescriptor{
			EncodingID: encodingID,
			Radices:    []uint64{5, 7, 9, 9, 5},
			Guard: &linfTailGuardDescriptor{
				GuardID: "tail-binomial-d4-choose4-times-d3-choose3",
				Left:    linfGuardFactorDescriptor{DigitIndex: 4, Kind: linfGuardFactorBinomial, Parameter: 4},
				Right:   linfGuardFactorDescriptor{DigitIndex: 3, Kind: linfGuardFactorBinomial, Parameter: 3},
			},
		}, nil
	}
	return shiftedMixedRadixDescriptor{}, fmt.Errorf("shifted mixed-radix linf: unsupported closed encoding %q", encodingID)
}

func equalGuardFactorDescriptor(left, right linfGuardFactorDescriptor) bool {
	return left.DigitIndex == right.DigitIndex && left.Kind == right.Kind && left.Parameter == right.Parameter
}

func validateClosedShiftedMixedRadixDescriptor(desc shiftedMixedRadixDescriptor) error {
	want, err := closedShiftedMixedRadixDescriptor(desc.EncodingID)
	if err != nil {
		return err
	}
	if len(desc.Radices) != len(want.Radices) {
		return fmt.Errorf("shifted mixed-radix linf: descriptor radix count=%d want %d", len(desc.Radices), len(want.Radices))
	}
	for i := range want.Radices {
		if desc.Radices[i] != want.Radices[i] {
			return fmt.Errorf("shifted mixed-radix linf: descriptor radix[%d]=%d want %d", i, desc.Radices[i], want.Radices[i])
		}
	}
	if desc.Guard == nil || want.Guard == nil || desc.Guard.GuardID != want.Guard.GuardID ||
		!equalGuardFactorDescriptor(desc.Guard.Left, want.Guard.Left) ||
		!equalGuardFactorDescriptor(desc.Guard.Right, want.Guard.Right) {
		return fmt.Errorf("shifted mixed-radix linf: descriptor guard does not match closed encoding %q", desc.EncodingID)
	}
	return nil
}

// newShiftedMixedRadixLinfSpec derives every radix and tail-guard parameter
// from one closed encoding identity. No caller-controlled radix or guard data
// reaches the maintained relation.
func newShiftedMixedRadixLinfSpec(q uint64, encodingID string, ell int, beta uint64) (linfSpec, error) {
	desc, err := closedShiftedMixedRadixDescriptor(encodingID)
	if err != nil {
		return linfSpec{}, err
	}
	return newShiftedMixedRadixLinfSpecFromDescriptor(q, desc, ell, beta)
}

func newShiftedMixedRadixLinfSpecFromDescriptor(q uint64, desc shiftedMixedRadixDescriptor, ell int, beta uint64) (linfSpec, error) {
	if err := validateClosedShiftedMixedRadixDescriptor(desc); err != nil {
		return linfSpec{}, err
	}
	if (q & 1) == 0 {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: q must be odd")
	}
	if ell < 1 {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: ell must be at least 1")
	}
	if len(desc.Radices) < 1 {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: digit count must be at least 1")
	}
	if beta > ^uint64(0)/2 {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: beta overflows interval cardinality")
	}
	intervalCardinality := 2*beta + 1
	if intervalCardinality == 0 || intervalCardinality-1 >= q {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: interval [-%d,%d] is not canonical modulo q=%d", beta, beta, q)
	}
	if beta > uint64(^uint64(0)>>1) {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: beta exceeds int64")
	}
	digitLo := make([]int, len(desc.Radices))
	digitHi := make([]int, len(desc.Radices))
	pols := make([][]uint64, len(desc.Radices))
	weights := make([]uint64, len(desc.Radices))
	weight := uint64(1)
	for i, radix := range desc.Radices {
		if radix <= 1 || radix >= q {
			return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: radix[%d]=%d must be in [2,%d)", i, radix, q)
		}
		if radix-1 > uint64(^uint(0)>>1) {
			return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: radix[%d]=%d exceeds int", i, radix)
		}
		weights[i] = weight % q
		digitHi[i] = int(radix - 1)
		pols[i] = buildMembershipPolyRange(q, 0, digitHi[i])
		if weight > ^uint64(0)/radix {
			return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: radix product overflows")
		}
		weight *= radix
	}
	guard, err := buildLinfTailGuardSpec(q, desc)
	if err != nil {
		return linfSpec{}, err
	}
	if weight < intervalCardinality {
		return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: radix product=%d is smaller than interval cardinality=%d", weight, intervalCardinality)
	}
	for encoded := uint64(0); encoded < weight; encoded++ {
		digits := mixedRadixDigitsForUint(encoded, desc.Radices)
		accepted := linfTailGuardAcceptsDigits(desc.Guard, digits)
		if accepted != (encoded < intervalCardinality) {
			return linfSpec{}, fmt.Errorf("shifted mixed-radix linf: guard accepts encoded value %d=%v want %v", encoded, accepted, encoded < intervalCardinality)
		}
	}
	return linfSpec{
		Q: q, L: len(desc.Radices), Ell: ell, UsesAbsRow: false,
		EncodingID: desc.EncodingID, Radices: append([]uint64(nil), desc.Radices...), Weights: weights,
		DigitLo: digitLo, DigitHi: digitHi, PDi: pols, Guard: guard,
		Offset: int64(beta), ExactBound: beta,
	}, nil
}

func mixedRadixDigitsForUint(value uint64, radices []uint64) []uint64 {
	digits := make([]uint64, len(radices))
	for i, radix := range radices {
		digits[i] = value % radix
		value /= radix
	}
	return digits
}

func linfGuardFactorIsZero(desc linfGuardFactorDescriptor, digit uint64) bool {
	switch desc.Kind {
	case linfGuardFactorBinomial:
		return digit < uint64(desc.Parameter)
	case linfGuardFactorLagrangeIndicator:
		return digit != uint64(desc.Parameter)
	case linfGuardFactorIdentity:
		return digit == 0
	default:
		return false
	}
}

func linfTailGuardAcceptsDigits(guard *linfTailGuardDescriptor, digits []uint64) bool {
	if guard == nil || guard.Left.DigitIndex < 0 || guard.Left.DigitIndex >= len(digits) ||
		guard.Right.DigitIndex < 0 || guard.Right.DigitIndex >= len(digits) {
		return false
	}
	return linfGuardFactorIsZero(guard.Left, digits[guard.Left.DigitIndex]) ||
		linfGuardFactorIsZero(guard.Right, digits[guard.Right.DigitIndex])
}

func buildLinfTailGuardSpec(q uint64, desc shiftedMixedRadixDescriptor) (*linfTailGuardSpec, error) {
	if desc.Guard == nil {
		return nil, fmt.Errorf("shifted mixed-radix linf: closed encoding %q is missing its tail guard", desc.EncodingID)
	}
	left, err := buildLinfGuardFactorSpec(q, desc.Radices, desc.Guard.Left)
	if err != nil {
		return nil, err
	}
	right, err := buildLinfGuardFactorSpec(q, desc.Radices, desc.Guard.Right)
	if err != nil {
		return nil, err
	}
	if left.DigitIndex == right.DigitIndex {
		return nil, fmt.Errorf("shifted mixed-radix linf: guard factors must use distinct digits")
	}
	return &linfTailGuardSpec{GuardID: desc.Guard.GuardID, Left: left, Right: right, Degree: maxDegreeFromCoeffs(left.Coeffs) + maxDegreeFromCoeffs(right.Coeffs)}, nil
}

func buildLinfGuardFactorSpec(q uint64, radices []uint64, desc linfGuardFactorDescriptor) (linfGuardFactorSpec, error) {
	if desc.DigitIndex < 0 || desc.DigitIndex >= len(radices) {
		return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: guard digit index %d out of range", desc.DigitIndex)
	}
	radix := radices[desc.DigitIndex]
	var coeffs []uint64
	switch desc.Kind {
	case linfGuardFactorBinomial:
		if desc.Parameter <= 0 || uint64(desc.Parameter) >= radix {
			return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: invalid binomial guard parameter %d", desc.Parameter)
		}
		coeffs = []uint64{1}
		factorial := uint64(1)
		for root := 0; root < desc.Parameter; root++ {
			coeffs = polyMul(coeffs, []uint64{modSub(0, uint64(root), q), 1}, q)
			factorial = modMul(factorial, uint64(root+1), q)
		}
		inverse := modInv(factorial, q)
		if modMul(factorial, inverse, q) != 1 {
			return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: binomial denominator is not invertible")
		}
		for i := range coeffs {
			coeffs[i] = modMul(coeffs[i], inverse, q)
		}
	case linfGuardFactorLagrangeIndicator:
		if desc.Parameter < 0 || uint64(desc.Parameter) >= radix {
			return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: invalid indicator target %d", desc.Parameter)
		}
		coeffs = []uint64{1}
		denominator := uint64(1)
		for root := uint64(0); root < radix; root++ {
			if root == uint64(desc.Parameter) {
				continue
			}
			coeffs = polyMul(coeffs, []uint64{modSub(0, root, q), 1}, q)
			denominator = modMul(denominator, modSub(uint64(desc.Parameter), root, q), q)
		}
		inverse := modInv(denominator, q)
		if modMul(denominator, inverse, q) != 1 {
			return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: indicator denominator is not invertible")
		}
		for i := range coeffs {
			coeffs[i] = modMul(coeffs[i], inverse, q)
		}
	case linfGuardFactorIdentity:
		if desc.Parameter != 0 {
			return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: identity guard parameter must be zero")
		}
		coeffs = []uint64{0, 1}
	default:
		return linfGuardFactorSpec{}, fmt.Errorf("shifted mixed-radix linf: unsupported guard factor %q", desc.Kind)
	}
	return linfGuardFactorSpec{DigitIndex: desc.DigitIndex, Kind: desc.Kind, Parameter: desc.Parameter, Coeffs: coeffs}, nil
}

// rangeMembershipSpec holds the vanishing polynomial for [-B, +B].
type rangeMembershipSpec struct {
	B      int
	Coeffs []uint64 // coefficients of P_B(X) in F_q, low-to-high degree
}

// newRangeMembershipSpec builds P_B(X) = ∏_{i=-B}^B (X - ⟨i⟩_q).
func newRangeMembershipSpec(q uint64, B int) (rangeMembershipSpec, error) {
	if q <= 1 {
		return rangeMembershipSpec{}, fmt.Errorf("range membership: modulus must exceed 1")
	}
	if B < 0 {
		return rangeMembershipSpec{}, fmt.Errorf("range membership: bound must be nonnegative")
	}
	if uint64(B) > (q-1)/2 {
		return rangeMembershipSpec{}, fmt.Errorf("range membership: bound %d is too large for modulus %d", B, q)
	}
	roots := make([]uint64, 0, 2*B+1)
	for i := -B; i <= B; i++ {
		var r uint64
		if i >= 0 {
			r = uint64(i) % q
		} else {
			neg := uint64(-i) % q
			r = (q - neg) % q
		}
		roots = append(roots, r)
	}
	coeffs := []uint64{1}
	for _, r := range roots {
		next := make([]uint64, len(coeffs)+1)
		for d := range coeffs {
			next[d+1] = (next[d+1] + coeffs[d]) % q
			next[d] = (next[d] + q - (coeffs[d]*r)%q) % q
		}
		coeffs = next
	}
	return rangeMembershipSpec{B: B, Coeffs: coeffs}, nil
}

package kfield

//go:generate go run ./cmd/genmul

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"math/bits"
)

// Field describes K = F_q[X]/(chi(X)) with degree theta power-basis representation.
type Field struct {
	Q       uint64
	Theta   int
	Chi     []uint64
	chiNeg  []uint64 // chiNeg[j] = (q - Chi[j]) mod q, for lazy reduction mod chi
	recip   uint64
	fastMod bool
	lazyMul bool
	// linearCombinationMaxTerms is the largest number of products of two
	// canonical base-field values that can be added without overflowing a
	// uint64. A zero value disables lazy linear combinations.
	linearCombinationMaxTerms uint64
}

// Elem is a K element represented by its theta limbs in the power basis.
type Elem struct {
	Limb []uint64
}

func (f *Field) ensureElem(e *Elem) {
	if e == nil {
		return
	}
	if len(e.Limb) != f.Theta {
		e.Limb = make([]uint64, f.Theta)
	}
}

// New constructs an extension field descriptor. chi must be monic irreducible of degree theta.
func New(q uint64, theta int, chi []uint64) (*Field, error) {
	f, chiNorm, err := prepareField(q, theta, chi)
	if err != nil {
		return nil, err
	}
	if !isIrreducible(q, chiNorm) {
		return nil, fmt.Errorf("kfield: chi is reducible")
	}
	return f, nil
}

// prepareField performs all structural validation except the irreducibility test
// and precomputes the reduction constants.
func prepareField(q uint64, theta int, chi []uint64) (*Field, []uint64, error) {
	if q == 0 {
		return nil, nil, fmt.Errorf("kfield: q must be non-zero")
	}
	if theta <= 0 {
		return nil, nil, fmt.Errorf("kfield: theta must be positive")
	}
	if len(chi) != theta+1 {
		return nil, nil, fmt.Errorf("kfield: chi must have degree theta")
	}
	chiNorm := make([]uint64, len(chi))
	for i := range chi {
		chiNorm[i] = chi[i] % q
	}
	if chiNorm[len(chiNorm)-1] != 1%q {
		return nil, nil, fmt.Errorf("kfield: chi must be monic")
	}
	f := &Field{Q: q, Theta: theta, Chi: chiNorm}
	f.chiNeg = make([]uint64, theta)
	for j := 0; j < theta; j++ {
		f.chiNeg[j] = (q - chiNorm[j]) % q
	}
	if q > 1 && q <= uint64(^uint32(0)) {
		f.recip, _ = bits.Div64(1, 0, q)
		f.fastMod = true
	}
	f.lazyMul = supportsLazyMul(q, theta)
	f.linearCombinationMaxTerms = lazyLinearCombinationMaxTerms(q)
	return f, chiNorm, nil
}

// supportsLazyMul checks the conservative bound used by mulIntoTmp. Before a
// coefficient is reduced it receives at most theta schoolbook products and at
// most theta products from reduction modulo chi, each bounded by (q-1)^2.
func supportsLazyMul(q uint64, theta int) bool {
	if q <= 1 || q > uint64(^uint32(0)) || theta <= 0 {
		return false
	}
	maxProduct := (q - 1) * (q - 1)
	maxTerms := ^uint64(0) / maxProduct
	return uint64(theta) <= maxTerms/2
}

// lazyLinearCombinationMaxTerms returns the exact accumulator bound
//
//	floor((2^64-1)/(q-1)^2).
//
// bits.Mul64 avoids overflowing while calculating the square for fields that
// are wider than the maintained ~20-bit field. For q=1 every canonical value
// is zero, so any representable slice length is safe.
func lazyLinearCombinationMaxTerms(q uint64) uint64 {
	if q == 0 {
		return 0
	}
	if q == 1 {
		return ^uint64(0)
	}
	hi, lo := bits.Mul64(q-1, q-1)
	if hi != 0 || lo == 0 {
		return 0
	}
	return ^uint64(0) / lo
}

// reduce returns v mod q for any v < 2^64 (division-free on the fast path).
func (f *Field) reduce(v uint64) uint64 {
	if v < f.Q {
		return v
	}
	if f.fastMod {
		qhat, _ := bits.Mul64(v, f.recip)
		rem := v - qhat*f.Q
		for rem >= f.Q {
			rem -= f.Q
		}
		return rem
	}
	return v % f.Q
}

// Zero returns the additive identity in K.
func (f *Field) Zero() Elem {
	var out Elem
	f.ZeroInto(&out)
	return out
}

// One returns the multiplicative identity in K.
func (f *Field) One() Elem {
	var out Elem
	f.OneInto(&out)
	return out
}

// EmbedF lifts an F_q element into K via the canonical embedding.
func (f *Field) EmbedF(x uint64) Elem {
	var out Elem
	f.EmbedFInto(&out, x)
	return out
}

// ZeroInto sets dst to the additive identity. A correctly sized destination
// is reused, which is important in the semantic-Q point evaluator where field
// elements otherwise dominate heap traffic.
func (f *Field) ZeroInto(dst *Elem) {
	if dst == nil {
		panic("kfield: nil ZeroInto destination")
	}
	f.ensureElem(dst)
	clear(dst.Limb)
}

// OneInto sets dst to the multiplicative identity.
func (f *Field) OneInto(dst *Elem) {
	f.ZeroInto(dst)
	dst.Limb[0] = 1 % f.Q
}

// SetInto normalizes src into dst. It is safe when the source and destination
// are the same element or are overlapping views of the same backing array.
func (f *Field) SetInto(dst *Elem, src Elem) {
	if dst == nil {
		panic("kfield: nil SetInto destination")
	}
	deg := f.Theta
	if deg <= stackMulDeg {
		var normalized [stackMulDeg]uint64
		n := len(src.Limb)
		if n > deg {
			n = deg
		}
		for i := 0; i < n; i++ {
			normalized[i] = f.reduce(src.Limb[i])
		}
		f.ensureElem(dst)
		copy(dst.Limb, normalized[:deg])
		return
	}
	normalized := make([]uint64, deg)
	n := len(src.Limb)
	if n > deg {
		n = deg
	}
	for i := 0; i < n; i++ {
		normalized[i] = f.reduce(src.Limb[i])
	}
	f.ensureElem(dst)
	copy(dst.Limb, normalized)
}

// EmbedFInto lifts an F_q element into a reusable K destination.
func (f *Field) EmbedFInto(dst *Elem, x uint64) {
	f.ZeroInto(dst)
	dst.Limb[0] = f.reduce(x)
}

// ScaleBaseInto sets dst = scalar*src for scalar in F_q. Multiplication by an
// embedded base-field value is coordinate-wise, so this avoids a full
// extension-field product. Like SetInto, it is safe for overlapping views.
func (f *Field) ScaleBaseInto(dst *Elem, src Elem, scalar uint64) {
	if dst == nil {
		panic("kfield: nil ScaleBaseInto destination")
	}
	deg := f.Theta
	scalar = f.reduce(scalar)
	if deg <= stackMulDeg {
		var scaled [stackMulDeg]uint64
		n := len(src.Limb)
		if n > deg {
			n = deg
		}
		for i := 0; i < n; i++ {
			scaled[i] = f.mulReduced(f.reduce(src.Limb[i]), scalar)
		}
		f.ensureElem(dst)
		copy(dst.Limb, scaled[:deg])
		return
	}
	scaled := make([]uint64, deg)
	n := len(src.Limb)
	if n > deg {
		n = deg
	}
	for i := 0; i < n; i++ {
		scaled[i] = f.mulReduced(f.reduce(src.Limb[i]), scalar)
	}
	f.ensureElem(dst)
	copy(dst.Limb, scaled)
}

// Phi builds the power-basis element from its coordinate vector (truncated/padded as needed).
func (f *Field) Phi(coords []uint64) Elem {
	e := f.Zero()
	n := len(coords)
	if n > f.Theta {
		n = f.Theta
	}
	copy(e.Limb, coords[:n])
	for i := 0; i < f.Theta; i++ {
		e.Limb[i] %= f.Q
	}
	return e
}

// PhiInv returns a copy of the coordinates of e in the power basis.
func (f *Field) PhiInv(e Elem) []uint64 {
	out := make([]uint64, f.Theta)
	copy(out, e.Limb)
	for i := range out {
		out[i] %= f.Q
	}
	return out
}

// Add returns a + b in K.
func (f *Field) Add(a, b Elem) Elem {
	out := f.Zero()
	f.AddInto(&out, a, b)
	return out
}

// Sub returns a - b in K.
func (f *Field) Sub(a, b Elem) Elem {
	out := f.Zero()
	f.SubInto(&out, a, b)
	return out
}

// mulIntoTmp computes dst = a*b in K. The maintained ~20-bit field satisfies
// supportsLazyMul, allowing O(theta) reductions instead of one per schoolbook
// product. Other supported dimensions and moduli retain the fully reduced
// implementation. tmp must have length at least 2*deg.
func (f *Field) mulIntoTmp(dst, tmp []uint64, a, b Elem) {
	deg := f.Theta
	for i := 0; i < 2*deg; i++ {
		tmp[i] = 0
	}
	if !f.lazyMul {
		f.mulIntoTmpReduced(dst, tmp, a, b)
		return
	}
	// Phase 1: raw schoolbook product into tmp[0 .. 2*deg-2] (no reductions).
	for i := 0; i < deg; i++ {
		ai := a.Limb[i]
		if ai >= f.Q {
			ai = f.reduce(ai)
		}
		if ai == 0 {
			continue
		}
		bl := b.Limb
		for j := 0; j < deg; j++ {
			bj := bl[j]
			if bj >= f.Q {
				bj = f.reduce(bj)
			}
			tmp[i+j] += ai * bj
		}
	}
	// Phase 2: reduce modulo chi. Using chiNeg[j] = (q - chi[j]) folds the
	// x^deg = -(sum chi[j] x^j) substitution into a raw multiply-add; each
	// consumed high coefficient is reduced once, and lower coefficients stay
	// bounded (< ~2^47 for theta<=~1000) until it is their turn.
	chiNeg := f.chiNeg
	for k := 2*deg - 2; k >= deg; k-- {
		coeff := f.reduce(tmp[k])
		if coeff == 0 {
			continue
		}
		m := k - deg
		for j := 0; j < deg; j++ {
			tmp[m+j] += coeff * chiNeg[j]
		}
	}
	for i := 0; i < deg; i++ {
		dst[i] = f.reduce(tmp[i])
	}
}

func (f *Field) mulIntoTmpReduced(dst, tmp []uint64, a, b Elem) {
	deg := f.Theta
	for i := 0; i < deg; i++ {
		ai := f.reduce(a.Limb[i])
		if ai == 0 {
			continue
		}
		for j := 0; j < deg; j++ {
			bj := f.reduce(b.Limb[j])
			if bj == 0 {
				continue
			}
			idx := i + j
			tmp[idx] = f.addReduced(tmp[idx], f.mulReduced(ai, bj))
		}
	}
	for k := 2*deg - 2; k >= deg; k-- {
		coeff := tmp[k]
		if coeff == 0 {
			continue
		}
		tmp[k] = 0
		m := k - deg
		for j := 0; j < deg; j++ {
			tmp[m+j] = f.subReduced(tmp[m+j], f.mulReduced(coeff, f.Chi[j]))
		}
	}
	copy(dst[:deg], tmp[:deg])
}

// squareIntoTmp computes dst = a^2 in K. On the maintained lazy-reduction
// fields it evaluates each off-diagonal schoolbook product once and doubles
// it, nearly halving the multiplication count relative to MulInto(a, a).
// tmp must have length at least 2*Theta.
func (f *Field) squareIntoTmp(dst, tmp []uint64, a Elem) {
	deg := f.Theta
	clear(tmp[:2*deg])
	if !f.lazyMul {
		f.mulIntoTmpReduced(dst, tmp, a, a)
		return
	}
	for i := 0; i < deg; i++ {
		ai := a.Limb[i]
		if ai >= f.Q {
			ai = f.reduce(ai)
		}
		if ai == 0 {
			continue
		}
		tmp[2*i] += ai * ai
		for j := i + 1; j < deg; j++ {
			aj := a.Limb[j]
			if aj >= f.Q {
				aj = f.reduce(aj)
			}
			tmp[i+j] += 2 * (ai * aj)
		}
	}
	chiNeg := f.chiNeg
	for k := 2*deg - 2; k >= deg; k-- {
		coeff := f.reduce(tmp[k])
		if coeff == 0 {
			continue
		}
		m := k - deg
		for j := 0; j < deg; j++ {
			tmp[m+j] += coeff * chiNeg[j]
		}
	}
	for i := 0; i < deg; i++ {
		dst[i] = f.reduce(tmp[i])
	}
}

// AddInto sets dst = a + b.
func (f *Field) AddInto(dst *Elem, a, b Elem) {
	f.ensureElem(dst)
	for i := 0; i < f.Theta; i++ {
		dst.Limb[i] = f.addReduced(f.reduce(a.Limb[i]), f.reduce(b.Limb[i]))
	}
}

// SubInto sets dst = a - b.
func (f *Field) SubInto(dst *Elem, a, b Elem) {
	f.ensureElem(dst)
	for i := 0; i < f.Theta; i++ {
		dst.Limb[i] = f.subReduced(f.reduce(a.Limb[i]), f.reduce(b.Limb[i]))
	}
}

// AddMulBaseInto accumulates scalar * src into acc for a base-field scalar.
func (f *Field) AddMulBaseInto(acc *Elem, src Elem, scalar uint64) {
	f.ensureElem(acc)
	scalar = f.reduce(scalar)
	if scalar == 0 {
		return
	}
	for i := 0; i < f.Theta; i++ {
		acc.Limb[i] = f.addReduced(f.reduce(acc.Limb[i]), f.mulReduced(f.reduce(src.Limb[i]), scalar))
	}
}

// LinearCombinationBaseReducedInto attempts to set dst to
// sum_i scalars[i]*values[i] using one reduction per output limb. It succeeds
// only when every consumed value/scalar is already canonical, the complete sum
// is proven to fit in uint64, and theta fits the allocation-free stack scratch.
// It returns false without changing an already-sized destination when a value
// is noncanonical or the accumulator bound does not hold. Structural errors
// still panic, matching the other Into primitives.
//
// This checked API is deliberately safe at trust boundaries: callers gain the
// division-free kernel without having to make an unchecked canonicality claim.
func (f *Field) LinearCombinationBaseReducedInto(dst *Elem, values []Elem, scalars []uint64) bool {
	if dst == nil {
		panic("kfield: nil LinearCombinationBaseReducedInto destination")
	}
	if len(values) != len(scalars) {
		panic("kfield: LinearCombinationBaseReducedInto shape mismatch")
	}
	f.ensureElem(dst)
	if len(values) == 0 {
		clear(dst.Limb)
		return true
	}
	if f.Theta > stackMulDeg || f.linearCombinationMaxTerms == 0 || uint64(len(values)) > f.linearCombinationMaxTerms {
		return false
	}

	// Accumulating into independent stack storage both combines canonicality
	// validation with the useful pass over the inputs and preserves aliasing
	// safety when dst is one of the source elements.
	var sums [stackMulDeg]uint64
	for i := range values {
		if scalars[i] >= f.Q {
			return false
		}
		limbs := values[i].Limb
		if len(limbs) < f.Theta {
			panic("kfield: LinearCombinationBaseReducedInto short element")
		}
		scalar := scalars[i]
		for limb := 0; limb < f.Theta; limb++ {
			value := limbs[limb]
			if value >= f.Q {
				return false
			}
			sums[limb] += value * scalar
		}
	}
	for limb := 0; limb < f.Theta; limb++ {
		dst.Limb[limb] = f.reduce(sums[limb])
	}
	return true
}

// LinearCombinationBaseInto sets dst to the base-field linear combination
// sum_i scalars[i]*values[i]. Canonical maintained inputs take the checked,
// division-free path above. Noncanonical, oversized, or unusually wide inputs
// retain exact normalized accumulation as a generic fallback.
func (f *Field) LinearCombinationBaseInto(dst *Elem, values []Elem, scalars []uint64) {
	if dst == nil {
		panic("kfield: nil LinearCombinationBaseInto destination")
	}
	if len(values) != len(scalars) {
		panic("kfield: LinearCombinationBaseInto shape mismatch")
	}
	if f.LinearCombinationBaseReducedInto(dst, values, scalars) {
		return
	}
	lazy := f.linearCombinationMaxTerms != 0 && uint64(len(values)) <= f.linearCombinationMaxTerms
	for limb := 0; limb < f.Theta; limb++ {
		if lazy {
			acc := uint64(0)
			for i := range values {
				acc += f.reduce(values[i].Limb[limb]) * f.reduce(scalars[i])
			}
			dst.Limb[limb] = f.reduce(acc)
			continue
		}
		acc := uint64(0)
		for i := range values {
			acc = f.addReduced(acc, f.mulReduced(f.reduce(values[i].Limb[limb]), f.reduce(scalars[i])))
		}
		dst.Limb[limb] = acc
	}
}

// stackMulDeg is the largest theta whose multiply scratch fits on the stack
// (tmp needs 2*theta words). Covers the maintained profiles (theta<=13) and this
// theta=32 headroom without a per-multiply heap allocation.
const stackMulDeg = 32

// mulLazySpecialized dispatches only fields whose fixed-dimension kernel was
// benchmarked and validated. The generic lazy/reduced implementation remains
// the oracle and fallback for every other field shape.
func (f *Field) mulLazySpecialized(dst []uint64, a, b Elem) bool {
	if !f.lazyMul {
		return false
	}
	switch f.Theta {
	case 6:
		f.mulLazyTheta6(dst, a, b)
	case 7:
		f.mulLazyTheta7(dst, a, b)
	case 10:
		f.mulLazyTheta10(dst, a, b)
	case 13:
		f.mulLazyTheta13(dst, a, b)
	default:
		return false
	}
	return true
}

func (f *Field) squareLazySpecialized(dst []uint64, a Elem) bool {
	if !f.lazyMul {
		return false
	}
	switch f.Theta {
	case 6:
		f.squareLazyTheta6(dst, a)
	case 7:
		f.squareLazyTheta7(dst, a)
	case 10:
		f.squareLazyTheta10(dst, a)
	case 13:
		f.squareLazyTheta13(dst, a)
	default:
		return false
	}
	return true
}

// MulInto sets dst = a * b.
func (f *Field) MulInto(dst *Elem, a, b Elem) {
	f.ensureElem(dst)
	deg := f.Theta
	if f.mulLazySpecialized(dst.Limb, a, b) {
		return
	}
	if deg <= stackMulDeg {
		var tmp [2 * stackMulDeg]uint64
		f.mulIntoTmp(dst.Limb, tmp[:2*deg], a, b)
		return
	}
	tmp := make([]uint64, 2*deg)
	f.mulIntoTmp(dst.Limb, tmp, a, b)
}

// SquareInto sets dst = a^2. It is alias-safe and allocation-free for every
// maintained extension degree.
func (f *Field) SquareInto(dst *Elem, a Elem) {
	f.ensureElem(dst)
	deg := f.Theta
	if f.squareLazySpecialized(dst.Limb, a) {
		return
	}
	if deg <= stackMulDeg {
		var tmp [2 * stackMulDeg]uint64
		f.squareIntoTmp(dst.Limb, tmp[:2*deg], a)
		return
	}
	tmp := make([]uint64, 2*deg)
	f.squareIntoTmp(dst.Limb, tmp, a)
}

// SubMulInto subtracts a * b from acc.
func (f *Field) SubMulInto(acc *Elem, a, b Elem) {
	f.ensureElem(acc)
	deg := f.Theta
	if deg <= stackMulDeg {
		var prod [stackMulDeg]uint64
		if !f.mulLazySpecialized(prod[:deg], a, b) {
			var tmp [2 * stackMulDeg]uint64
			f.mulIntoTmp(prod[:deg], tmp[:2*deg], a, b)
		}
		for i := 0; i < deg; i++ {
			acc.Limb[i] = f.subReduced(f.reduce(acc.Limb[i]), prod[i])
		}
		return
	}
	tmp := make([]uint64, 2*deg)
	prod := make([]uint64, deg)
	f.mulIntoTmp(prod, tmp, a, b)
	for i := 0; i < deg; i++ {
		acc.Limb[i] = f.subReduced(f.reduce(acc.Limb[i]), prod[i])
	}
}

// Mul multiplies two K-elements using schoolbook arithmetic followed by modular reduction.
func (f *Field) Mul(a, b Elem) Elem {
	out := f.Zero()
	f.MulInto(&out, a, b)
	return out
}

// MulMatrix returns the theta×theta F_q-matrix representing multiplication by e.
func (f *Field) MulMatrix(e Elem) [][]uint64 {
	M := make([][]uint64, f.Theta)
	for i := 0; i < f.Theta; i++ {
		M[i] = make([]uint64, f.Theta)
	}
	for col := 0; col < f.Theta; col++ {
		basis := f.Zero()
		basis.Limb[col] = 1 % f.Q
		prod := f.Mul(e, basis)
		for row := 0; row < f.Theta; row++ {
			M[row][col] = prod.Limb[row] % f.Q
		}
	}
	return M
}

// RandomElement samples a uniform K-element by drawing theta uniform limbs over F_q.
func (f *Field) RandomElement(r io.Reader) (Elem, error) {
	if r == nil {
		r = rand.Reader
	}
	limb := make([]uint64, f.Theta)
	for i := 0; i < f.Theta; i++ {
		v, err := randUint64ModExact(r, f.Q)
		if err != nil {
			return Elem{}, fmt.Errorf("kfield: sample random element limb %d: %w", i, err)
		}
		limb[i] = v
	}
	return Elem{Limb: limb}, nil
}

// Normalize returns a copy of e with limbs reduced modulo q.
func (f *Field) Normalize(e Elem) Elem {
	out := f.Zero()
	copy(out.Limb, e.Limb)
	for i := range out.Limb {
		out.Limb[i] %= f.Q
	}
	return out
}

// IsZero reports whether all limbs of e are zero modulo q.
func (f *Field) IsZero(e Elem) bool {
	for _, limb := range e.Limb {
		if limb%f.Q != 0 {
			return false
		}
	}
	return true
}

// Pow returns base^{exp} in K using square-and-multiply. exp must be non-negative.
func (f *Field) Pow(base Elem, exp *big.Int) Elem {
	if exp == nil || exp.Sign() == 0 {
		return f.One()
	}
	result := f.One()
	cur := f.Normalize(base)
	for i := exp.BitLen() - 1; i >= 0; i-- {
		f.MulInto(&result, result, result)
		if exp.Bit(i) == 1 {
			f.MulInto(&result, result, cur)
		}
	}
	return result
}

// Inv returns the multiplicative inverse of a in K. It panics if a is zero.
func (f *Field) Inv(a Elem) Elem {
	if f.IsZero(a) {
		panic("kfield: inverse of zero element")
	}
	qBig := big.NewInt(int64(f.Q))
	thetaBig := big.NewInt(int64(f.Theta))
	exp := new(big.Int).Exp(qBig, thetaBig, nil)
	exp.Sub(exp, big.NewInt(2))
	return f.Pow(a, exp)
}

// EvalFPolyAtK evaluates an F_q-coefficient polynomial at a K-element using Horner's method.
func (f *Field) EvalFPolyAtK(coeff []uint64, e Elem) Elem {
	var out Elem
	f.EvalFPolyAtKInto(&out, coeff, e)
	return out
}

// EvalFPolyAtKInto evaluates an F_q-coefficient polynomial at a K-element
// using Horner's method and writes into dst. The accumulator is independent of
// dst until the final copy, making dst/e aliasing safe. Maintained theta values
// use stack storage and perform no heap allocation when dst is pre-sized.
func (f *Field) EvalFPolyAtKInto(dst *Elem, coeff []uint64, e Elem) {
	if dst == nil {
		panic("kfield: nil EvalFPolyAtKInto destination")
	}
	deg := f.Theta
	if deg <= stackMulDeg {
		var limbs [stackMulDeg]uint64
		acc := Elem{Limb: limbs[:deg]}
		for i := len(coeff) - 1; i >= 0; i-- {
			f.MulInto(&acc, acc, e)
			acc.Limb[0] = f.addReduced(f.reduce(acc.Limb[0]), f.reduce(coeff[i]))
			if i == 0 {
				break
			}
		}
		f.ensureElem(dst)
		copy(dst.Limb, acc.Limb)
		return
	}
	acc := Elem{Limb: make([]uint64, deg)}
	for i := len(coeff) - 1; i >= 0; i-- {
		f.MulInto(&acc, acc, e)
		acc.Limb[0] = f.addReduced(f.reduce(acc.Limb[0]), f.reduce(coeff[i]))
		if i == 0 {
			break
		}
	}
	f.ensureElem(dst)
	copy(dst.Limb, acc.Limb)
}

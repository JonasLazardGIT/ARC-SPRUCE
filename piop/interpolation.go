package piop

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func checkOmega(omega []uint64, q uint64) error {
	seen := make(map[uint64]struct{}, len(omega))
	for _, w := range omega {
		if _, ok := seen[w]; ok {
			return fmt.Errorf("omega has duplicate element %d", w)
		}
		seen[w] = struct{}{}
	}
	if len(omega) == 0 {
		return fmt.Errorf("|Ω| must be > 0")
	}
	if uint64(len(omega)) >= q {
		return fmt.Errorf("|Ω| (= %d) must be < q (= %d) so S0 is invertible", len(omega), q)
	}
	return nil
}

// lagrangeBasisNumerator returns Π_{j≠i} (X - x_j) as a coefficient slice.
func lagrangeBasisNumerator(xs []uint64, i int, q uint64) []uint64 {
	if i < 0 || i >= len(xs) {
		return []uint64{0}
	}
	num := []uint64{1}
	for j, xj := range xs {
		if j == i {
			continue
		}
		if xj >= q {
			xj %= q
		}
		oldLen := len(num)
		num = append(num, 0)
		for k := oldLen; k >= 1; k-- {
			num[k] = modSubReduced(num[k-1], modMulReduced(xj, num[k], q), q)
		}
		num[0] = modSubReduced(0, modMulReduced(xj, num[0], q), q)
	}
	return num
}

type interpolationPlan struct {
	q     uint64
	basis [][]uint64
}

func buildInterpolationPlan(xs []uint64, q uint64) (*interpolationPlan, error) {
	if err := checkOmega(xs, q); err != nil {
		return nil, err
	}
	n := len(xs)
	T := make([]uint64, n+1)
	T[0] = 1
	for idx := 0; idx < n; idx++ {
		x := xs[idx]
		if x >= q {
			x %= q
		}
		for k := idx + 1; k >= 1; k-- {
			T[k] = modSubReduced(T[k-1], modMulReduced(x, T[k], q), q)
		}
		T[0] = modSubReduced(0, modMulReduced(x, T[0], q), q)
	}
	basis := make([][]uint64, n)
	qi := make([]uint64, n)
	for i := 0; i < n; i++ {
		xi := xs[i]
		if xi >= q {
			xi %= q
		}
		qi[n-1] = T[n]
		for k := n - 2; k >= 0; k-- {
			qi[k] = modAddReduced(T[k+1], modMulReduced(xi, qi[k+1], q), q)
		}
		denom := uint64(1)
		for j, xj := range xs {
			if j == i {
				continue
			}
			if xj >= q {
				xj %= q
			}
			denom = modMulReduced(denom, modSubReduced(xi, xj, q), q)
		}
		scale := modInv(denom, q)
		row := make([]uint64, n)
		for k := 0; k < n; k++ {
			if qi[k] == 0 {
				continue
			}
			row[k] = modMulReduced(qi[k], scale, q)
		}
		basis[i] = trimPoly(row, q)
	}
	return &interpolationPlan{q: q, basis: basis}, nil
}

// interpolateInto applies the immutable Lagrange basis to one value vector.
// Callers that interpolate many rows over the same points pay the quadratic
// basis construction once. dst may be longer than the point set; its full
// contents are cleared so it can be safely reused as a polynomial buffer.
func (p *interpolationPlan) interpolateInto(dst, values []uint64) {
	if p == nil {
		panic("interpolationPlan: nil plan")
	}
	if len(values) != len(p.basis) {
		panic("interpolationPlan: value length mismatch")
	}
	if len(dst) < len(p.basis) {
		panic("interpolationPlan: destination too short")
	}
	clear(dst)
	q := p.q
	for i, v := range values {
		if v >= q {
			v %= q
		}
		if v == 0 {
			continue
		}
		for degree, coefficient := range p.basis[i] {
			if coefficient == 0 {
				continue
			}
			dst[degree] = modAddReduced(dst[degree], modMulReduced(coefficient, v, q), q)
		}
	}
}

func (p *interpolationPlan) interpolate(values []uint64) []uint64 {
	if p == nil {
		panic("interpolationPlan: nil plan")
	}
	out := make([]uint64, len(p.basis))
	p.interpolateInto(out, values)
	return trimPoly(out, p.q)
}

// interpolate returns the coefficients of the unique poly of degree <len(xs)
// that satisfies P(xs[k]) = ys[k].  xs must be distinct.
func interpolate(xs, ys []uint64, q uint64) []uint64 {
	n := len(xs)
	if n == 0 {
		return []uint64{0}
	}
	// T(X) = prod_j (X - xs[j]).
	T := make([]uint64, n+1)
	T[0] = 1
	for idx := 0; idx < n; idx++ {
		x := xs[idx]
		if x >= q {
			x %= q
		}
		for k := idx + 1; k >= 1; k-- {
			T[k] = modSubReduced(T[k-1], modMulReduced(x, T[k], q), q)
		}
		T[0] = modSubReduced(0, modMulReduced(x, T[0], q), q)
	}

	res := make([]uint64, n)
	qi := make([]uint64, n)
	for i := 0; i < n; i++ {
		// qi = T / (X - xs[i]) via synthetic division.
		xi := xs[i]
		if xi >= q {
			xi %= q
		}
		qi[n-1] = T[n]
		for k := n - 2; k >= 0; k-- {
			qi[k] = modAddReduced(T[k+1], modMulReduced(xi, qi[k+1], q), q)
		}

		// denom = Π_{j≠i} (xs[i]-xs[j]).
		denom := uint64(1)
		for j, xj := range xs {
			if j == i {
				continue
			}
			if xj >= q {
				xj %= q
			}
			denom = modMulReduced(denom, modSubReduced(xi, xj, q), q)
		}
		yi := ys[i]
		if yi >= q {
			yi %= q
		}
		scale := modMulReduced(yi, modInv(denom, q), q)
		if scale == 0 {
			continue
		}
		for k := 0; k < n; k++ {
			if qi[k] == 0 {
				continue
			}
			res[k] = modAddReduced(res[k], modMulReduced(qi[k], scale, q), q)
		}
	}
	return trimPoly(res, q)
}

type omegaInterpolationPlan interpolationPlan

func newOmegaInterpolationPlan(omega []uint64, q uint64) (*omegaInterpolationPlan, error) {
	plan, err := semanticInterpolationPlanCached(omega, q)
	if err != nil {
		return nil, err
	}
	return (*omegaInterpolationPlan)(plan), nil
}

func (p *omegaInterpolationPlan) interpolateInto(dst, values []uint64) {
	if p == nil {
		panic("omegaInterpolationPlan: nil plan")
	}
	(*interpolationPlan)(p).interpolateInto(dst, values)
}

func (p *omegaInterpolationPlan) coeffPolyFromHead(ringQ *ring.Ring, head []uint64) *ring.Poly {
	out := ringQ.NewPoly()
	p.interpolateInto(out.Coeffs[0], head)
	return out
}

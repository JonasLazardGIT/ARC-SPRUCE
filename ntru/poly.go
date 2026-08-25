package ntru

import (
	"math/big"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type intPoly struct {
	Coeffs []*big.Int
}

// ModQPoly is a coefficient-domain polynomial with coefficients modulo Q.
type ModQPoly struct {
	Coeffs []*big.Int
	Q      *big.Int
}

func newIntPoly(N int) intPoly {
	coeffs := make([]*big.Int, N)
	for i := range coeffs {
		coeffs[i] = new(big.Int)
	}
	return intPoly{Coeffs: coeffs}
}

func newModQPoly(N int, Q *big.Int) ModQPoly {
	coeffs := make([]*big.Int, N)
	for i := range coeffs {
		coeffs[i] = new(big.Int)
	}
	return ModQPoly{Coeffs: coeffs, Q: new(big.Int).Set(Q)}
}

// Add returns p+q coefficient-wise modulo Q.
func (p ModQPoly) Add(q ModQPoly) ModQPoly {
	r := newModQPoly(len(p.Coeffs), p.Q)
	for i := range p.Coeffs {
		r.Coeffs[i].Add(p.Coeffs[i], q.Coeffs[i])
		r.Coeffs[i].Mod(r.Coeffs[i], p.Q)
	}
	return r
}

// Sub returns p-q coefficient-wise modulo Q.
func (p ModQPoly) Sub(q ModQPoly) ModQPoly {
	r := newModQPoly(len(p.Coeffs), p.Q)
	for i := range p.Coeffs {
		r.Coeffs[i].Sub(p.Coeffs[i], q.Coeffs[i])
		r.Coeffs[i].Mod(r.Coeffs[i], p.Q)
	}
	return r
}

func toRingPoly(p ModQPoly, target *ring.Ring) *ring.Poly {
	out := target.NewPoly()
	modulus := new(big.Int).SetUint64(target.Modulus[0])
	for i, coefficient := range p.Coeffs {
		out.Coeffs[0][i] = new(big.Int).Mod(coefficient, modulus).Uint64()
	}
	return out
}

func fromRingPoly(poly *ring.Poly, params Params) ModQPoly {
	coeffs := make([]*big.Int, params.N)
	for i, coefficient := range poly.Coeffs[0] {
		coeffs[i] = new(big.Int).SetUint64(coefficient)
	}
	return ModQPoly{Coeffs: coeffs, Q: new(big.Int).Set(params.Q)}
}

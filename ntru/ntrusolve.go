package ntru

import (
	"errors"
	"math/big"
)

type solveOpts struct {
	Prec     uint
	Reduce   bool
	MaxIters int
}

// solveNTRU computes integer F,G such that f*G - g*F = q in Z[x]/(x^N+1).
// Inputs f and g are centered int64 slices of length N.
func solveNTRU(f, g []int64, par Params, opts solveOpts) (F, G []int64, err error) {
	if len(f) != par.N || len(g) != par.N {
		return nil, nil, errors.New("dimension mismatch")
	}
	// C-style tower + Babai path
	F, G, err = ntruCSolveTowerBabai(f, g, par, opts)
	if err != nil {
		return nil, nil, err
	}
	return F, G, nil
}

// Int64ToModQPoly converts []int64 to ModQPoly modulo Q.
func Int64ToModQPoly(coeffs []int64, par Params) ModQPoly {
	p := newModQPoly(par.N, par.Q)
	for i := 0; i < par.N; i++ {
		if coeffs[i] < 0 {
			p.Coeffs[i].Add(p.Coeffs[i], par.Q)
		}
		p.Coeffs[i].Add(p.Coeffs[i], big.NewInt(coeffs[i]))
		p.Coeffs[i].Mod(p.Coeffs[i], par.Q)
	}
	return p
}

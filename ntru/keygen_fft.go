package ntru

import (
	"errors"
	"io"
	"math"
)

// keygenFFT is the shipped key generation path.
func keygenFFT(par Params, opts keygenOptions) (f, g, F, G []int64, err error) {
	if opts.Prec == 0 {
		opts.Prec = 128
	}
	if opts.MaxTrials <= 0 {
		opts.MaxTrials = 10000
	}
	if opts.Alpha <= 0 {
		opts.Alpha = 1.20
	}
	if opts.Alpha < 1.0 {
		return nil, nil, nil, nil, fmtError("keygenFFT: alpha must be ≥ 1")
	}
	if par.N <= 0 || (par.N&(par.N-1)) != 0 {
		return nil, nil, nil, nil, fmtError("keygenFFT: N must be a power of two")
	}

	epar := embedParams{Prec: opts.Prec}
	solve := solveOpts{Prec: opts.Prec, Reduce: true}

	for trial := 0; trial < opts.MaxTrials; trial++ {
		fi, gi, err := sampleAnnulusCandidate(par, opts, epar)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		S, _, _, err := slotSumsSquared(fi, gi, par, epar)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		half := par.N / 2
		if !alphaWindowOK(S[:half], par.Q.Uint64(), opts.Alpha) {
			continue
		}

		if !isUnitModQ(Int64ToModQPoly(fi, par), par) {
			continue
		}

		F, G, err = solveNTRU(fi, gi, par, solve)
		if err != nil {
			continue
		}
		if !CheckNTRUIdentity(fi, gi, F, G, par) {
			continue
		}
		return fi, gi, F, G, nil
	}
	return nil, nil, nil, nil, fmtError("keygenFFT: no key within MaxTrials and alpha window")
}

func sampleAnnulusCandidate(par Params, opts keygenOptions, epar embedParams) (fInt, gInt []int64, err error) {
	var fEval, gEval evalVec
	if opts.Entropy == nil {
		fEval, gEval, err = keygenRadialFG(par, opts.Alpha)
	} else {
		fEval, gEval, err = keygenRadialFGWithReader(par, opts.Alpha, opts.Entropy)
	}
	if err != nil {
		return nil, nil, err
	}
	fFloat, err := evaluationToFloatCoefficients(fEval, par, epar)
	if err != nil {
		return nil, nil, err
	}
	gFloat, err := evaluationToFloatCoefficients(gEval, par, epar)
	if err != nil {
		return nil, nil, err
	}
	fInt, err = decodeOdd(fFloat)
	if err != nil {
		return nil, nil, err
	}
	gInt, err = decodeOdd(gFloat)
	if err != nil {
		return nil, nil, err
	}
	return fInt, gInt, nil
}

func keygenRadialFG(par Params, alpha float64) (fEval, gEval evalVec, err error) {
	return keygenRadialFGWithReader(par, alpha, nil)
}

// keygenRadialFGWithReader is keygenRadialFG with an explicit entropy
// source. A nil reader selects crypto/rand.Reader. It is intended for
// deterministic tests and callers that provide an audited system RNG.
func keygenRadialFGWithReader(par Params, alpha float64, entropy io.Reader) (fEval, gEval evalVec, err error) {
	if par.N%2 != 0 || par.N <= 0 {
		return evalVec{}, evalVec{}, errors.New("KeygenRadialFG: N must be positive even")
	}
	if alpha < 1.0 {
		return evalVec{}, evalVec{}, errors.New("KeygenRadialFG: alpha must be ≥ 1")
	}

	N := par.N
	half := N / 2
	q := float64(par.Q.Uint64())
	rad := math.Sqrt(q) * 0.5 * (alpha + 1.0/alpha)

	// r has 3*N/2 independently sampled uniform values in [0,1).
	r, err := entropyFloat64s(entropy, 3*half)
	if err != nil {
		return evalVec{}, evalVec{}, err
	}

	f := make([]complex128, N)
	g := make([]complex128, N)

	for i := 0; i < half; i++ {
		af := rad * math.Cos((math.Pi/2.0)*r[i])
		ag := rad * math.Sin((math.Pi/2.0)*r[i])

		thetaF := 2.0 * math.Pi * r[i+half]
		thetaG := 2.0 * math.Pi * r[i+2*half]

		fRe := af * math.Cos(thetaF)
		fIm := af * math.Sin(thetaF)
		gRe := ag * math.Cos(thetaG)
		gIm := ag * math.Sin(thetaG)

		zf := complex(fRe, fIm)
		zg := complex(gRe, gIm)
		f[i] = zf
		g[i] = zg
		j := N - 1 - i
		f[j] = complex(fRe, -fIm)
		g[j] = complex(gRe, -gIm)
	}

	return evalVec{V: f}, evalVec{V: g}, nil
}

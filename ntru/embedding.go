package ntru

import (
	"errors"
	"math"
	"math/big"

	ps "arc-spruce.invalid/artifact/ntru/internal/preimage"
)

// embedParams controls precision and optional symmetry enforcement for the embedding.
type embedParams struct {
	Prec uint
	Real bool
}

// evalVec holds evaluation-domain values.
type evalVec struct {
	V []complex128
}

func ensurePrec(e embedParams) uint {
	if e.Prec == 0 {
		return 128
	}
	return e.Prec
}

// psiTwiddlesBig precomputes psi^j and psi^{-j} for j=0..N-1 with psi = exp(-i*pi/N).
func psiTwiddlesBig(N int, prec uint) (psiPow, psiInvPow []*ps.BigComplex) {
	theta := -math.Pi / float64(N)
	c := math.Cos(theta)
	s := math.Sin(theta)
	psi := ps.NewBigComplexFromFloat(
		new(big.Float).SetPrec(prec).SetFloat64(c),
		new(big.Float).SetPrec(prec).SetFloat64(s),
	)
	psiInv := ps.NewBigComplexFromFloat(
		new(big.Float).SetPrec(prec).SetFloat64(c),
		new(big.Float).SetPrec(prec).Neg(new(big.Float).SetPrec(prec).SetFloat64(s)),
	)
	psiPow = make([]*ps.BigComplex, N)
	psiInvPow = make([]*ps.BigComplex, N)
	one := ps.NewBigComplexFromFloat(new(big.Float).SetPrec(prec).SetFloat64(1), new(big.Float).SetPrec(prec).SetFloat64(0))
	psiPow[0] = one.Copy()
	psiInvPow[0] = one.Copy()
	for j := 1; j < N; j++ {
		psiPow[j] = psiPow[j-1].Mul(psi)
		psiInvPow[j] = psiInvPow[j-1].Mul(psiInv)
	}
	return
}

// coefficientsToEvaluation twists coefficients by psi^j and applies a length-N FFT.
func coefficientsToEvaluation(e *ps.CyclotomicFieldElem, prec uint) *ps.CyclotomicFieldElem {
	if e.Domain != ps.Coeff {
		panic("coefficientsToEvaluation: need Coeff domain")
	}
	N := e.N
	psiPow, _ := psiTwiddlesBig(N, prec)
	tmp := make([]*ps.BigComplex, N)
	for j := 0; j < N; j++ {
		tmp[j] = e.Coeffs[j].Mul(psiPow[j])
	}
	vals := ps.FFTAnyBig(tmp, prec)
	out := ps.NewFieldElemBig(N, prec)
	out.Domain = ps.Eval
	for i := 0; i < N; i++ {
		out.Coeffs[i] = vals[i].Copy()
	}
	return out
}

// evaluationToCoefficients applies an inverse FFT and detwists by psi^{-j}.
func evaluationToCoefficients(e *ps.CyclotomicFieldElem, prec uint) *ps.CyclotomicFieldElem {
	if e.Domain != ps.Eval {
		panic("evaluationToCoefficients: need Eval domain")
	}
	N := e.N
	_, psiInvPow := psiTwiddlesBig(N, prec)
	vals := make([]*ps.BigComplex, N)
	for i := 0; i < N; i++ {
		vals[i] = e.Coeffs[i].Copy()
	}
	coeffTw := ps.IFFTAnyBig(vals, prec)
	out := ps.NewFieldElemBig(N, prec)
	out.Domain = ps.Coeff
	for j := 0; j < N; j++ {
		out.Coeffs[j] = coeffTw[j].Mul(psiInvPow[j])
	}
	return out
}

// evaluateCoefficients maps integer coefficients to their twisted cFFT evaluations.
func evaluateCoefficients(coeffs []int64, par Params, epar embedParams) (evalVec, error) {
	if len(coeffs) != par.N {
		return evalVec{}, errors.New("dimension mismatch")
	}
	prec := ensurePrec(epar)
	cf := ps.NewFieldElemBig(par.N, prec)
	cf.Domain = ps.Coeff
	for i, c := range coeffs {
		cf.Coeffs[i].Real.SetInt64(c)
		cf.Coeffs[i].Imag.SetInt64(0)
	}
	ev := coefficientsToEvaluation(cf, prec)
	out := make([]complex128, par.N)
	for i := 0; i < par.N; i++ {
		re, _ := ev.Coeffs[i].Real.Float64()
		im, _ := ev.Coeffs[i].Imag.Float64()
		out[i] = complex(re, im)
	}
	return evalVec{V: out}, nil
}

func evaluationToFloatCoefficients(ev evalVec, par Params, epar embedParams) ([]float64, error) {
	if len(ev.V) != par.N {
		return nil, errors.New("dimension mismatch")
	}
	prec := ensurePrec(epar)
	ef := ps.NewFieldElemBig(par.N, prec)
	ef.Domain = ps.Eval
	for i, z := range ev.V {
		ef.Coeffs[i].Real.SetFloat64(real(z))
		ef.Coeffs[i].Imag.SetFloat64(imag(z))
	}
	cf := evaluationToCoefficients(ef, prec)
	out := make([]float64, par.N)
	for i := 0; i < par.N; i++ {
		out[i], _ = cf.Coeffs[i].Real.Float64()
	}
	return out, nil
}
func slotSumsSquared(f, g []int64, par Params, epar embedParams) (S []float64, Smin, Smax float64, err error) {
	if len(f) != par.N || len(g) != par.N {
		return nil, 0, 0, errors.New("dimension mismatch")
	}
	fev, err := evaluateCoefficients(f, par, epar)
	if err != nil {
		return nil, 0, 0, err
	}
	gev, err := evaluateCoefficients(g, par, epar)
	if err != nil {
		return nil, 0, 0, err
	}
	S = make([]float64, par.N)
	for i := 0; i < par.N; i++ {
		fr, fi := real(fev.V[i]), imag(fev.V[i])
		gr, gi := real(gev.V[i]), imag(gev.V[i])
		val := fr*fr + fi*fi + gr*gr + gi*gi
		S[i] = val
		if i == 0 || val < Smin {
			Smin = val
		}
		if i == 0 || val > Smax {
			Smax = val
		}
	}
	return S, Smin, Smax, nil
}

func alphaWindowOK(S []float64, q uint64, alpha float64) bool {
	up := alpha * alpha * float64(q)
	low := float64(q) / (alpha * alpha)
	for _, s := range S {
		if s < low || s > up {
			return false
		}
	}
	return true
}

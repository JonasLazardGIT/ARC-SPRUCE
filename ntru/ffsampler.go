package ntru

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/cmplx"

	ps "arc-spruce.invalid/artifact/ntru/internal/preimage"
)

// sampler implements the ff-style lattice sampler for the NTRU trapdoor.
// Its tuning surface is private; production callers use the fixed credential
// policy exposed by SampleCredentialPreimage.
type sampler struct {
	Par  Params
	EPar embedParams

	f, g, F, G []int64 // trapdoor polynomials (coeff domain)

	lastS2 []int64 // centered residual from the latest fixed-policy sample

	// Eval-domain trapdoor views.
	fev, gev evalVec
	Fev, Gev evalVec

	// Gram matrix entries in Eval domain.
	a, d *ps.CyclotomicFieldElem
	b    *ps.CyclotomicFieldElem

	// Per-slot Schur complement.
	lam2 []float64

	// Eval-domain basis components and GSO/Beta caches.
	b10, b11       *ps.CyclotomicFieldElem // b1 = (g,-f)
	b20, b21       *ps.CyclotomicFieldElem // b2 = (G,-F)
	gb20, gb21     *ps.CyclotomicFieldElem // ~b2 components
	beta10, beta11 *ps.CyclotomicFieldElem // betahat_1 components
	beta20, beta21 *ps.CyclotomicFieldElem // betahat_2 components

	// Per-slot norms of ~b1 and ~b2.
	norm1 []float64
	norm2 []float64

	// Per-slot sigmas for the C-style sampler.
	sigma1 []float64
	sigma2 []float64
	opts   samplerOptions

	Prec uint

	entropy io.Reader
}

func (S *sampler) lastS2Copy() []int64 {
	if len(S.lastS2) == 0 {
		return nil
	}
	return append([]int64(nil), S.lastS2...)
}

func newSamplerWithReader(f, g, F, G []int64, par Params, prec uint, entropy io.Reader) (*sampler, error) {
	if len(f) != par.N || len(g) != par.N || len(F) != par.N || len(G) != par.N {
		return nil, errors.New("dimension mismatch")
	}
	if prec < 256 {
		prec = 256
	}
	s := &sampler{
		Par:     par,
		EPar:    embedParams{Prec: prec},
		f:       append([]int64(nil), f...),
		g:       append([]int64(nil), g...),
		F:       append([]int64(nil), F...),
		G:       append([]int64(nil), G...),
		Prec:    prec,
		entropy: defaultEntropyReader(entropy),
	}
	s.opts.Entropy = entropy
	s.opts.Prec = prec
	if s.opts.SigmaScale == 0 {
		s.opts.SigmaScale = 1.0
	}
	if s.opts.RSquare <= 0 {
		s.opts.RSquare = referenceRSquare()
	}
	if err := s.precomputeEval(); err != nil {
		return nil, err
	}
	return s, nil
}

// reduceTrapdoor applies repeated Babai reductions to (F,G).
func (S *sampler) reduceTrapdoor(maxIters int) error {
	if maxIters <= 0 {
		return nil
	}
	F := append([]int64(nil), S.F...)
	G := append([]int64(nil), S.G...)
	for i := 0; i < maxIters; i++ {
		F2, G2, dec, err := reduceOnce(F, G, S.f, S.g, S.Par, S.Prec)
		if err != nil {
			return err
		}
		F, G = F2, G2
		if !dec {
			break
		}
	}
	S.F, S.G = F, G
	return S.precomputeEval()
}

// precomputeEval caches evaluation-domain views of f,g,F,G.
func (S *sampler) precomputeEval() error {
	var err error
	if S.fev, err = evaluateCoefficients(S.f, S.Par, S.EPar); err != nil {
		return err
	}
	if S.gev, err = evaluateCoefficients(S.g, S.Par, S.EPar); err != nil {
		return err
	}
	if S.Fev, err = evaluateCoefficients(S.F, S.Par, S.EPar); err != nil {
		return err
	}
	if S.Gev, err = evaluateCoefficients(S.G, S.Par, S.EPar); err != nil {
		return err
	}
	return nil
}

// buildGram precomputes the Gram matrix entries in Eval domain.
func (S *sampler) buildGram() error {
	par := S.Par
	N := par.N
	prec := S.Prec

	fev, gev, Fev, Gev := S.fev, S.gev, S.Fev, S.Gev

	fB := ps.NewFieldElemBig(N, prec)
	gB := ps.NewFieldElemBig(N, prec)
	FB := ps.NewFieldElemBig(N, prec)
	GB := ps.NewFieldElemBig(N, prec)
	fB.Domain, gB.Domain, FB.Domain, GB.Domain = ps.Eval, ps.Eval, ps.Eval, ps.Eval

	for i := 0; i < N; i++ {
		fB.Coeffs[i].Real.SetFloat64(real(fev.V[i]))
		fB.Coeffs[i].Imag.SetFloat64(imag(fev.V[i]))
		gB.Coeffs[i].Real.SetFloat64(real(gev.V[i]))
		gB.Coeffs[i].Imag.SetFloat64(imag(gev.V[i]))
		FB.Coeffs[i].Real.SetFloat64(real(Fev.V[i]))
		FB.Coeffs[i].Imag.SetFloat64(imag(Fev.V[i]))
		GB.Coeffs[i].Real.SetFloat64(real(Gev.V[i]))
		GB.Coeffs[i].Imag.SetFloat64(imag(Gev.V[i]))
	}

	gConj := gB.Conj()
	fConj := fB.Conj()
	GConj := GB.Conj()
	FConj := FB.Conj()

	gg := ps.FieldMulBig(gB, gConj)
	ff := ps.FieldMulBig(fB, fConj)
	GG := ps.FieldMulBig(GB, GConj)
	FF := ps.FieldMulBig(FB, FConj)
	S.d = ps.FieldAddBig(gg, ff)
	S.d.Domain = ps.Eval
	S.a = ps.FieldAddBig(GG, FF)
	S.a.Domain = ps.Eval
	gGc := ps.FieldMulBig(gB, GConj)
	fFc := ps.FieldMulBig(fB, FConj)
	S.b = ps.FieldAddBig(gGc, fFc)
	S.b.Domain = ps.Eval

	S.lam2 = make([]float64, N)
	const tol = 1e-7
	for i := 0; i < N; i++ {
		aiBF := S.a.Coeffs[i].Real // a = ||(G,-F)||^2 = ||G||^2 + ||F||^2
		diBF := S.d.Coeffs[i].Real // d = ||(g,-f)||^2 = ||g||^2 + ||f||^2
		brBF := S.b.Coeffs[i].Real // b (real)
		biBF := S.b.Coeffs[i].Imag // b (imag)
		if aiBF.Sign() <= 0 || diBF.Sign() <= 0 {
			return fmt.Errorf("non-positive Gram diag at slot %d", i)
		}
		br2 := new(big.Float).Mul(brBF, brBF)
		bi2 := new(big.Float).Mul(biBF, biBF)
		num := new(big.Float).Add(br2, bi2)
		quot := new(big.Float).Quo(num, diBF)
		lam2BF := new(big.Float).Sub(aiBF, quot)
		lam2Abs := new(big.Float).Abs(lam2BF)
		aiAbs := new(big.Float).Abs(aiBF)
		scale := new(big.Float).SetFloat64(1)
		if aiAbs.Cmp(scale) > 0 {
			scale = aiAbs
		}
		scale.Mul(scale, big.NewFloat(tol))
		if lam2BF.Sign() < 0 {
			if lam2Abs.Cmp(scale) > 0 {
				lam2, _ := lam2BF.Float64()
				return fmt.Errorf("non-positive lam2 at slot %d (%.3e)", i, lam2)
			}
			lam2BF = lam2Abs
		}
		detBF := new(big.Float).Mul(diBF, lam2BF) // det = d * lam2 (consistent ordering)
		detAbs := new(big.Float).Abs(detBF)
		diAbs := new(big.Float).Abs(diBF)
		detScale := new(big.Float).Mul(aiAbs, diAbs)
		detScale.Mul(detScale, big.NewFloat(tol))
		if detBF.Sign() < 0 && detAbs.Cmp(detScale) > 0 {
			det, _ := detBF.Float64()
			return fmt.Errorf("non-positive det at slot %d (%.3e)", i, det)
		}
		ai, _ := aiBF.Float64()
		di, _ := diBF.Float64()
		br, _ := brBF.Float64()
		bi, _ := biBF.Float64()
		lam2f, _ := lam2BF.Float64()
		if lam2f < 0 {
			lam2f = math.Abs(lam2f)
		}
		S.lam2[i] = lam2f
		gi, Gi := S.gev.V[i], S.Gev.V[i]
		fi, Fi := S.fev.V[i], S.Fev.V[i]
		wantA := cmplx.Abs(Gi)*cmplx.Abs(Gi) + cmplx.Abs(Fi)*cmplx.Abs(Fi)
		wantD := cmplx.Abs(gi)*cmplx.Abs(gi) + cmplx.Abs(fi)*cmplx.Abs(fi)
		wantB := gi*cmplx.Conj(Gi) + fi*cmplx.Conj(Fi)
		if math.Abs(ai-wantA) > tol*math.Max(1, math.Abs(wantA)) ||
			math.Abs(di-wantD) > tol*math.Max(1, math.Abs(wantD)) ||
			math.Abs(br-real(wantB)) > tol*math.Max(1, math.Abs(real(wantB))) ||
			math.Abs(bi-imag(wantB)) > tol*math.Max(1, math.Abs(imag(wantB))) {
			return fmt.Errorf("gram mismatch at slot %d", i)
		}
	}

	S.b10 = fB.Copy()
	S.b11 = gB.Copy()
	S.b20 = FB.Copy()
	S.b21 = GB.Copy()
	S.b10.Domain, S.b11.Domain, S.b20.Domain, S.b21.Domain = ps.Eval, ps.Eval, ps.Eval, ps.Eval

	ip12 := ps.FieldAddBig(ps.FieldMulBig(S.b10.Conj(), S.b20), ps.FieldMulBig(S.b11.Conj(), S.b21))
	ip12.Domain = ps.Eval
	ip11 := ps.FieldAddBig(ps.FieldMulBig(S.b10, S.b10.Conj()), ps.FieldMulBig(S.b11, S.b11.Conj()))
	ip11.Domain = ps.Eval
	mu := ps.NewFieldElemBig(N, prec)
	mu.Domain = ps.Eval
	for i := 0; i < N; i++ {
		den := new(big.Float).Copy(ip11.Coeffs[i].Real) // real per slot
		mu.Coeffs[i].Real.Quo(ip12.Coeffs[i].Real, den)
		mu.Coeffs[i].Imag.Quo(ip12.Coeffs[i].Imag, den)
	}
	muB10 := ps.FieldMulBig(mu, S.b10)
	muB11 := ps.FieldMulBig(mu, S.b11)
	S.gb20 = ps.FieldSubBig(S.b20, muB10)
	S.gb21 = ps.FieldSubBig(S.b21, muB11)
	S.gb20.Domain, S.gb21.Domain = ps.Eval, ps.Eval

	n1 := ps.FieldAddBig(ps.FieldMulBig(S.b10, S.b10.Conj()), ps.FieldMulBig(S.b11, S.b11.Conj()))
	n1.Domain = ps.Eval
	n2 := ps.FieldAddBig(ps.FieldMulBig(S.gb20, S.gb20.Conj()), ps.FieldMulBig(S.gb21, S.gb21.Conj()))
	n2.Domain = ps.Eval
	S.norm1 = make([]float64, N)
	S.norm2 = make([]float64, N)
	for i := 0; i < N; i++ {
		S.norm1[i], _ = n1.Coeffs[i].Real.Float64()
		S.norm2[i], _ = n2.Coeffs[i].Real.Float64()
		if S.norm1[i] < 0 {
			S.norm1[i] = math.Abs(S.norm1[i])
		}
		if S.norm2[i] < 0 {
			S.norm2[i] = math.Abs(S.norm2[i])
		}
	}

	S.beta10 = ps.NewFieldElemBig(N, prec)
	S.beta11 = ps.NewFieldElemBig(N, prec)
	S.beta20 = ps.NewFieldElemBig(N, prec)
	S.beta21 = ps.NewFieldElemBig(N, prec)
	b10Conj := S.b10.Conj()
	b11Conj := S.b11.Conj()
	gb20Conj := S.gb20.Conj()
	gb21Conj := S.gb21.Conj()
	for i := 0; i < N; i++ {
		den1 := new(big.Float).SetFloat64(S.norm1[i])
		den2 := new(big.Float).SetFloat64(S.norm2[i])
		S.beta10.Coeffs[i].Real.Quo(b10Conj.Coeffs[i].Real, den1)
		S.beta10.Coeffs[i].Imag.Quo(b10Conj.Coeffs[i].Imag, den1)
		S.beta11.Coeffs[i].Real.Quo(b11Conj.Coeffs[i].Real, den1)
		S.beta11.Coeffs[i].Imag.Quo(b11Conj.Coeffs[i].Imag, den1)
		S.beta20.Coeffs[i].Real.Quo(gb20Conj.Coeffs[i].Real, den2)
		S.beta20.Coeffs[i].Imag.Quo(gb20Conj.Coeffs[i].Imag, den2)
		S.beta21.Coeffs[i].Real.Quo(gb21Conj.Coeffs[i].Real, den2)
		S.beta21.Coeffs[i].Imag.Quo(gb21Conj.Coeffs[i].Imag, den2)
	}
	S.beta10.Domain, S.beta11.Domain, S.beta20.Domain, S.beta21.Domain = ps.Eval, ps.Eval, ps.Eval, ps.Eval
	return nil
}

// sampleEvalGaussian builds an Eval-domain element with per-slot complex Gaussian N(0, σ_i^2).
func (S *sampler) sampleEvalGaussian(sigmas []float64) (*ps.CyclotomicFieldElem, error) {
	return S.sampleEvalGaussianC(sigmas)
}

// sampleEvalGaussianC draws per-slot complex Gaussians with Box-Muller.
func (S *sampler) sampleEvalGaussianC(sigmas []float64) (*ps.CyclotomicFieldElem, error) {
	n := S.Par.N
	if len(sigmas) != n {
		return nil, fmt.Errorf("sampleEvalGaussianC: sigma length=%d want %d", len(sigmas), n)
	}
	y := ps.NewFieldElemBig(n, S.Prec)
	y.Domain = ps.Eval
	for i := 0; i < n; i++ {
		s := sigmas[i]
		re, im, err := entropyNormalPair(S.entropy)
		if err != nil {
			return nil, fmt.Errorf("sample eval Gaussian coefficient %d: %w", i, err)
		}
		y.Coeffs[i].Real.SetFloat64(re * s)
		y.Coeffs[i].Imag.SetFloat64(im * s)
	}
	return y, nil
}

// computeSigmasFromNorms computes σ1, σ2 from provided per-slot norms using big.Float math:
//
//	SIGMA_SQUARE = RSquare * Alpha^2 * Q
//	sigma_k[i] = sqrt(SIGMA_SQUARE / norm_k[i] - RSquare) for i < N/2; 0 otherwise.
func computeSigmasFromNorms(norm1, norm2 []float64, par Params, opts samplerOptions, prec uint) (sigma1, sigma2 []float64, err error) {
	if len(norm1) == 0 || len(norm2) == 0 || len(norm1) != len(norm2) {
		return nil, nil, errors.New("computeSigmasFromNorms: invalid norms")
	}
	if opts.RSquare <= 0 || opts.Alpha <= 0 {
		return nil, nil, fmt.Errorf("computeSigmas: Alpha and RSquare must be > 0")
	}
	n := len(norm1)
	sigma1 = make([]float64, n)
	sigma2 = make([]float64, n)
	// big.Float computation of SIGMA_SQUARE
	qBF := new(big.Float).SetPrec(prec).SetInt(par.Q)
	alphaBF := new(big.Float).SetPrec(prec).SetFloat64(opts.Alpha)
	r2BF := new(big.Float).SetPrec(prec).SetFloat64(opts.RSquare)
	sigmaSqBF := new(big.Float).Mul(r2BF, new(big.Float).Mul(alphaBF, alphaBF))
	sigmaSqBF.Mul(sigmaSqBF, qBF)
	for i := 0; i < n; i++ {
		if i < n/2 {
			// v = sigma^2 / norm − R^2
			firstVariance := new(big.Float).Quo(new(big.Float).Copy(sigmaSqBF), new(big.Float).SetFloat64(norm1[i]))
			firstVariance.Sub(firstVariance, r2BF)
			secondVariance := new(big.Float).Quo(new(big.Float).Copy(sigmaSqBF), new(big.Float).SetFloat64(norm2[i]))
			secondVariance.Sub(secondVariance, r2BF)
			firstFloat, _ := firstVariance.Float64()
			if firstFloat < 0 {
				firstFloat = 0
			}
			secondFloat, _ := secondVariance.Float64()
			if secondFloat < 0 {
				secondFloat = 0
			}
			sigma1[i] = math.Sqrt(firstFloat)
			sigma2[i] = math.Sqrt(secondFloat)
		} else {
			sigma1[i] = 0
			sigma2[i] = 0
		}
	}
	return sigma1, sigma2, nil
}

// computeSigmas computes σ1, σ2 exactly as in antrag/keygen.c compute_sigma using big.Float
// and stores them in S.sigma1, S.sigma2. Requires buildGram() to populate norm1/norm2.
func (S *sampler) computeSigmas() (sigma1, sigma2 []float64, err error) {
	if len(S.norm1) == 0 || len(S.norm2) == 0 {
		return nil, nil, errors.New("computeSigmas: norms not initialized (call buildGram)")
	}
	s1, s2, err := computeSigmasFromNorms(S.norm1, S.norm2, S.Par, S.opts, S.Prec)
	if err != nil {
		return nil, nil, err
	}
	S.sigma1, S.sigma2 = s1, s2
	return s1, s2, nil
}

// sampleCoefficientGaussian enforces the C sampler contract (real coeff means, stddev parameter).
func sampleCoefficientGaussian(xCoeff *ps.CyclotomicFieldElem, R float64, entropy io.Reader) ([]int64, error) {
	if xCoeff.Domain != ps.Coeff {
		return nil, errUnsupportedCenterDomain
	}
	for i := 0; i < xCoeff.N; i++ {
		_, _ = xCoeff.Coeffs[i].Real.Float64()
		_, _ = xCoeff.Coeffs[i].Imag.Float64()
		xCoeff.Coeffs[i].Imag.SetFloat64(0)
	}
	return sampleZVec(xCoeff, R, entropy)
}

// samplePreimagePair mirrors the two-step ffSampling from C (sign.c).
func (S *sampler) samplePreimagePair(c0, c1 *ps.CyclotomicFieldElem) (z0, z1 []int64, err error) {
	if S.beta10 == nil || S.beta11 == nil || S.beta21 == nil || S.b20 == nil || S.b21 == nil || len(S.norm1) == 0 || len(S.norm2) == 0 {
		err = errors.New("c-style sampler not initialized: call buildGram first")
		return
	}
	N := S.Par.N
	if S.opts.RSquare <= 0 || S.opts.Alpha <= 0 {
		err = errors.New("sampler: RSquare and Alpha must be set (no fallback)")
		return
	}
	sig1, sig2, errSig := S.computeSigmas()
	if errSig != nil {
		err = errSig
		return
	}
	if S.opts.SigmaScale > 0 && S.opts.SigmaScale != 1.0 {
		for i := 0; i < N; i++ {
			sig1[i] *= S.opts.SigmaScale
			sig2[i] *= S.opts.SigmaScale
		}
	}

	var c0Eval, c1Eval *ps.CyclotomicFieldElem
	if c0.Domain == ps.Eval {
		c0Eval = c0.Copy()
	} else if c0.Domain == ps.Coeff {
		c0Eval = coefficientsToEvaluation(c0, S.Prec)
	} else {
		err = fmt.Errorf("unsupported c0 domain: %v", c0.Domain)
		return
	}
	if c1.Domain == ps.Eval {
		c1Eval = c1.Copy()
	} else if c1.Domain == ps.Coeff {
		c1Eval = coefficientsToEvaluation(c1, S.Prec)
	} else {
		err = fmt.Errorf("unsupported c1 domain: %v", c1.Domain)
		return
	}
	// Step 1: d2 = beta20 * c0 + beta21 * c1; x2 = d2 - y2
	t20 := ps.FieldMulBig(S.beta20, c0Eval)
	t21 := ps.FieldMulBig(S.beta21, c1Eval)
	d2 := ps.FieldAddBig(t20, t21)
	d2.Domain = ps.Eval
	y2, errY2 := S.sampleEvalGaussian(sig2)
	if errY2 != nil {
		err = errY2
		return
	}
	x2 := ps.FieldSubBig(d2, y2)
	x2.Domain = ps.Eval
	x2Coeff := evaluationToCoefficients(x2, S.Prec)
	R := math.Sqrt(S.opts.RSquare)
	z1Ints, errZ1 := sampleCoefficientGaussian(x2Coeff, R, S.entropy)
	if errZ1 != nil {
		err = errZ1
		return
	}
	z1 = z1Ints

	// Update centers: c ← c − B2*z1
	z1Coeff := ps.NewFieldElemBig(N, S.Prec)
	z1Coeff.Domain = ps.Coeff
	for i := 0; i < N; i++ {
		z1Coeff.Coeffs[i].Real.SetFloat64(float64(z1[i]))
		z1Coeff.Coeffs[i].Imag.SetFloat64(0)
	}
	z1Eval := coefficientsToEvaluation(z1Coeff, S.Prec)
	v1Eval := ps.FieldMulBig(S.b20, z1Eval)
	v2Eval := ps.FieldMulBig(S.b21, z1Eval)
	v1Eval.Domain, v2Eval.Domain = ps.Eval, ps.Eval
	c0Eval = ps.FieldSubBig(c0Eval, v1Eval)
	c1Eval = ps.FieldSubBig(c1Eval, v2Eval)
	c0Eval.Domain, c1Eval.Domain = ps.Eval, ps.Eval

	// Step 2: d1 = beta10*c0 + beta11*c1; x1 = d1 - y1
	t0 := ps.FieldMulBig(S.beta10, c0Eval)
	t1 := ps.FieldMulBig(S.beta11, c1Eval)
	d1 := ps.FieldAddBig(t0, t1)
	d1.Domain = ps.Eval
	y1, errY1 := S.sampleEvalGaussian(sig1)
	if errY1 != nil {
		err = errY1
		return
	}
	x1 := ps.FieldSubBig(d1, y1)
	x1.Domain = ps.Eval
	x1Coeff := evaluationToCoefficients(x1, S.Prec)
	z0Ints, errZ0 := sampleCoefficientGaussian(x1Coeff, R, S.entropy)
	if errZ0 != nil {
		err = errZ0
		return
	}
	z0 = z0Ints

	return
}

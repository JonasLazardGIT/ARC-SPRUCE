package ntru

import (
	"errors"
	"fmt"

	ps "arc-spruce.invalid/artifact/ntru/internal/preimage"
)

func (S *sampler) samplePreimageTarget(t ModQPoly, maxTrials int) (s0, s1 *intPoly, trials int, err error) {
	if S == nil {
		return nil, nil, 0, errors.New("OptionB: nil sampler")
	}
	if S.opts.Entropy != nil {
		S.entropy = S.opts.Entropy
	} else if S.entropy == nil {
		S.entropy = defaultEntropyReader(nil)
	}
	if S.opts.ReduceIters <= 0 {
		S.opts.ReduceIters = antragReduceIters
	}
	S.opts.applyDefaults(S.Par)
	if err := S.reduceTrapdoor(S.opts.ReduceIters); err != nil {
		return nil, nil, 0, err
	}
	if S.a == nil {
		if err := S.buildGram(); err != nil {
			return nil, nil, 0, err
		}
	}
	if S.opts.RSquare <= 0 || S.opts.Alpha <= 0 {
		return nil, nil, 0, errors.New("OptionB: RSquare and Alpha must be positive")
	}
	if S.opts.Slack <= 0 {
		return nil, nil, 0, errors.New("OptionB: Slack must be positive")
	}
	if _, _, err := S.computeSigmas(); err != nil {
		return nil, nil, 0, err
	}
	if maxTrials <= 0 {
		maxTrials = 1 << 16
	}
	S.lastS2 = nil
	c0, c1 := S.centersFromSyndrome(t)
	c1rec := recenterModQ(t, S.Par)
	c1Mod := Int64ToModQPoly(c1rec, S.Par)
	h, err := PublicKeyH(Int64ToModQPoly(S.f, S.Par), Int64ToModQPoly(S.g, S.Par), S.Par)
	if err != nil {
		return nil, nil, 0, err
	}
	for trials = 1; trials <= maxTrials; trials++ {
		z0, z1, sampleErr := S.samplePreimagePair(c0, c1)
		if sampleErr != nil {
			return nil, nil, trials, fmt.Errorf("OptionB sample trial %d: %w", trials, sampleErr)
		}
		z1Coeff := psFromInt64Coeff(z1, S.Prec)
		z0Coeff := psFromInt64Coeff(z0, S.Prec)
		z1Eval := coefficientsToEvaluation(z1Coeff, S.Prec)
		z0Eval := coefficientsToEvaluation(z0Coeff, S.Prec)
		v1Eval := ps.FieldAddBig(ps.FieldMulBig(S.b10, z0Eval), ps.FieldMulBig(S.b20, z1Eval))
		v2Eval := ps.FieldAddBig(ps.FieldMulBig(S.b11, z0Eval), ps.FieldMulBig(S.b21, z1Eval))
		v1Eval.Domain, v2Eval.Domain = ps.Eval, ps.Eval
		v1Coeff := evaluationToCoefficients(v1Eval, S.Prec)
		v2Coeff := evaluationToCoefficients(v2Eval, S.Prec)
		n := S.Par.N
		v1Round := make([]int64, n)
		v2Round := make([]int64, n)
		s1i := make([]int64, n)
		for i := 0; i < n; i++ {
			v1, _ := v1Coeff.Coeffs[i].Real.Float64()
			secondValue, _ := v2Coeff.Coeffs[i].Real.Float64()
			r1 := roundAwayFromZero(v1)
			r2 := roundAwayFromZero(secondValue)
			v1Round[i] = r1
			v2Round[i] = r2
			s1i[i] = -r1
		}
		v2Poly := Int64ToModQPoly(v2Round, S.Par)
		residual := c1Mod.Sub(v2Poly)
		s2c := recenterModQ(residual, S.Par)
		S.lastS2 = append(S.lastS2[:0], s2c...)
		var linf int64
		for _, v := range s2c {
			if v < 0 {
				v = -v
			}
			if v > linf {
				linf = v
			}
		}
		if S.opts.ResidualLInf > 0 && float64(linf) > S.opts.ResidualLInf {
			continue
		}
		sum := normSumBig(v1Round, s2c, S.Par, S.opts)
		gamma := gammaSqBig(S.Par, S.opts)
		if ok := sum.Cmp(gamma) <= 0; !ok {
			continue
		}
		s1poly := Int64ToModQPoly(s1i, S.Par)
		hs1, convErr := ConvolveModQ(s1poly, h, S.Par)
		if convErr != nil {
			continue
		}
		s0Q := t.Sub(hs1)
		s0c := recenterModQ(s0Q, S.Par)
		p0 := newIntPoly(n)
		p1 := newIntPoly(n)
		for i := 0; i < n; i++ {
			p0.Coeffs[i].SetInt64(s0c[i])
			p1.Coeffs[i].SetInt64(s1i[i])
		}
		return &p0, &p1, trials, nil
	}
	return nil, nil, maxTrials, errors.New("OptionB: too many rejections")
}

package piop

import (
	"fmt"
	"io"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"github.com/tuneinsight/lattigo/v4/ring"
)

type maskSamplerParams struct {
	omega  []uint64
	maxDeg int
}

func validateMaskSamplerParams(q uint64, params maskSamplerParams) error {
	if q == 0 {
		return fmt.Errorf("mask sampler: modulus must be positive")
	}
	s := len(params.omega)
	if s == 0 {
		return fmt.Errorf("mask sampler: Ω must be non-empty")
	}
	if params.maxDeg < 0 {
		return fmt.Errorf("mask sampler: degree bound must be nonnegative")
	}
	seen := make(map[uint64]struct{}, s)
	for _, w := range params.omega {
		wm := w % q
		if _, ok := seen[wm]; ok {
			return fmt.Errorf("mask sampler: Ω contains duplicate element %d (mod q)", wm)
		}
		seen[wm] = struct{}{}
	}
	if uint64(s) >= q {
		return fmt.Errorf("mask sampler: |Ω| (= %d) must be < q (= %d)", s, q)
	}
	return nil
}

func maskSamplerS(omega []uint64, dQ int, q uint64) []uint64 {
	S := make([]uint64, dQ+1)
	S[0] = uint64(len(omega)) % q
	if dQ == 0 {
		return S
	}
	powers := make([]uint64, len(omega))
	for k := 1; k <= dQ; k++ {
		sum := uint64(0)
		for j, w := range omega {
			if k == 1 {
				powers[j] = w % q
			} else {
				powers[j] = (powers[j] * w) % q
			}
			sum = modAdd(sum, powers[j], q)
		}
		S[k] = sum
	}
	return S
}

func sampleMaskPolynomialsK(
	ringQ *ring.Ring,
	K *kf.Field,
	params maskSamplerParams,
	rho int,
	extra func(i int) kf.Elem,
	random io.Reader,
) ([]*kPoly, error) {
	if K == nil {
		return nil, fmt.Errorf("mask sampler: nil extension field")
	}
	if ringQ == nil || len(ringQ.Modulus) == 0 {
		return nil, fmt.Errorf("mask sampler: nil or empty ring")
	}
	if rho < 0 {
		return nil, fmt.Errorf("mask sampler: negative mask count %d", rho)
	}
	q := ringQ.Modulus[0]
	if K.Q != q {
		return nil, fmt.Errorf("mask sampler: extension-field modulus=%d want ring modulus=%d", K.Q, q)
	}
	if err := validateMaskSamplerParams(q, params); err != nil {
		return nil, err
	}
	S := maskSamplerS(params.omega, params.maxDeg, q)
	invS0 := K.Inv(K.EmbedF(S[0] % q))
	out := make([]*kPoly, rho)
	for i := 0; i < rho; i++ {
		kp := newZeroKPoly(K.Theta, params.maxDeg+1)
		sum := K.Zero()
		for k := 1; k <= params.maxDeg; k++ {
			limbs := make([]uint64, K.Theta)
			for t := 0; t < K.Theta; t++ {
				value, err := randUint64Mod(q, random)
				if err != nil {
					return nil, fmt.Errorf("mask sampler: polynomial %d coefficient %d limb %d: %w", i, k, t, err)
				}
				limbs[t] = value
			}
			coeff := K.Phi(limbs)
			kp.setCoeffK(k, limbs)
			if k < len(S) && S[k]%q != 0 {
				sum = K.Add(sum, K.Mul(coeff, K.EmbedF(S[k]%q)))
			}
		}
		if extra != nil {
			sum = K.Add(sum, extra(i))
		}
		a0 := K.Mul(K.Sub(K.Zero(), sum), invS0)
		kp.setCoeffK(0, K.PhiInv(a0))
		out[i] = kp
	}
	return out, nil
}

// sampleIndependentMaskPolynomialsK samples the extension-field masks used by
// every retained profile.
func sampleIndependentMaskPolynomialsK(
	ringQ *ring.Ring,
	K *kf.Field,
	rho, dQ int,
	omega []uint64,
	random io.Reader,
) ([]*kPoly, error) {
	params := maskSamplerParams{omega: omega, maxDeg: dQ}
	return sampleMaskPolynomialsK(ringQ, K, params, rho, nil, random)
}

// -----------------------------------------------------------------------------
//  polynomial helpers
// -----------------------------------------------------------------------------

// polyMul naive O(n²)  – sufficient for n ≤ 64.
func polyMul(a, b []uint64, q uint64) []uint64 {
	if len(a) == 0 || len(b) == 0 {
		return []uint64{0}
	}
	out := make([]uint64, len(a)+len(b)-1)
	for i, av := range a {
		if av >= q {
			av %= q
		}
		if av == 0 {
			continue
		}
		for j, bv := range b {
			if bv >= q {
				bv %= q
			}
			if bv == 0 {
				continue
			}
			out[i+j] = modAddReduced(out[i+j], modMulReduced(av, bv, q), q)
		}
	}
	return out
}

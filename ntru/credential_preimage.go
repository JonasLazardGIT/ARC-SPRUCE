package ntru

import (
	"fmt"
	"io"
)

const credentialSignTrials = 2048

// CredentialPreimage is the fixed-policy short preimage returned to the typed
// credential signing layer. It exposes results, never sampler tuning knobs.
type CredentialPreimage struct {
	S0          []int64
	S1          []int64
	S2          []int64
	Trials      int
	MaxTrials   int
	NormSquared float64
	NormPassed  bool
}

// SampleCredentialPreimage samples one NTRU preimage under the sole production
// policy. Protocol callers cannot change precision, variance, reduction, or
// rejection parameters.
func SampleCredentialPreimage(f, g, F, G, target []int64, par Params, entropy io.Reader) (CredentialPreimage, error) {
	if entropy == nil {
		return CredentialPreimage{}, fmt.Errorf("missing credential preimage entropy")
	}
	if len(target) != par.N {
		return CredentialPreimage{}, fmt.Errorf("credential target length=%d want %d", len(target), par.N)
	}
	s, err := newSamplerWithReader(f, g, F, G, par, 256, entropy)
	if err != nil {
		return CredentialPreimage{}, err
	}
	options := samplerOptions{Entropy: entropy, Prec: 256, UseLog3Cross: par.Log3D}
	options.applyDefaults(par)
	options.MaxSignTrials = credentialSignTrials
	s.opts = options

	s0, s1, trials, err := s.samplePreimageTarget(Int64ToModQPoly(target, par), credentialSignTrials)
	if err != nil {
		return CredentialPreimage{}, err
	}
	s0Coefficients := make([]int64, par.N)
	s1Coefficients := make([]int64, par.N)
	for index := 0; index < par.N; index++ {
		s0Coefficients[index] = s0.Coeffs[index].Int64()
		s1Coefficients[index] = s1.Coeffs[index].Int64()
	}
	s2Coefficients := s.lastS2Copy()
	if len(s2Coefficients) != par.N {
		return CredentialPreimage{}, fmt.Errorf("credential sampler residual length=%d want %d", len(s2Coefficients), par.N)
	}
	return CredentialPreimage{
		S0: s0Coefficients, S1: s1Coefficients, S2: s2Coefficients,
		Trials: trials, MaxTrials: credentialSignTrials,
		NormSquared: coefficientNormSquared(s1Coefficients, s2Coefficients, par, options),
		NormPassed:  checkNorm(s1Coefficients, s2Coefficients, par, options),
	}, nil
}

// CredentialNorm applies the same fixed norm policy used by credential
// signing and returns both its audit value and acceptance decision.
func CredentialNorm(s1, s2 []int64, par Params) (squared float64, accepted bool) {
	options := samplerOptions{Prec: 512, UseLog3Cross: par.Log3D}
	options.applyDefaults(par)
	return coefficientNormSquared(s1, s2, par, options), checkNorm(s1, s2, par, options)
}

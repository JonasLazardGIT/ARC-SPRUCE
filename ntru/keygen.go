package ntru

import "io"

const (
	credentialKeygenPrecision = 512
	credentialKeygenTrials    = 10000
	credentialKeygenAlpha     = 1.20
)

type keygenOptions struct {
	Prec      uint      // floating precision for embeddings (defaults to 128 bits)
	MaxTrials int       // maximum trials for the annulus sampler (defaults to 10000)
	Alpha     float64   // annulus quality window parameter (defaults to 1.20)
	Entropy   io.Reader // randomness source; nil selects crypto/rand.Reader
}

// GenerateCredentialKey samples one trapdoor using the sole production key
// generation policy. The caller controls entropy, not sampler parameters.
func GenerateCredentialKey(par Params, entropy io.Reader) (f, g, F, G []int64, err error) {
	if entropy == nil {
		return nil, nil, nil, nil, fmtError("missing credential key-generation entropy")
	}
	return keygenFFT(par, keygenOptions{
		Prec: credentialKeygenPrecision, MaxTrials: credentialKeygenTrials,
		Alpha: credentialKeygenAlpha, Entropy: entropy,
	})
}

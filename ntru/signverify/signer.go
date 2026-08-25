package signverify

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"arc-spruce.invalid/artifact/ntru"
	"arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
)

const protocolSignAttempts = 16

// NewSigner validates and binds one system-parameter and keypair tuple.
func NewSigner(system artifact.SystemParams, public *keys.PublicKey, private *keys.PrivateKey) (*Signer, error) {
	params, err := protocolParams(system)
	if err != nil {
		return nil, err
	}
	if err := validateKeypair(system, public, private, params); err != nil {
		return nil, err
	}
	return &Signer{
		system:  system,
		params:  params,
		public:  clonePublicKey(public),
		private: clonePrivateKey(private),
	}, nil
}

// Sign samples a signature for an explicitly supplied target under the fixed
// protocol retry policy.
func (signer *Signer) Sign(target []int64, entropy io.Reader) (*keys.Signature, error) {
	if signer == nil {
		return nil, errors.New("nil NTRU signer")
	}
	if len(target) != signer.params.N {
		return nil, fmt.Errorf("NTRU target length=%d want N=%d", len(target), signer.params.N)
	}
	if entropy == nil {
		return nil, errors.New("missing NTRU signing entropy")
	}

	var lastMaximum int64
	for attempt := 0; attempt < protocolSignAttempts; attempt++ {
		signature, err := signer.signOnce(target, entropy)
		if err != nil {
			return nil, err
		}
		lastMaximum = signatureLInf(signature)
		if uint64(lastMaximum) <= signer.system.Beta {
			return signature, nil
		}
	}
	return nil, fmt.Errorf(
		"signature shortness blocker after %d attempts: max coefficient %d exceeds beta=%d under q=%d",
		protocolSignAttempts,
		lastMaximum,
		signer.system.Beta,
		signer.system.Q,
	)
}

func (signer *Signer) signOnce(target []int64, entropy io.Reader) (*keys.Signature, error) {
	preimage, err := ntru.SampleCredentialPreimage(
		signer.private.Fsmall,
		signer.private.Gsmall,
		signer.private.F,
		signer.private.G,
		target,
		signer.params,
		entropy,
	)
	if err != nil {
		return nil, err
	}
	targetPolynomial := ntru.Int64ToModQPoly(target, signer.params)

	h := ntru.Int64ToModQPoly(signer.public.HCoeffs, signer.params)
	hTimesS1, err := ntru.ConvolveModQ(ntru.Int64ToModQPoly(preimage.S1, signer.params), h, signer.params)
	if err != nil {
		return nil, err
	}
	s2 := hTimesS1.Add(targetPolynomial)
	for i := 0; i < signer.params.N; i++ {
		s2.Coeffs[i].Mod(s2.Coeffs[i], signer.params.Q)
	}
	s2Coefficients, err := ntru.CenterModQToInt64(s2, signer.params)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(preimage.S2, s2Coefficients) {
		return nil, errors.New("credential sampler residual does not match public-key equation")
	}

	signature := keys.NewSignature()
	signature.Params.N = signer.params.N
	signature.Params.Q = signer.public.Q
	signature.Params.ParamsDigest = signer.system.ParamsDigest
	signature.Hash.TCoeffs = append([]int64(nil), target...)
	signature.PublicKey.HCoeffs = append([]int64(nil), signer.public.HCoeffs...)
	signature.PublicKey.KeyID = signer.public.KeyID
	signature.Signature.S0 = preimage.S0
	signature.Signature.S1 = preimage.S1
	signature.Signature.S2 = s2Coefficients
	signature.Signature.Norm.Passed = preimage.NormPassed
	signature.Signature.Norm.L2Est = preimage.NormSquared
	signature.Signature.Norm.ResidualLinf = coefficientLInf(signature.Signature.S2)
	signature.Signature.TrialsUsed = preimage.Trials
	signature.Signature.Rejected = preimage.Trials > 1
	signature.Signature.MaxTrials = preimage.MaxTrials
	if err := keys.BindSignature(signature); err != nil {
		return nil, err
	}
	if err := keys.ValidateSignature(signature); err != nil {
		return nil, err
	}
	return signature, nil
}

func signatureLInf(signature *keys.Signature) int64 {
	if signature == nil {
		return 0
	}
	return max(coefficientLInf(signature.Signature.S1), coefficientLInf(signature.Signature.S2))
}

func coefficientLInf(coefficients []int64) int64 {
	maximum := int64(0)
	for _, coefficient := range coefficients {
		if coefficient < 0 {
			coefficient = -coefficient
		}
		if coefficient > maximum {
			maximum = coefficient
		}
	}
	return maximum
}

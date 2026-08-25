package signverify

import (
	"errors"
	"fmt"
	"math/big"
	"slices"

	"arc-spruce.invalid/artifact/ntru"
	"arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
)

// NewVerifier validates and binds one system-parameter and public-key tuple.
func NewVerifier(system artifact.SystemParams, public *keys.PublicKey) (*Verifier, error) {
	params, err := protocolParams(system)
	if err != nil {
		return nil, err
	}
	if err := validatePublicForSystem(system, public, params); err != nil {
		return nil, err
	}
	return &Verifier{system: system, params: params, public: clonePublicKey(public)}, nil
}

// Verify checks signature against the independently supplied expected target
// and the public key bound when the verifier was constructed.
func (verifier *Verifier) Verify(signature *keys.Signature, expectedTarget []int64) error {
	if verifier == nil {
		return errors.New("nil NTRU verifier")
	}
	if err := validateExpectedSignatureBindings(signature, expectedTarget, &verifier.public); err != nil {
		return err
	}
	if maximum := signatureLInf(signature); uint64(maximum) > verifier.system.Beta {
		return fmt.Errorf("signature coefficient maximum %d exceeds beta=%d", maximum, verifier.system.Beta)
	}
	if signature.Params.ParamsDigest != verifier.system.ParamsDigest {
		return fmt.Errorf("NTRU signature params digest %s does not match loaded params %s", signature.Params.ParamsDigest, verifier.system.ParamsDigest)
	}
	if signature.Params.N != verifier.system.N {
		return fmt.Errorf("NTRU signature degree %d does not match loaded params degree %d", signature.Params.N, verifier.system.N)
	}
	if signature.Params.Q != verifier.params.Q.Text(16) {
		return fmt.Errorf("NTRU signature modulus %s does not match loaded params q=%d", signature.Params.Q, verifier.system.Q)
	}
	if err := VerifyCredentialPreimage(
		verifier.system,
		verifier.public.HCoeffs,
		signature.Signature.S1,
		signature.Signature.S2,
		expectedTarget,
	); err != nil {
		return err
	}

	h := ntru.Int64ToModQPoly(verifier.public.HCoeffs, verifier.params)
	s0 := ntru.Int64ToModQPoly(signature.Signature.S0, verifier.params)
	s1 := ntru.Int64ToModQPoly(signature.Signature.S1, verifier.params)
	target := ntru.Int64ToModQPoly(expectedTarget, verifier.params)
	hTimesS1, err := ntru.ConvolveModQ(s1, h, verifier.params)
	if err != nil {
		return err
	}
	left := hTimesS1.Add(s0)
	for i := 0; i < verifier.params.N; i++ {
		want := new(big.Int).Mod(target.Coeffs[i], verifier.params.Q)
		got := new(big.Int).Mod(left.Coeffs[i], verifier.params.Q)
		if want.Cmp(got) != 0 {
			return errors.New("congruence check failed")
		}
	}

	return nil
}

func validateExpectedSignatureBindings(signature *keys.Signature, expectedTarget []int64, expectedPublic *keys.PublicKey) error {
	if err := keys.ValidateSignature(signature); err != nil {
		return err
	}
	if err := keys.ValidatePublicKey(expectedPublic); err != nil {
		return fmt.Errorf("validate expected NTRU public key: %w", err)
	}
	if len(expectedTarget) != signature.Params.N {
		return fmt.Errorf("expected NTRU target length=%d want N=%d", len(expectedTarget), signature.Params.N)
	}
	if !slices.Equal(expectedTarget, signature.Hash.TCoeffs) {
		return errors.New("NTRU signature target does not match expected target")
	}
	if expectedPublic.ParamsDigest != signature.Params.ParamsDigest ||
		expectedPublic.N != signature.Params.N ||
		expectedPublic.Q != signature.Params.Q ||
		expectedPublic.KeyID != signature.PublicKey.KeyID ||
		!slices.Equal(expectedPublic.HCoeffs, signature.PublicKey.HCoeffs) {
		return errors.New("NTRU signature public key does not match expected public key")
	}
	return nil
}

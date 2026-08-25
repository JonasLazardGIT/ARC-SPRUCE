package signverify

import (
	"errors"
	"fmt"
	"math/big"

	"arc-spruce.invalid/artifact/ntru"
	"arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
)

// SignPaths identifies the four NTRU artifacts used by an issuance workflow.
// It is a workflow data transfer object; signing never resolves default paths.
type SignPaths struct {
	ParamsPath    string
	PublicKeyPath string
	PrivatePath   string
	SignaturePath string
}

// KeyGenerator validates and retains the public NTRU system parameters used to
// generate a keypair.
type KeyGenerator struct {
	system artifact.SystemParams
	params ntru.Params
}

// Signer binds one validated system-parameter and public/private-key tuple.
type Signer struct {
	system  artifact.SystemParams
	params  ntru.Params
	public  keys.PublicKey
	private keys.PrivateKey
}

// Verifier binds one validated system-parameter and public-key tuple.
type Verifier struct {
	system artifact.SystemParams
	params ntru.Params
	public keys.PublicKey
}

func protocolParams(system artifact.SystemParams) (ntru.Params, error) {
	if err := artifact.ValidateParams(system); err != nil {
		return ntru.Params{}, err
	}
	return ntru.NewParams(system.N, new(big.Int).SetUint64(system.Q))
}

func validatePublicForSystem(system artifact.SystemParams, public *keys.PublicKey, params ntru.Params) error {
	if public == nil {
		return errors.New("nil NTRU public key")
	}
	if err := keys.ValidatePublicKey(public); err != nil {
		return err
	}
	if public.N != system.N {
		return fmt.Errorf("NTRU public key degree %d incompatible with params degree %d", public.N, system.N)
	}
	if public.Q != params.Q.Text(16) {
		return fmt.Errorf("NTRU public key modulus %s incompatible with params q=%d", public.Q, system.Q)
	}
	if public.ParamsDigest != system.ParamsDigest {
		return fmt.Errorf("NTRU public key params digest %s does not match system params %s", public.ParamsDigest, system.ParamsDigest)
	}
	if len(public.HCoeffs) != params.N {
		return fmt.Errorf("NTRU public h coefficient length=%d want N=%d", len(public.HCoeffs), params.N)
	}
	return nil
}

func validateKeypair(system artifact.SystemParams, public *keys.PublicKey, private *keys.PrivateKey, params ntru.Params) error {
	if err := validatePublicForSystem(system, public, params); err != nil {
		return err
	}
	if private == nil {
		return errors.New("nil NTRU private key")
	}
	if err := keys.ValidatePrivateKey(private); err != nil {
		return err
	}
	if private.N != public.N || private.Q != public.Q {
		return errors.New("NTRU public/private key parameter mismatch")
	}
	if private.ParamsDigest != system.ParamsDigest {
		return errors.New("NTRU private key/system parameter digest mismatch")
	}
	if private.PublicKeyID != public.KeyID {
		return errors.New("NTRU public/private key ID mismatch")
	}
	for _, check := range []struct {
		name string
		row  []int64
	}{
		{"private F", private.F},
		{"private G", private.G},
		{"private f", private.Fsmall},
		{"private g", private.Gsmall},
	} {
		if len(check.row) != params.N {
			return fmt.Errorf("NTRU %s coefficient length=%d want N=%d", check.name, len(check.row), params.N)
		}
	}
	if !ntru.CheckNTRUIdentity(private.Fsmall, private.Gsmall, private.F, private.G, params) {
		return errors.New("invalid NTRU private key identity")
	}
	derivedH, err := ntru.PublicKeyH(
		ntru.Int64ToModQPoly(private.Fsmall, params),
		ntru.Int64ToModQPoly(private.Gsmall, params),
		params,
	)
	if err != nil {
		return err
	}
	derivedCoefficients, err := ntru.CenterModQToInt64(derivedH, params)
	if err != nil {
		return err
	}
	for i := range derivedCoefficients {
		if derivedCoefficients[i] != public.HCoeffs[i] {
			return fmt.Errorf("NTRU public/private key mismatch at h[%d]", i)
		}
	}
	return nil
}

func clonePublicKey(public *keys.PublicKey) keys.PublicKey {
	cloned := *public
	cloned.HCoeffs = append([]int64(nil), public.HCoeffs...)
	return cloned
}

func clonePrivateKey(private *keys.PrivateKey) keys.PrivateKey {
	cloned := *private
	cloned.F = append([]int64(nil), private.F...)
	cloned.G = append([]int64(nil), private.G...)
	cloned.Fsmall = append([]int64(nil), private.Fsmall...)
	cloned.Gsmall = append([]int64(nil), private.Gsmall...)
	return cloned
}

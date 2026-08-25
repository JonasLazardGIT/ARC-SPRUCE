package signverify

import (
	"fmt"
	"io"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/ntru"
	"arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
)

// NewKeyGenerator validates system before any expensive key generation work.
func NewKeyGenerator(system artifact.SystemParams) (*KeyGenerator, error) {
	params, err := protocolParams(system)
	if err != nil {
		return nil, err
	}
	return &KeyGenerator{system: system, params: params}, nil
}

// Generate creates a public/private keypair bound to the generator's system
// parameters. The caller owns persistence of the returned artifacts.
func (generator *KeyGenerator) Generate(entropy io.Reader) (public *keys.PublicKey, private *keys.PrivateKey, err error) {
	if generator == nil {
		return nil, nil, fmt.Errorf("nil NTRU key generator")
	}
	if entropy == nil {
		return nil, nil, fmt.Errorf("missing NTRU key-generation entropy")
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			public = nil
			private = nil
			err = fmt.Errorf("annulus keygen panic: %v", recovered)
		}
	}()

	f, g, F, G, err := ntru.GenerateCredentialKey(generator.params, entropy)
	if err != nil {
		return nil, nil, err
	}
	h, err := ntru.PublicKeyH(
		ntru.Int64ToModQPoly(f, generator.params),
		ntru.Int64ToModQPoly(g, generator.params),
		generator.params,
	)
	if err != nil {
		return nil, nil, err
	}
	hCoefficients, err := ntru.CenterModQToInt64(h, generator.params)
	if err != nil {
		return nil, nil, err
	}
	public = &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: generator.system.ParamsDigest,
		N:            generator.params.N,
		Q:            generator.params.Q.Text(16),
		HCoeffs:      hCoefficients,
	}
	if err := keys.BindPublicKey(public); err != nil {
		return nil, nil, err
	}
	private = &keys.PrivateKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: generator.system.ParamsDigest,
		PublicKeyID:  public.KeyID,
		N:            generator.params.N,
		Q:            generator.params.Q.Text(16),
		F:            F,
		G:            G,
		Fsmall:       f,
		Gsmall:       g,
	}
	if err := keys.ValidatePrivateKey(private); err != nil {
		return nil, nil, err
	}
	if err := validateKeypair(generator.system, public, private, generator.params); err != nil {
		return nil, nil, fmt.Errorf("validate generated NTRU key pair: %w", err)
	}
	return public, private, nil
}

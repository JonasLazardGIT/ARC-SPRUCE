package workflow

import (
	"fmt"
	"io"
	"time"

	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
	"arc-spruce.invalid/artifact/ntru/signverify"
)

type ntruSigningContext struct {
	params   ntruartifact.SystemParams
	public   *keys.PublicKey
	signer   *signverify.Signer
	verifier *signverify.Verifier
}

func loadNTRUSigningContext(paths signverify.SignPaths, params ntruartifact.SystemParams) (*ntruSigningContext, error) {
	if paths.PublicKeyPath == "" || paths.PrivatePath == "" {
		return nil, fmt.Errorf("NTRU public and private key paths are required")
	}
	publicPath := paths.PublicKeyPath
	privatePath := paths.PrivatePath

	public, err := ntruartifact.LoadPublicKey(publicPath)
	if err != nil {
		return nil, fmt.Errorf("load NTRU public key %s: %w", publicPath, err)
	}
	private, err := ntruartifact.LoadPrivateKey(privatePath)
	if err != nil {
		return nil, fmt.Errorf("load NTRU private key %s: %w", privatePath, err)
	}
	signer, err := signverify.NewSigner(params, public, private)
	if err != nil {
		return nil, fmt.Errorf("construct NTRU signer: %w", err)
	}
	verifier, err := signverify.NewVerifier(params, public)
	if err != nil {
		return nil, fmt.Errorf("construct NTRU verifier: %w", err)
	}
	return &ntruSigningContext{
		params:   params,
		public:   public,
		signer:   signer,
		verifier: verifier,
	}, nil
}

func (signing *ntruSigningContext) signAndVerify(target []int64, entropy io.Reader, signingDuration *time.Duration) (*keys.Signature, error) {
	started := time.Now()
	signature, err := signing.signer.Sign(target, entropy)
	if signingDuration != nil {
		*signingDuration = time.Since(started)
	}
	if err != nil {
		return nil, err
	}
	if err := signing.verifier.Verify(signature, target); err != nil {
		return nil, fmt.Errorf("verify signed NTRU target bundle: %w", err)
	}
	return signature, nil
}

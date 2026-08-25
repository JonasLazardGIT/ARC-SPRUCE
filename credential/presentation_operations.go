package credential

import "fmt"

// IntGenISISPresentationProver builds the public tag and canonical showing
// proof after the requested hidden nonce has been durably burned. The nonce is
// never serialized by the presentation envelope.
type IntGenISISPresentationProver func(nonce uint8) (tag []int64, canonicalProof []byte, err error)

// IntGenISISProofVerifier must canonical-decode and cryptographically verify
// CanonicalProof against the supplied trusted codec parameters. Merely
// checking the presentation envelope or canonical-proof header is not
// verification.
type IntGenISISProofVerifier func(presentation IntGenISISPresentation, params IntGenISISPresentationCodecParameters) (bool, error)

func validateIntGenISISOperationBindings(public PublicParams, key IntGenISISVerifierKey, credential IntGenISISState, stateParams IntGenISISStateCodecContext) error {
	if _, _, _, err := validateIntGenISISPublicKeyContext(public, key); err != nil {
		return err
	}
	if err := credential.ValidateAgainst(public, key); err != nil {
		return fmt.Errorf("validate credential presentation bindings: %w", err)
	}
	publicDigest, err := PublicParamsDigest(public)
	if err != nil {
		return err
	}
	statePublicDigest, err := PublicParamsDigest(stateParams.Public)
	if err != nil {
		return fmt.Errorf("digest credential-state codec public parameters: %w", err)
	}
	keyDigest, err := key.digest()
	if err != nil {
		return err
	}
	stateKeyDigest, err := stateParams.VerifierKey.digest()
	if err != nil {
		return fmt.Errorf("digest credential-state codec verifier key: %w", err)
	}
	if publicDigest != statePublicDigest || keyDigest != stateKeyDigest {
		return fmt.Errorf("presentation and credential-state codec public/key binding mismatch")
	}
	if _, err := marshalIntGenISISState(credential, stateParams); err != nil {
		return fmt.Errorf("validate canonical credential-state operation source: %w", err)
	}
	return nil
}

// IntGenISISPresentationCodecParametersFor validates and returns the sole
// trusted parameter set used by presentation encoding and proof verification.
func IntGenISISPresentationCodecParametersFor(public PublicParams, key IntGenISISVerifierKey) (IntGenISISPresentationCodecParameters, error) {
	params := IntGenISISPresentationCodecParameters{Public: public, VerifierKey: key}
	if _, _, _, err := validateIntGenISISPresentationCodecParameters(params); err != nil {
		return IntGenISISPresentationCodecParameters{}, err
	}
	return params, nil
}

// CreatePresentation atomically reserves the requested credential-local nonce
// and invokes prove. Prover or transport failure never rolls the reservation
// back.
func CreatePresentation(public PublicParams, key IntGenISISVerifierKey, credential IntGenISISState, stateParams IntGenISISStateCodecContext, nonce uint8, holderUsageStore string, prove IntGenISISPresentationProver) (IntGenISISPresentation, error) {
	if holderUsageStore == "" {
		return IntGenISISPresentation{}, fmt.Errorf("holder nonce-usage state path is required")
	}
	if uint32(nonce) >= IntGenISISNonceSpaceSize {
		return IntGenISISPresentation{}, fmt.Errorf("nonce=%d outside [0,%d)", nonce, IntGenISISNonceSpaceSize)
	}
	if prove == nil {
		return IntGenISISPresentation{}, fmt.Errorf("presentation prover is required")
	}
	if err := validateIntGenISISOperationBindings(public, key, credential, stateParams); err != nil {
		return IntGenISISPresentation{}, err
	}
	codecParams, err := IntGenISISPresentationCodecParametersFor(public, key)
	if err != nil {
		return IntGenISISPresentation{}, err
	}
	if err := reserveIntGenISISNonce(holderUsageStore, credential, stateParams, nonce); err != nil {
		return IntGenISISPresentation{}, err
	}
	tag, canonicalProof, err := prove(nonce)
	if err != nil {
		return IntGenISISPresentation{}, fmt.Errorf("create presentation proof after burning nonce %d: %w", nonce, err)
	}
	presentation := IntGenISISPresentation{
		Tag:            append([]int64(nil), tag...),
		CanonicalProof: append([]byte(nil), canonicalProof...),
	}
	if _, err := MarshalIntGenISISPresentation(presentation, codecParams); err != nil {
		return IntGenISISPresentation{}, fmt.Errorf("validate generated presentation after burning nonce %d: %w", nonce, err)
	}
	return presentation, nil
}

func cloneIntGenISISPresentation(pres IntGenISISPresentation) IntGenISISPresentation {
	return IntGenISISPresentation{
		Tag:            append([]int64(nil), pres.Tag...),
		CanonicalProof: append([]byte(nil), pres.CanonicalProof...),
	}
}

func verifyIntGenISISPresentationProof(presentation IntGenISISPresentation, public PublicParams, key IntGenISISVerifierKey, verify IntGenISISProofVerifier) (bool, IntGenISISPresentationCodecParameters, error) {
	if verify == nil {
		return false, IntGenISISPresentationCodecParameters{}, fmt.Errorf("presentation proof verifier is required")
	}
	params, err := IntGenISISPresentationCodecParametersFor(public, key)
	if err != nil {
		return false, IntGenISISPresentationCodecParameters{}, err
	}
	if _, err := MarshalIntGenISISPresentation(presentation, params); err != nil {
		return false, IntGenISISPresentationCodecParameters{}, err
	}
	ok, err := verify(cloneIntGenISISPresentation(presentation), params)
	if err != nil {
		return false, IntGenISISPresentationCodecParameters{}, err
	}
	return ok, params, nil
}

// VerifyAndAccept verifies the canonical proof and only then atomically
// records its tag in the bound accepted-tag set. Concurrent duplicate accepts
// have exactly one successful state transition.
func VerifyAndAccept(presentation IntGenISISPresentation, public PublicParams, key IntGenISISVerifierKey, verifierStore string, verify IntGenISISProofVerifier) (bool, error) {
	if verifierStore == "" {
		return false, fmt.Errorf("verifier accepted-tag state path is required")
	}
	ok, params, err := verifyIntGenISISPresentationProof(presentation, public, key, verify)
	if err != nil || !ok {
		return false, err
	}
	if err := checkAndMarkIntGenISISPresentation(verifierStore, presentation, params); err != nil {
		return false, err
	}
	return true, nil
}

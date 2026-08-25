package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// BuildIntGenISISPreSign builds the committed-message pre-sign proof surface.
// The retained relation commits only packed coefficient sources for M/s/e, derives m and k
// from M's authenticated semantic layout, and enforces the full 1024-coordinate
// commitment equation through the source-only relation.
func BuildIntGenISISPreSign(ringQ *ring.Ring, statement IssuanceStatement, witness IssuanceWitness, config ProfileConfig) (*Proof, error) {
	pub, wit := statement.publicInputs(), witness.witnessInputs()
	opts := config.options
	if err := validateProfileConfig(opts); err != nil {
		return nil, err
	}
	_, err := opts.protocolBinding()
	if err != nil {
		return nil, err
	}
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	pub.IntGenISIS = true

	pub, err = bindIntGenISISPublicExtrasWithOpts(pub, int(ringQ.N), opts)
	if err != nil {
		return nil, err
	}
	if err := validateCanonicalTargetPublicBindings(pub, opts, canonicalProofIssuance); err != nil {
		return nil, fmt.Errorf("PIOP: strict pre-sign target binding: %w", err)
	}
	if err := validateIntGenISISPreSignInputs(ringQ, pub, wit); err != nil {
		return nil, err
	}
	x0Len, err := intGenISISX0LenFromPublic(pub)
	if err != nil {
		return nil, err
	}
	return buildIntGenISISPreSignSourceOnly(ringQ, pub, wit, opts, x0Len)
}

func VerifyIntGenISISPreSign(statement IssuanceStatement, proof *Proof, config ProfileConfig) (bool, error) {
	pub := statement.publicInputs()
	opts := config.options
	if proof == nil {
		return false, fmt.Errorf("nil proof")
	}
	pub.IntGenISIS = true
	if err := validateIntGenISISVerifierOptions(pub, opts); err != nil {
		return false, err
	}
	var err error
	pub, err = bindIntGenISISPublicExtrasWithOpts(pub, pub.RingDegree, opts)
	if err != nil {
		return false, err
	}
	if err := validateCanonicalTargetPublicBindings(pub, opts, canonicalProofIssuance); err != nil {
		return false, fmt.Errorf("PIOP: strict pre-sign target binding: %w", err)
	}
	ringQ, err := credential.LoadRingWithDegree(pub.RingDegree)
	if err != nil {
		return false, err
	}
	expectedLayout, err := expectedIntGenISISPreSignLayout(ringQ, pub, opts)
	if err != nil {
		return false, err
	}
	if err := validateIntGenISISProofDegreeMetadata(proof, pub, opts); err != nil {
		return false, err
	}
	if err := validateIntGenISISProofEnvelope(proof, expectedLayout, pub, opts); err != nil {
		return false, err
	}
	return verifyCredentialProof(proof, pub, opts)
}

func validateIntGenISISPreSignInputs(ringQ *ring.Ring, pub publicInputs, wit witnessInputs) error {
	if len(pub.Com) == 0 {
		return fmt.Errorf("missing commitment c")
	}
	if len(pub.CM) == 0 {
		return fmt.Errorf("missing C_M")
	}
	if len(pub.AS) == 0 {
		return fmt.Errorf("missing A_s")
	}
	if len(wit.M) == 0 {
		return fmt.Errorf("missing M witness")
	}
	if len(wit.MAttr) == 0 {
		return fmt.Errorf("missing m witness")
	}
	if len(wit.K) == 0 {
		return fmt.Errorf("missing k witness")
	}
	if len(wit.S) == 0 {
		return fmt.Errorf("missing s witness")
	}
	if len(wit.E) == 0 {
		return fmt.Errorf("missing e witness")
	}
	if len(pub.CM) != len(pub.Com) || len(pub.AS) != len(pub.Com) || len(wit.E) != len(pub.Com) {
		return fmt.Errorf("commitment dimension mismatch")
	}
	if len(wit.MAttr) != len(wit.M) || len(wit.K) != len(wit.M) {
		return fmt.Errorf("semantic dimension mismatch M=%d m=%d k=%d", len(wit.M), len(wit.MAttr), len(wit.K))
	}
	if err := validateIntGenISISSemanticPolys(ringQ, pub.BoundB, wit.M, wit.MAttr, wit.K); err != nil {
		return fmt.Errorf("semantic message: %w", err)
	}
	if err := validateIntGenISISLiveBoundPolys(ringQ, pub.BoundB, "s", wit.S); err != nil {
		return err
	}
	if err := validateIntGenISISLiveBoundPolys(ringQ, pub.BoundB, "e", wit.E); err != nil {
		return err
	}
	return nil
}

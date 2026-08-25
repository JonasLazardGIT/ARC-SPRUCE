package piop

import "testing"

func TestCanonicalProofReaderRejectsWrongSemanticHeader(t *testing.T) {
	invalidHeader := canonicalShowingProofMagic
	invalidHeader[0] ^= 1
	if _, err := newCanonicalProofReader(invalidHeader[:], canonicalProofShowing); err == nil {
		t.Fatal("noncanonical proof header was accepted")
	}
	if _, err := newCanonicalProofReader(canonicalIssuanceProofMagic[:], canonicalProofShowing); err == nil {
		t.Fatal("issuance proof header was accepted in showing context")
	}
	if _, err := newCanonicalProofReader(canonicalShowingProofMagic[:], canonicalProofShowing); err != nil {
		t.Fatalf("current showing proof header rejected: %v", err)
	}
}

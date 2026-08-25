package piop

import (
	"strings"
	"testing"
)

func TestCanonicalProofEnvelopeRejectsMissingPCSOpening(t *testing.T) {
	proof := &Proof{SmallField: &smallFieldLVCSProof{}}
	err := validateCanonicalProofEnvelope(proof, proof, &canonicalProofGeometry{})
	if err == nil || !strings.Contains(err.Error(), "authoritative opening is missing") {
		t.Fatalf("missing PCS opening error = %v", err)
	}
}

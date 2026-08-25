package piop

import (
	"strings"
	"testing"
)

func TestPrepareNIZKVerifierRejectsUnsupportedTheta(t *testing.T) {
	_, err := prepareNIZKVerifier(&Proof{Theta: 1})
	if err == nil || !strings.Contains(err.Error(), "requires theta>1") {
		t.Fatalf("theta=1 error=%v", err)
	}
}

func TestRetainedVerifierRequiresCanonicalRelationDegreeCaps(t *testing.T) {
	tests := []struct {
		name  string
		proof Proof
		want  string
	}{
		{name: "canonical", proof: Proof{MaskDegreeBound: 319, QDegreeBound: 319}},
		{name: "below", proof: Proof{MaskDegreeBound: 318, QDegreeBound: 318}, want: "want relation dQ=319"},
		{name: "above", proof: Proof{MaskDegreeBound: 320, QDegreeBound: 320}, want: "want relation dQ=319"},
		{name: "unequal", proof: Proof{MaskDegreeBound: 319, QDegreeBound: 320}, want: "degree caps differ"},
		{name: "noncanonical", proof: Proof{MaskDegreeBound: 382, QDegreeBound: 382}, want: "want relation dQ=319"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateRetainedVerifierBounds(&test.proof)
			if test.want == "" && err != nil {
				t.Fatalf("canonical bounds rejected: %v", err)
			}
			if test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("error=%v want substring %q", err, test.want)
			}
		})
	}
}

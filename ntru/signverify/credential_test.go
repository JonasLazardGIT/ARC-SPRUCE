package signverify

import (
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/ntru/artifact"
)

func TestVerifyCredentialPreimageBindsTargetAndShortness(t *testing.T) {
	system, err := artifact.LoadDefaultParams()
	if err != nil {
		t.Fatal(err)
	}
	public := make([]int64, system.N)
	s1 := make([]int64, system.N)
	s2 := make([]int64, system.N)
	target := make([]int64, system.N)
	if err := VerifyCredentialPreimage(system, public, s1, s2, target); err != nil {
		t.Fatalf("zero preimage: %v", err)
	}

	wrongTarget := append([]int64(nil), target...)
	wrongTarget[0] = 1
	if err := VerifyCredentialPreimage(system, public, s1, s2, wrongTarget); err == nil || !strings.Contains(err.Error(), "congruence") {
		t.Fatalf("wrong target error=%v", err)
	}

	overBound := append([]int64(nil), s1...)
	overBound[0] = int64(system.Beta) + 1
	if err := VerifyCredentialPreimage(system, public, overBound, s2, target); err == nil || !strings.Contains(err.Error(), "exceeds beta") {
		t.Fatalf("over-bound preimage error=%v", err)
	}
}

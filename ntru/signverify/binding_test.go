package signverify

import (
	"strings"
	"testing"

	"arc-spruce.invalid/artifact/internal/protocolid"
	ntruartifact "arc-spruce.invalid/artifact/ntru/artifact"
	"arc-spruce.invalid/artifact/ntru/keys"
)

func TestVerifyRejectsSignatureFromDifferentParamsDigest(t *testing.T) {
	params, err := ntruartifact.NewSystemParams(1024, 1017857, 6142)
	if err != nil {
		t.Fatal(err)
	}
	pk := &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: params.ParamsDigest,
		N:            params.N,
		Q:            "f8801",
		HCoeffs:      make([]int64, params.N),
	}
	if err := keys.BindPublicKey(pk); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(params, pk)
	if err != nil {
		t.Fatal(err)
	}
	foreign := *pk
	foreign.ParamsDigest = strings.Repeat("ab", 32)
	foreign.KeyID = ""
	foreign.HCoeffs = append([]int64(nil), pk.HCoeffs...)
	if err := keys.BindPublicKey(&foreign); err != nil {
		t.Fatal(err)
	}
	sig := keys.NewSignature()
	sig.Params.N = foreign.N
	sig.Params.Q = foreign.Q
	sig.Params.ParamsDigest = foreign.ParamsDigest
	sig.Hash.TCoeffs = make([]int64, foreign.N)
	sig.PublicKey.KeyID = foreign.KeyID
	sig.PublicKey.HCoeffs = append([]int64(nil), foreign.HCoeffs...)
	sig.Signature.S0 = make([]int64, foreign.N)
	sig.Signature.S1 = make([]int64, foreign.N)
	sig.Signature.S2 = make([]int64, foreign.N)
	sig.Signature.Norm.Passed = true
	sig.Signature.TrialsUsed = 1
	sig.Signature.MaxTrials = 1
	if err := keys.BindSignature(sig); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(sig, sig.Hash.TCoeffs); err == nil {
		t.Fatal("verified signature under a different params digest")
	}
}

func TestExpectedSignatureBindingsRejectTargetAndPublicKeyMismatch(t *testing.T) {
	pk := &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: strings.Repeat("ab", 32),
		N:            2,
		Q:            "11",
		HCoeffs:      []int64{0, 0},
	}
	if err := keys.BindPublicKey(pk); err != nil {
		t.Fatal(err)
	}
	sig := keys.NewSignature()
	sig.Params.N = 2
	sig.Params.Q = "11"
	sig.Params.ParamsDigest = pk.ParamsDigest
	sig.Hash.TCoeffs = []int64{0, 0}
	sig.PublicKey.KeyID = pk.KeyID
	sig.PublicKey.HCoeffs = append([]int64(nil), pk.HCoeffs...)
	sig.Signature.S0 = []int64{0, 0}
	sig.Signature.S1 = []int64{0, 0}
	sig.Signature.S2 = []int64{0, 0}
	sig.Signature.Norm.Passed = true
	sig.Signature.TrialsUsed = 1
	sig.Signature.MaxTrials = 1
	if err := keys.BindSignature(sig); err != nil {
		t.Fatal(err)
	}
	if err := validateExpectedSignatureBindings(sig, []int64{0, 0}, pk); err != nil {
		t.Fatalf("valid independent bindings: %v", err)
	}
	if err := validateExpectedSignatureBindings(sig, []int64{1, 0}, pk); err == nil {
		t.Fatal("accepted a different independently supplied target")
	}

	other := *pk
	other.KeyID = ""
	other.HCoeffs = []int64{1, 0}
	if err := keys.BindPublicKey(&other); err != nil {
		t.Fatal(err)
	}
	if err := validateExpectedSignatureBindings(sig, sig.Hash.TCoeffs, &other); err == nil {
		t.Fatal("accepted a different independently supplied public key")
	}
}

func TestVerifierRejectsSignatureAboveSystemBeta(t *testing.T) {
	params, err := ntruartifact.NewSystemParams(1024, 1017857, 1)
	if err != nil {
		t.Fatal(err)
	}
	public := &keys.PublicKey{
		Schema:       protocolid.NTRUKeySchema,
		ParamsDigest: params.ParamsDigest, N: params.N, Q: "f8801",
		HCoeffs: make([]int64, params.N),
	}
	if err := keys.BindPublicKey(public); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(params, public)
	if err != nil {
		t.Fatal(err)
	}

	signature := keys.NewSignature()
	signature.Params.N = params.N
	signature.Params.Q = public.Q
	signature.Params.ParamsDigest = params.ParamsDigest
	signature.Hash.TCoeffs = make([]int64, params.N)
	signature.PublicKey.KeyID = public.KeyID
	signature.PublicKey.HCoeffs = append([]int64(nil), public.HCoeffs...)
	signature.Signature.S0 = make([]int64, params.N)
	signature.Signature.S1 = make([]int64, params.N)
	signature.Signature.S1[0] = 2
	signature.Signature.S2 = make([]int64, params.N)
	signature.Signature.Norm.Passed = true
	signature.Signature.Norm.L2Est = 4
	signature.Signature.Norm.ResidualLinf = 0
	signature.Signature.TrialsUsed = 1
	signature.Signature.MaxTrials = 1
	if err := keys.BindSignature(signature); err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(signature, signature.Hash.TCoeffs); err == nil || !strings.Contains(err.Error(), "exceeds beta") {
		t.Fatalf("Verify above beta error=%v", err)
	}
}

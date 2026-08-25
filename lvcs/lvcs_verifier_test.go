package lvcs

import (
	"bytes"
	"reflect"
	"testing"

	decs "arc-spruce.invalid/artifact/decs"
)

func mustBuildResponsePolynomials(t testing.TB, prover *decs.Prover, gamma [][]uint64) [][]uint64 {
	t.Helper()
	rows, err := prover.BuildResponsePolynomials(gamma)
	if err != nil {
		t.Fatalf("build DECS response polynomials: %v", err)
	}
	return rows
}

func testGammaMatrix(t testing.TB, key *ProverKey, params decs.Params, modulus uint64) [][]uint64 {
	t.Helper()
	if modulus < 2 || params.Eta <= 0 || len(key.rows) == 0 {
		t.Fatalf("invalid gamma fixture dimensions eta=%d rows=%d modulus=%d", params.Eta, len(key.rows), modulus)
	}
	gamma := make([][]uint64, params.Eta)
	for row := range gamma {
		gamma[row] = make([]uint64, len(key.rows))
		for column := range gamma[row] {
			gamma[row][column] = uint64(1+row*len(key.rows)+column) % modulus
		}
	}
	return gamma
}

func TestPreparedVerifierOwnsTranscriptInputs(t *testing.T) {
	ringQ, prepared, key := newPreparedLVCSKey(t)
	params := decs.Params{Degree: 4, Eta: 2, TapeBytes: 16, HashBytes: 21}
	rootHash := append([]byte(nil), key.RootHash...)
	gamma := testGammaMatrix(t, key, params, ringQ.Modulus[0])
	responses := mustBuildResponsePolynomials(t, key.DecsProver, gamma)
	context := key.Context

	wantRootHash := append([]byte(nil), rootHash...)
	wantGamma := cloneUint64Rows(gamma)
	wantResponses := cloneUint64Rows(responses)
	verifier, err := NewPreparedVerifier(ringQ, len(key.rows), params, 3, prepared, context, VerifierTranscript{
		RootHash:            rootHash,
		Gamma:               gamma,
		ResponsePolynomials: responses,
	})
	if err != nil {
		t.Fatal(err)
	}
	opening, err := Open(key, []int{5})
	if err != nil {
		t.Fatal(err)
	}

	rootHash[0] ^= 0xff
	gamma[0][0] = (gamma[0][0] + 1) % ringQ.Modulus[0]
	responses[0][0] = (responses[0][0] + 1) % ringQ.Modulus[0]
	context.Salt[0] ^= 0xff

	if !bytes.Equal(verifier.rootHash, wantRootHash) {
		t.Fatal("verifier retained caller-owned root storage")
	}
	if !reflect.DeepEqual(verifier.gamma, wantGamma) {
		t.Fatal("verifier retained caller-owned gamma storage")
	}
	if !reflect.DeepEqual(verifier.responsePolynomials, wantResponses) {
		t.Fatal("verifier retained caller-owned response storage")
	}
	if !verifier.verifyDECSFormal(opening.DECSOpen, []int{5}) {
		t.Fatal("verifier retained caller-owned commitment context storage")
	}
}

func TestPreparedVerifierRejectsMalformedTranscript(t *testing.T) {
	ringQ, prepared, key := newPreparedLVCSKey(t)
	params := decs.Params{Degree: 4, Eta: 2, TapeBytes: 16, HashBytes: 21}
	gamma := testGammaMatrix(t, key, params, ringQ.Modulus[0])
	base := VerifierTranscript{
		RootHash:            append([]byte(nil), key.RootHash...),
		Gamma:               cloneUint64Rows(gamma),
		ResponsePolynomials: mustBuildResponsePolynomials(t, key.DecsProver, gamma),
	}
	cloneTranscript := func() VerifierTranscript {
		return VerifierTranscript{
			RootHash:            append([]byte(nil), base.RootHash...),
			Gamma:               cloneUint64Rows(base.Gamma),
			ResponsePolynomials: cloneUint64Rows(base.ResponsePolynomials),
		}
	}
	tests := []struct {
		name   string
		mutate func(*VerifierTranscript)
	}{
		{name: "root width", mutate: func(in *VerifierTranscript) { in.RootHash = in.RootHash[:len(in.RootHash)-1] }},
		{name: "gamma rows", mutate: func(in *VerifierTranscript) { in.Gamma = in.Gamma[:len(in.Gamma)-1] }},
		{name: "gamma columns", mutate: func(in *VerifierTranscript) { in.Gamma[0] = in.Gamma[0][:len(in.Gamma[0])-1] }},
		{name: "gamma modulus", mutate: func(in *VerifierTranscript) { in.Gamma[0][0] = ringQ.Modulus[0] }},
		{name: "response rows", mutate: func(in *VerifierTranscript) {
			in.ResponsePolynomials = in.ResponsePolynomials[:len(in.ResponsePolynomials)-1]
		}},
		{name: "response modulus", mutate: func(in *VerifierTranscript) { in.ResponsePolynomials[0][0] = ringQ.Modulus[0] }},
		{name: "response degree", mutate: func(in *VerifierTranscript) {
			in.ResponsePolynomials[0] = make([]uint64, params.Degree+2)
			in.ResponsePolynomials[0][params.Degree+1] = 1
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transcript := cloneTranscript()
			test.mutate(&transcript)
			if _, err := NewPreparedVerifier(ringQ, len(key.rows), params, 3, prepared, key.Context, transcript); err == nil {
				t.Fatal("accepted malformed verifier transcript")
			}
		})
	}
}

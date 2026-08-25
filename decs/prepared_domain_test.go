package decs

import (
	"bytes"
	"testing"

	swdomain "arc-spruce.invalid/artifact/internal/domain"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func TestPreparedDomainConstructorsBindIdentityAndVerify(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCommitmentContext(CommitmentRoleMain, 0x44)
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: 12289, NLeaves: 64, OmegaSize: 3, Ell: 2}, ctx.Identity, []byte("decs-prepared-equivalence"))
	if err != nil {
		t.Fatal(err)
	}
	rows := formalRowsForCommitTest(4, 7, ringQ.Modulus[0])
	params := Params{Degree: 7, Eta: 2, TapeBytes: 16, HashBytes: 21}
	viaPrepared, err := NewPreparedProver(ringQ, rows, params, prepared)
	if err != nil {
		t.Fatal(err)
	}
	masks := maskRowsForCommitTest(params.Eta, params.Degree, ringQ.Modulus[0])
	tapes := make([]byte, prepared.Len()*params.TapeBytes)
	for index := range tapes {
		tapes[index] = byte(index*31 + 7)
	}
	if err := viaPrepared.BindMaskPolynomials(masks); err != nil {
		t.Fatal(err)
	}
	viaPrepared.tapes = append([]byte(nil), tapes...)
	root := commitForTest(t, viaPrepared, ctx, CommitOptions{})
	preparedVerifier, err := NewPreparedVerifier(ringQ, len(rows), params, prepared, ctx)
	if err != nil {
		t.Fatal(err)
	}
	gamma, err := deriveGamma(ctx, root, params.Eta, len(rows), ringQ.Modulus[0])
	if err != nil {
		t.Fatal(err)
	}
	responseRows, err := viaPrepared.BuildResponsePolynomials(gamma)
	if err != nil {
		t.Fatal(err)
	}
	opening, err := viaPrepared.EvalOpen([]int{3, 17})
	if err != nil {
		t.Fatal(err)
	}
	if !preparedVerifier.VerifyEvalAtFormalHash(root, gamma, responseRows, opening, []int{3, 17}) {
		t.Fatal("prepared verifier rejected the matching opening")
	}
	wrongContext := ctx
	wrongContext.Identity.ProfileID = "bq96-32-speed"
	wrongContext.Identity.ManifestDigest = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := NewPreparedVerifier(ringQ, len(rows), params, prepared, wrongContext); err == nil {
		t.Fatal("prepared verifier accepted a different protocol identity")
	}
	identityBoundProver, err := NewPreparedProver(ringQ, rows, params, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityBoundProver.CommitWithOptions(wrongContext, CommitOptions{Entropy: bytes.NewReader(tapes)}); err == nil {
		t.Fatal("prepared prover accepted a different protocol identity")
	}

}

func TestPreparedDomainConstructorsRejectWrongModulus(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	identity := testCommitmentContext(CommitmentRoleMain, 1).Identity
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: 65537, NLeaves: 16, OmegaSize: 3, Ell: 2}, identity, []byte("wrong-modulus"))
	if err != nil {
		t.Fatal(err)
	}
	params := Params{Degree: 4, Eta: 1, TapeBytes: 16, HashBytes: 21}
	if _, err := NewPreparedProver(ringQ, [][]uint64{{1}}, params, prepared); err == nil {
		t.Fatal("prover accepted wrong prepared modulus")
	}
	if _, err := NewPreparedVerifier(ringQ, 1, params, prepared, testCommitmentContext(CommitmentRoleMain, 1)); err == nil {
		t.Fatal("verifier accepted wrong prepared modulus")
	}
}

func TestPreparedDomainConstructorsDoNotExposePreparedStorage(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCommitmentContext(CommitmentRoleMain, 2)
	prepared, err := swdomain.SamplePrepared(
		swdomain.Binding{Q: 12289, NLeaves: 16, OmegaSize: 3, Ell: 2},
		ctx.Identity,
		[]byte("prepared-domain-storage"),
	)
	if err != nil {
		t.Fatal(err)
	}
	want := prepared.At(0)
	params := Params{Degree: 4, Eta: 1, TapeBytes: 16, HashBytes: 21}
	prover, err := NewPreparedProver(ringQ, [][]uint64{{1, 2}}, params, prepared)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewPreparedVerifier(ringQ, 1, params, prepared, ctx)
	if err != nil {
		t.Fatal(err)
	}
	prover.points[0] = (want + 1) % ringQ.Modulus[0]
	verifier.points[0] = (want + 2) % ringQ.Modulus[0]
	if prepared.At(0) != want {
		t.Fatal("DECS constructor exposed prepared-domain backing storage")
	}
}

func TestPreparedProverOwnsFormalRows(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCommitmentContext(CommitmentRoleMain, 3)
	prepared := samplePreparedDomainForTest(t, ringQ.Modulus[0], 16, ctx, "formal-row-ownership")
	inputRows := [][]uint64{{1, 2, 3}}
	prover, err := NewPreparedProver(ringQ, inputRows, Params{Degree: 4, Eta: 1, TapeBytes: 16, HashBytes: 21}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	inputRows[0][0] = 99
	if prover.pFormal[0][0] != 1 {
		t.Fatal("prover retained caller-owned input coefficients")
	}
	masks := [][]uint64{{4, 5}}
	if err := prover.BindMaskPolynomials(masks); err != nil {
		t.Fatal(err)
	}
	masks[0][0] = 88
	if prover.mFormal[0][0] != 4 {
		t.Fatal("prover retained caller-owned mask coefficients")
	}
	tapes := make([]byte, prepared.Len()*16)
	if _, err := prover.CommitWithOptions(ctx, CommitOptions{Entropy: bytes.NewReader(tapes)}); err != nil {
		t.Fatal(err)
	}
	if prover.entropy != nil {
		t.Fatal("prover retained caller-owned entropy source after commitment")
	}
	wantSalt := prover.commitmentContext.Salt[0]
	ctx.Salt[0] ^= 0xff
	if prover.commitmentContext.Salt[0] != wantSalt {
		t.Fatal("prover retained caller-owned commitment salt")
	}
	if err := prover.BindMaskPolynomials([][]uint64{{7}}); err == nil {
		t.Fatal("prover accepted mask replacement after commitment")
	}
}

func TestValidateFormalRowsDegree(t *testing.T) {
	const q = uint64(12289)
	valid := [][]uint64{{1, 2, 3}, {4, 5, 6, q, 2 * q}, nil}
	if err := ValidateFormalRowsDegree(valid, 2, q); err != nil {
		t.Fatalf("rejected coefficients that vanish above degree: %v", err)
	}
	invalid := cloneFormalRows(valid)
	invalid[1][4]++
	if err := ValidateFormalRowsDegree(invalid, 2, q); err == nil {
		t.Fatal("accepted nonzero coefficient above degree")
	}
	if err := ValidateFormalRowsDegree(valid, -1, q); err == nil {
		t.Fatal("accepted negative degree")
	}
	if err := ValidateFormalRowsDegree(valid, 2, 0); err == nil {
		t.Fatal("accepted zero modulus")
	}
	if err := ValidateFormalRowsDegree(valid, int(^uint(0)>>1), q); err != nil {
		t.Fatalf("maximum int degree should accept short rows without overflow: %v", err)
	}
}

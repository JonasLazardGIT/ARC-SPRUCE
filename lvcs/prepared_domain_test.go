package lvcs

import (
	"bytes"
	"testing"

	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func newPreparedLVCSKey(t *testing.T) (*ring.Ring, *swdomain.Prepared, *ProverKey) {
	t.Helper()
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCommitmentContext(bytes.Repeat([]byte{0x35}, 32))
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: ringQ.Modulus[0], NLeaves: 16, OmegaSize: 3, Ell: 2}, ctx.Identity, []byte("lvcs-prepared-key"))
	if err != nil {
		t.Fatal(err)
	}
	rows := []RowInput{
		{Head: []uint64{1, 2, 3}, tail: []uint64{7, 8}},
		{Head: []uint64{12293, 5, 6}, tail: []uint64{9, 10}},
	}
	params := decs.Params{Degree: 4, Eta: 2, TapeBytes: 16, HashBytes: 21}
	_, key, err := Commit(
		ringQ, rows, CommitConfig{
			TailLength: 2,
			DECSParams: params,
			Layout: OracleLayout{
				Witness: LayoutSegment{Offset: 0, Count: len(rows)},
				Mask:    LayoutSegment{Offset: len(rows), Count: 0},
			},
		}, prepared, ctx,
		CommitOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.DecsProver.ReleaseTapes)
	return ringQ, prepared, key
}

func TestPreparedCommitAndExactOmegaHeadEvaluation(t *testing.T) {
	ringQ, prepared, key := newPreparedLVCSKey(t)
	if key.preparedDomain != prepared {
		t.Fatal("prepared identity was not retained")
	}
	points := prepared.CopyRange(0, prepared.Binding().OmegaSize)
	response, err := EvalOracle(ringQ, key, points)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]uint64{{1, 2, 3}, {4, 5, 6}}
	for rowIndex := range want {
		for pointIndex := range want[rowIndex] {
			if got := response.Witness[rowIndex][pointIndex]; got != want[rowIndex][pointIndex] {
				t.Fatalf("head[%d][%d]=%d want=%d", rowIndex, pointIndex, got, want[rowIndex][pointIndex])
			}
		}
	}
	response.Witness[0][0] = 999
	if key.rows[0].Head[0] != 1 {
		t.Fatal("EvalOracle exposed retained head storage")
	}

	// Reordering one point must take the generic polynomial path and preserve
	// the mathematically expected response.
	points[0], points[1] = points[1], points[0]
	evaluated, err := EvalOracle(ringQ, key, points)
	if err != nil {
		t.Fatal(err)
	}
	for rowIndex, coefficients := range key.rowPolyCoeffs {
		for pointIndex, point := range points {
			wantValue := evalPolyCoeffs(coefficients, point, ringQ.Modulus[0])
			if got := evaluated.Witness[rowIndex][pointIndex]; got != wantValue {
				t.Fatalf("evaluation[%d][%d]=%d want=%d", rowIndex, pointIndex, got, wantValue)
			}
		}
	}
}

func TestEvalOracleRequiresCoefficientRows(t *testing.T) {
	ringQ, prepared, key := newPreparedLVCSKey(t)
	key.rowPolyCoeffs[0] = nil
	points := prepared.CopyRange(0, prepared.Binding().OmegaSize)
	points[0], points[1] = points[1], points[0]
	if _, err := EvalOracle(ringQ, key, points); err == nil {
		t.Fatal("EvalOracle accepted a row without coefficient representation")
	}
}

func TestPreparedLVCSBindingMismatchRejected(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCommitmentContext(bytes.Repeat([]byte{1}, 32))
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: 12289, NLeaves: 16, OmegaSize: 4, Ell: 2}, ctx.Identity, []byte("lvcs-binding-mismatch"))
	if err != nil {
		t.Fatal(err)
	}
	params := decs.Params{Degree: 4, Eta: 1, TapeBytes: 16, HashBytes: 21}
	rows := []RowInput{{Head: []uint64{1, 2, 3}, tail: []uint64{4, 5}}}
	if _, _, err := Commit(ringQ, rows, CommitConfig{
		TailLength: 2,
		DECSParams: params,
		Layout: OracleLayout{
			Witness: LayoutSegment{Count: len(rows)},
			Mask:    LayoutSegment{Offset: len(rows)},
		},
	}, prepared, ctx, CommitOptions{}); err == nil {
		t.Fatal("commit accepted omega-size mismatch")
	}
	if _, err := NewPreparedVerifier(ringQ, 1, params, 3, prepared, ctx, VerifierTranscript{}); err == nil {
		t.Fatal("verifier accepted omega-size mismatch")
	}
}

func TestAuthenticatedDirectHeadOpaqueProvenance(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	identity := testCommitmentContext(bytes.Repeat([]byte{2}, 32)).Identity
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: 12289, NLeaves: 16, OmegaSize: 3, Ell: 2}, identity, []byte("authenticated-direct-head"))
	if err != nil {
		t.Fatal(err)
	}
	coefficients := []uint64{1, 2}
	head := make([]uint64, prepared.Binding().OmegaSize)
	for index := range head {
		head[index] = evalPolyCoeffs(coefficients, prepared.At(index), ringQ.Modulus[0])
	}
	input := RowInput{Head: head, PolyCoeffs: coefficients}
	authenticated, err := AuthenticateDirectRowHead(ringQ, prepared, input)
	if err != nil {
		t.Fatal(err)
	}
	normalizedCoefficients := trimCoeffsMod(authenticated.PolyCoeffs, ringQ.Modulus[0])
	if !directHeadProvenanceMatches(authenticated, normalizedCoefficients, prepared, 3) {
		t.Fatal("fresh authenticated row did not retain opaque provenance")
	}
	authenticated.Head[0]++
	if directHeadProvenanceMatches(authenticated, normalizedCoefficients, prepared, 3) {
		t.Fatal("head mutation did not invalidate opaque provenance")
	}
	input.Head[0] += ringQ.Modulus[0]
	if _, err := AuthenticateDirectRowHead(ringQ, prepared, input); err == nil {
		t.Fatal("accepted a noncanonical authenticated head")
	}
}

func TestUncheckedDirectHeadDoesNotEnterOmegaFastPath(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCommitmentContext(bytes.Repeat([]byte{3}, 32))
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: 12289, NLeaves: 16, OmegaSize: 3, Ell: 2}, ctx.Identity, []byte("untrusted-direct-head"))
	if err != nil {
		t.Fatal(err)
	}
	params := decs.Params{Degree: 4, Eta: 1, TapeBytes: 16, HashBytes: 21}
	rows := []RowInput{{Head: []uint64{100, 101, 102}, PolyCoeffs: []uint64{9, 1}}}
	if _, _, err := Commit(ringQ, rows, CommitConfig{
		TailLength: 2,
		DECSParams: params,
		Layout: OracleLayout{
			Witness: LayoutSegment{Count: len(rows)},
			Mask:    LayoutSegment{Offset: len(rows)},
		},
	}, prepared, ctx, CommitOptions{}); err == nil {
		t.Fatal("unchecked direct head bypassed polynomial consistency check")
	}
}

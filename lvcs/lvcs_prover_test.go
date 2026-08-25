package lvcs

import (
	"bytes"
	"testing"

	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func TestCommitDirectPolynomialChecksUnauthenticatedHead(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	q := ringQ.Modulus[0]
	ncols := 3
	ell := 2
	ctx := testCommitmentContext(bytes.Repeat([]byte{1}, 32))
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: q, NLeaves: 8, OmegaSize: ncols, Ell: ell}, ctx.Identity, []byte("trusted-head-test"))
	if err != nil {
		t.Fatalf("sample prepared domain: %v", err)
	}
	points := prepared.CopyPoints()
	coeffs := []uint64{7, 3, 11, 5, 2}
	head := make([]uint64, ncols)
	for i := 0; i < ncols; i++ {
		head[i] = evalPolyCoeffs(coeffs, points[i], q)
	}
	params := decs.Params{Degree: len(coeffs) - 1, Eta: 1, TapeBytes: 16, HashBytes: 16}
	if _, pk, err := Commit(ringQ, []RowInput{{
		Head:       head,
		PolyCoeffs: append([]uint64(nil), coeffs...),
	}}, CommitConfig{
		TailLength: ell,
		DECSParams: params,
		Layout: OracleLayout{
			Witness: LayoutSegment{Count: 1},
			Mask:    LayoutSegment{Offset: 1},
		},
	}, prepared, ctx, CommitOptions{}); err != nil {
		t.Fatalf("direct polynomial commit: %v", err)
	} else if len(pk.rows) != 1 || len(pk.rows[0].Head) != len(head) {
		t.Fatalf("unexpected committed row head shape")
	}

	badHead := append([]uint64(nil), head...)
	badHead[0] = (badHead[0] + 1) % q
	if _, _, err := Commit(ringQ, []RowInput{{
		Head:       badHead,
		PolyCoeffs: append([]uint64(nil), coeffs...),
	}}, CommitConfig{
		TailLength: ell,
		DECSParams: params,
		Layout: OracleLayout{
			Witness: LayoutSegment{Count: 1},
			Mask:    LayoutSegment{Offset: 1},
		},
	}, prepared, ctx, CommitOptions{}); err == nil {
		t.Fatalf("unchecked direct polynomial commit accepted mismatched head")
	}
}

func TestCommitBindsAndValidatesOracleLayout(t *testing.T) {
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatal(err)
	}
	const (
		ncols = 3
		ell   = 2
	)
	ctx := testCommitmentContext(bytes.Repeat([]byte{2}, 32))
	prepared, err := swdomain.SamplePrepared(
		swdomain.Binding{Q: ringQ.Modulus[0], NLeaves: 8, OmegaSize: ncols, Ell: ell},
		ctx.Identity,
		[]byte("layout-binding-test"),
	)
	if err != nil {
		t.Fatal(err)
	}
	rows := []RowInput{
		{Head: []uint64{1, 2, 3}, tail: []uint64{4, 5}},
		{Head: []uint64{6, 7, 8}, tail: []uint64{9, 10}},
	}
	params := decs.Params{Degree: ncols + ell - 1, Eta: 1, TapeBytes: 16, HashBytes: 16}
	invalid := []struct {
		name   string
		layout OracleLayout
	}{
		{name: "empty", layout: OracleLayout{}},
		{name: "negative", layout: OracleLayout{Witness: LayoutSegment{Offset: -1, Count: 1}}},
		{name: "witness overflow", layout: OracleLayout{Witness: LayoutSegment{Offset: 0, Count: 3}}},
		{name: "mask overflow", layout: OracleLayout{Witness: LayoutSegment{Count: 1}, Mask: LayoutSegment{Offset: 1, Count: 2}}},
		{name: "overlap", layout: OracleLayout{Witness: LayoutSegment{Count: 2}, Mask: LayoutSegment{Offset: 1, Count: 1}}},
		{name: "gap", layout: OracleLayout{Witness: LayoutSegment{Count: 1}, Mask: LayoutSegment{Offset: 2}}},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := Commit(ringQ, rows, CommitConfig{
				TailLength: ell,
				DECSParams: params,
				Layout:     test.layout,
			}, prepared, ctx, CommitOptions{})
			if err == nil {
				t.Fatal("Commit accepted an invalid oracle layout")
			}
		})
	}

	layout := OracleLayout{
		Witness: LayoutSegment{Offset: 0, Count: 1},
		Mask:    LayoutSegment{Offset: 1, Count: 1},
	}
	_, key, err := Commit(ringQ, rows, CommitConfig{
		TailLength: ell,
		DECSParams: params,
		Layout:     layout,
	}, prepared, ctx, CommitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.DecsProver.ReleaseTapes)
	layout.Witness.Count = 2
	if got := key.OracleLayout(); got.Witness.Count != 1 || got.Mask.Count != 1 {
		t.Fatalf("committed layout changed after caller mutation: %+v", got)
	}
	response, err := EvalOracle(ringQ, key, prepared.CopyRange(0, ncols))
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Witness) != 1 || len(response.Mask) != 1 {
		t.Fatalf("oracle response did not use committed layout: witness=%d mask=%d", len(response.Witness), len(response.Mask))
	}
}

package lvcs

import (
	"bytes"
	"reflect"
	"testing"

	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/modarith"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func (v *VerifierState) VerifyReducedEvaluation(in ReducedEvaluationInput) bool {
	_, ok := v.VerifyReducedEvaluationOpening(in)
	return ok
}

type reducedEvaluationFixture struct {
	vrf      *VerifierState
	bar      [][]uint64
	vhead    [][]uint64
	C        [][]uint64
	tail     []int
	openFull *decs.DECSOpening
	openTail *decs.DECSOpening
	meta     ReducedEvaluationMetadata
}

func TestVerifyReducedEvaluationAcceptsReducedOpening(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openTail, fx.meta.POmitCols))
	meta := fx.meta
	meta.POmitCols = nil
	meta.MOmitCols = nil
	if !fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        fx.C,
		Metadata: meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation rejected reduced opening")
	}
}

func TestVerifyReducedEvaluationDoesNotMutateOpening(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	opening := omitAllMColumnsForReducedEvaluationTest(
		omitPColumnsForReducedEvaluationTest(fx.openTail, fx.meta.POmitCols),
	)
	want := cloneOpeningForReducedEvaluationTest(opening)
	verified, ok := fx.vrf.VerifyReducedEvaluationOpening(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  opening,
		C:        fx.C,
		Metadata: fx.meta,
	})
	if !ok {
		t.Fatal("VerifyReducedEvaluationOpening rejected a valid opening")
	}
	if verified == opening {
		t.Fatal("VerifyReducedEvaluationOpening returned caller-owned storage")
	}
	if !reflect.DeepEqual(opening, want) {
		t.Fatal("VerifyReducedEvaluationOpening mutated its input")
	}
	if len(verified.Pvals) == 0 || len(verified.Pvals[0]) != verified.R {
		t.Fatal("verified opening does not contain reconstructed P rows")
	}
	if len(verified.Mvals) == 0 || len(verified.Mvals[0]) != verified.Eta {
		t.Fatal("verified opening does not contain reconstructed M rows")
	}
	verified.Pvals[0][0] ^= 1
	if !reflect.DeepEqual(opening, want) {
		t.Fatal("verified opening aliases caller-owned residue storage")
	}
}

func TestVerifyReducedEvaluationAcceptsModeAndRejectsMutation(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openTail, fx.meta.POmitCols))
	meta := fx.meta
	meta.Mode = ReducedEvaluationMode
	meta.POmitCols = nil
	meta.MOmitCols = nil
	input := ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        fx.C,
		Metadata: meta,
	}
	if !fx.vrf.VerifyReducedEvaluation(input) {
		t.Fatalf("VerifyReducedEvaluation rejected the supported mode")
	}

	input.Metadata.Mode = ReducedEvaluationMode + "-mutated"
	if fx.vrf.VerifyReducedEvaluation(input) {
		t.Fatalf("VerifyReducedEvaluation accepted a mutated mode")
	}
}

func TestVerifyReducedEvaluationRejectsSerializedMaskOpening(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openFull, fx.meta.POmitCols))
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        fx.C,
		Metadata: fx.meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted an opening with serialized mask rows")
	}
}

func TestVerifyReducedEvaluationRejectsWrongTailEntryCount(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	short := cloneOpeningForReducedEvaluationTest(fx.openTail)
	short.Indices = short.Indices[:1]
	short.Pvals = short.Pvals[:1]
	short.Mvals = short.Mvals[:1]
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(short, fx.meta.POmitCols))
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        fx.C,
		Metadata: fx.meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted wrong tail entry count")
	}
}

func TestVerifyReducedEvaluationRejectsSingularOmittedColumns(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openTail, fx.meta.POmitCols))
	badC := [][]uint64{
		{1, 0, 0, 0, 5, 7},
		{2, 0, 0, 0, 3, 4},
		{0, 0, 1, 0, 0, 0},
		{0, 0, 0, 1, 0, 0},
	}
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        badC,
		Metadata: fx.meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted singular omitted submatrix")
	}
}

func TestVerifyReducedEvaluationRejectsWrongOmitMetadata(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openTail, []int{0, 1, 2, 4}))
	meta := fx.meta
	meta.POmitCols = []int{0, 1, 2, 4}
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        fx.C,
		Metadata: meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted non-pivot omitted columns")
	}
}

func TestVerifyReducedEvaluationRejectsTamperedTargets(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openTail, fx.meta.POmitCols))
	vhead := cloneMatrixForReducedEvaluationTest(fx.vhead)
	vhead[0][0] ^= 1
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  cloneOpeningForReducedEvaluationTest(open),
		C:        fx.C,
		Metadata: fx.meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted tampered VHead")
	}
	bar := cloneMatrixForReducedEvaluationTest(fx.bar)
	bar[0][0] ^= 1
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     bar,
		Tail:     fx.tail,
		Opening:  cloneOpeningForReducedEvaluationTest(open),
		C:        fx.C,
		Metadata: fx.meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted tampered VBar")
	}
}

func TestVerifyReducedEvaluationRejectsMetadataMismatch(t *testing.T) {
	fx := newReducedEvaluationFixture(t)
	open := omitAllMColumnsForReducedEvaluationTest(omitPColumnsForReducedEvaluationTest(fx.openTail, fx.meta.POmitCols))
	meta := fx.meta
	meta.QueryCount++
	if fx.vrf.VerifyReducedEvaluation(ReducedEvaluationInput{
		VHead:    fx.vhead,
		VBar:     fx.bar,
		Tail:     fx.tail,
		Opening:  open,
		C:        fx.C,
		Metadata: meta,
	}) {
		t.Fatalf("VerifyReducedEvaluation accepted metadata query-count mismatch")
	}
}

func newReducedEvaluationFixture(t *testing.T) reducedEvaluationFixture {
	t.Helper()
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	q := ringQ.Modulus[0]
	ncols := 3
	ell := 2
	rows := []RowInput{
		{Head: []uint64{1, 2, 3}, tail: []uint64{7, 8}},
		{Head: []uint64{4, 5, 6}, tail: []uint64{9, 10}},
		{Head: []uint64{11, 12, 13}, tail: []uint64{14, 15}},
		{Head: []uint64{16, 17, 18}, tail: []uint64{19, 20}},
		{Head: []uint64{21, 22, 23}, tail: []uint64{24, 25}},
		{Head: []uint64{26, 27, 28}, tail: []uint64{29, 30}},
	}
	params := decs.Params{Degree: ncols + ell - 1, Eta: 2, TapeBytes: 16, HashBytes: 16}
	ctx := testCommitmentContext(bytes.Repeat([]byte{2}, 32))
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: q, NLeaves: 16, OmegaSize: ncols, Ell: ell}, ctx.Identity, []byte("reduced-evaluation-fixture"))
	if err != nil {
		t.Fatalf("sample prepared domain: %v", err)
	}
	root, pk, err := Commit(ringQ, rows, CommitConfig{
		TailLength: ell,
		DECSParams: params,
		Layout: OracleLayout{
			Witness: LayoutSegment{Offset: 0, Count: len(rows)},
			Mask:    LayoutSegment{Offset: len(rows), Count: 0},
		},
	}, prepared, ctx, CommitOptions{})
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	C := [][]uint64{
		{1, 0, 0, 0, 5, 7},
		{0, 1, 0, 0, 3, 4},
		{0, 0, 1, 0, 0, 0},
		{0, 0, 0, 1, 0, 0},
	}
	bar, err := EvaluateTailLinearForms(ringQ, pk, C)
	if err != nil {
		t.Fatalf("EvaluateTailLinearForms: %v", err)
	}
	vhead := make([][]uint64, len(C))
	for k := range C {
		vhead[k] = make([]uint64, ncols)
		for j, row := range rows {
			for c := 0; c < ncols; c++ {
				vhead[k][c] = modarith.MulAdd(vhead[k][c], C[k][j], row.Head[c], q)
			}
		}
	}
	tail := []int{ncols + ell, ncols + ell + 1}
	openIdx := []int{ncols, ncols + 1, tail[0], tail[1]}
	openResult, err := Open(pk, openIdx)
	if err != nil {
		t.Fatalf("Open full: %v", err)
	}
	open := openResult.DECSOpen
	openTailResult, err := Open(pk, tail)
	if err != nil {
		t.Fatalf("Open tail: %v", err)
	}
	openTail := openTailResult.DECSOpen
	gamma := testGammaMatrix(t, pk, params, q)
	rFormal := mustBuildResponsePolynomials(t, pk.DecsProver, gamma)
	vrf, err := NewPreparedVerifier(ringQ, len(rows), params, ncols, prepared, ctx, VerifierTranscript{
		RootHash:            root,
		Gamma:               gamma,
		ResponsePolynomials: rFormal,
	})
	if err != nil {
		t.Fatalf("NewPreparedVerifier: %v", err)
	}
	meta := ReducedEvaluationMetadata{
		Mode:             ReducedEvaluationMode,
		HeadDomainMode:   ReducedEvaluationHeadDomain,
		ReductionEnabled: true,
		NRows:            len(rows),
		NCols:            ncols,
		Theta:            2,
		WitnessLayers:    1,
		MaskRows:         ell,
		QueryCount:       len(C),
		VHeadRows:        len(vhead),
		VHeadCols:        ncols,
		VBarRows:         len(bar),
		VBarCols:         ell,
		POmitCols:        []int{0, 1, 2, 3},
	}
	return reducedEvaluationFixture{
		vrf:      vrf,
		bar:      bar,
		vhead:    vhead,
		C:        C,
		tail:     tail,
		openFull: open,
		openTail: openTail,
		meta:     meta,
	}
}

func omitPColumnsForReducedEvaluationTest(open *decs.DECSOpening, omit []int) *decs.DECSOpening {
	out := cloneOpeningForReducedEvaluationTest(open)
	omitSet := make(map[int]struct{}, len(omit))
	for _, col := range omit {
		omitSet[col] = struct{}{}
	}
	keep := make([]int, 0, out.R-len(omitSet))
	for col := 0; col < out.R; col++ {
		if _, drop := omitSet[col]; !drop {
			keep = append(keep, col)
		}
	}
	for i := range out.Pvals {
		row := make([]uint64, len(keep))
		for j, col := range keep {
			row[j] = out.Pvals[i][col]
		}
		out.Pvals[i] = row
	}
	out.PEncoding = decs.ResidueEncodingOmitColumns
	out.POmitCols = append([]int(nil), omit...)
	out.PColsEncoded = len(keep)
	return out
}

func omitAllMColumnsForReducedEvaluationTest(open *decs.DECSOpening) *decs.DECSOpening {
	out := cloneOpeningForReducedEvaluationTest(open)
	eta := out.Eta
	if eta <= 0 && len(out.Mvals) > 0 {
		eta = len(out.Mvals[0])
	}
	out.Eta = eta
	out.MEncoding = decs.ResidueEncodingOmitColumns
	out.MColsEncoded = 0
	out.Mvals = nil
	out.MvalsBits = nil
	out.MvalsBitWidth = 0
	out.MOmitCols = nil
	return out
}

func cloneOpeningForReducedEvaluationTest(open *decs.DECSOpening) *decs.DECSOpening {
	if open == nil {
		return nil
	}
	out := *open
	out.Indices = append([]int(nil), open.Indices...)
	out.IndexBits = append([]byte(nil), open.IndexBits...)
	out.Pvals = cloneMatrixForReducedEvaluationTest(open.Pvals)
	out.Mvals = cloneMatrixForReducedEvaluationTest(open.Mvals)
	out.PvalsBits = append([]byte(nil), open.PvalsBits...)
	out.MvalsBits = append([]byte(nil), open.MvalsBits...)
	out.POmitCols = append([]int(nil), open.POmitCols...)
	out.MOmitCols = append([]int(nil), open.MOmitCols...)
	out.Nodes = cloneBytesMatrixForReducedEvaluationTest(open.Nodes)
	out.Tapes = cloneBytesMatrixForReducedEvaluationTest(open.Tapes)
	return &out
}

func cloneMatrixForReducedEvaluationTest(mat [][]uint64) [][]uint64 {
	if mat == nil {
		return nil
	}
	out := make([][]uint64, len(mat))
	for i := range mat {
		out[i] = append([]uint64(nil), mat[i]...)
	}
	return out
}

func cloneBytesMatrixForReducedEvaluationTest(mat [][]byte) [][]byte {
	if mat == nil {
		return nil
	}
	out := make([][]byte, len(mat))
	for i := range mat {
		out[i] = append([]byte(nil), mat[i]...)
	}
	return out
}

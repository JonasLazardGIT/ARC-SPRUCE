package decs

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"testing"

	swdomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"github.com/tuneinsight/lattigo/v4/ring"
	"golang.org/x/crypto/sha3"
)

func testCommitmentContext(role CommitmentRole, saltByte byte) CommitmentContext {
	return CommitmentContext{
		Identity: protocolid.Binding{
			ProfileID:      "bq96-32-size",
			ManifestDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Phase:          protocolid.PhaseIssuance,
			Relation:       protocolid.RelationIntGenISIS,
			Layout:         protocolid.LayoutIntGenISISSemanticMessage,
		},
		Role: role,
		Salt: bytes.Repeat([]byte{saltByte}, 32),
	}
}

func samplePreparedDomainForTest(t testing.TB, q uint64, nLeaves int, ctx CommitmentContext, seed string) *swdomain.Prepared {
	t.Helper()
	prepared, err := swdomain.SamplePrepared(swdomain.Binding{Q: q, NLeaves: nLeaves, OmegaSize: 1, Ell: 1}, ctx.Identity, []byte(seed))
	if err != nil {
		t.Fatalf("sample prepared domain: %v", err)
	}
	return prepared
}

func makeFormalProverAndDomain(t *testing.T) (*Prover, *swdomain.Prepared) {
	t.Helper()
	ringQ, err := ring.NewRing(16, []uint64{12289})
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	const (
		degree    = 7
		rowCount  = 4
		maskCount = 2
		nLeaves   = 64
		tapeBytes = 16
	)
	prepared := samplePreparedDomainForTest(t, ringQ.Modulus[0], nLeaves, testCommitmentContext(CommitmentRoleMain, 0), "formal-prover")
	prover, err := NewPreparedProver(
		ringQ,
		formalRowsForCommitTest(rowCount, degree, ringQ.Modulus[0]),
		Params{Degree: degree, Eta: maskCount, TapeBytes: tapeBytes, HashBytes: 21},
		prepared,
	)
	if err != nil {
		t.Fatalf("new initialized prover: %v", err)
	}
	if err := prover.BindMaskPolynomials(maskRowsForCommitTest(maskCount, degree, ringQ.Modulus[0])); err != nil {
		t.Fatalf("bind mask polynomials: %v", err)
	}
	prover.tapes = make([]byte, nLeaves*tapeBytes)
	for i := range prover.tapes {
		prover.tapes[i] = byte((i*37 + 11) & 0xff)
	}
	return prover, prepared
}

func makeFormalProver(t *testing.T) *Prover {
	t.Helper()
	prover, _ := makeFormalProverAndDomain(t)
	return prover
}

func commitForTest(t *testing.T, prover *Prover, ctx CommitmentContext, opts CommitOptions) []byte {
	t.Helper()
	root, err := prover.CommitWithOptions(ctx, opts)
	if err != nil {
		t.Fatalf("CommitWithOptions: %v", err)
	}
	return root
}

func cloneOpening(open *DECSOpening) *DECSOpening {
	if open == nil {
		return nil
	}
	out := *open
	out.Indices = append([]int(nil), open.Indices...)
	out.IndexBits = append([]byte(nil), open.IndexBits...)
	out.Pvals = cloneUint64Rows(open.Pvals)
	out.Mvals = cloneUint64Rows(open.Mvals)
	out.PvalsBits = append([]byte(nil), open.PvalsBits...)
	out.MvalsBits = append([]byte(nil), open.MvalsBits...)
	out.POmitCols = append([]int(nil), open.POmitCols...)
	out.MOmitCols = append([]int(nil), open.MOmitCols...)
	out.Nodes = cloneByteRows(open.Nodes)
	out.Tapes = cloneByteRows(open.Tapes)
	return &out
}

func cloneUint64Rows(rows [][]uint64) [][]uint64 {
	out := make([][]uint64, len(rows))
	for i := range rows {
		out[i] = append([]uint64(nil), rows[i]...)
	}
	return out
}

func cloneByteRows(rows [][]byte) [][]byte {
	out := make([][]byte, len(rows))
	for i := range rows {
		out[i] = append([]byte(nil), rows[i]...)
	}
	return out
}

func TestFormalCommitModesMatchWithFixedIndependentTapes(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 7)
	serial := makeFormalProver(t)
	serialRoot := commitForTest(t, serial, ctx, CommitOptions{forceScalarFormalEval: true, WorkerCount: 1})
	combined := makeFormalProver(t)
	combinedRoot := commitForTest(t, combined, ctx, CommitOptions{WorkerCount: 3})
	if !bytes.Equal(serialRoot, combinedRoot) {
		t.Fatalf("roots differ by evaluation mode: scalar=%x combined=%x", serialRoot, combinedRoot)
	}
	serialOpen, err := serial.EvalOpen([]int{3, 17, 42})
	if err != nil {
		t.Fatal(err)
	}
	combinedOpen, err := combined.EvalOpen([]int{3, 17, 42})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(serialOpen, combinedOpen) {
		t.Fatal("openings differ by evaluation mode")
	}
}

func TestOpeningSelectiveTapesAndStrictVerification(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 9)
	prover, prepared := makeFormalProverAndDomain(t)
	root := commitForTest(t, prover, ctx, CommitOptions{})
	if len(root) != prover.params.HashBytes {
		t.Fatalf("full root width=%d want=%d", len(root), prover.params.HashBytes)
	}
	indices := []int{3, 17, 42}
	open, err := prover.EvalOpen(indices)
	if err != nil {
		t.Fatalf("EvalOpen: %v", err)
	}
	if open.Role != ctx.Role || open.TapeBytes != prover.params.TapeBytes {
		t.Fatalf("unexpected opening metadata: role=%q tapeBytes=%d", open.Role, open.TapeBytes)
	}
	if len(open.Tapes) != len(indices) {
		t.Fatalf("opening tapes=%d want=%d", len(open.Tapes), len(indices))
	}
	for i, idx := range indices {
		if !bytes.Equal(open.Tapes[i], prover.tapeAt(idx)) {
			t.Fatalf("opening tape[%d] is not leaf %d tape", i, idx)
		}
	}
	gamma, err := deriveGamma(ctx, root, prover.params.Eta, prover.rowCount(), prover.ringQ.Modulus[0])
	if err != nil {
		t.Fatal(err)
	}
	rRows, err := prover.BuildResponsePolynomials(gamma)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewPreparedVerifier(prover.ringQ, prover.rowCount(), prover.params, prepared, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !verifier.VerifyEvalAtFormalHash(root, gamma, rRows, open, indices) {
		t.Fatal("baseline opening rejected")
	}

	tests := map[string]func(*DECSOpening){
		"missing tape":    func(op *DECSOpening) { op.Tapes = op.Tapes[:len(op.Tapes)-1] },
		"extra tape":      func(op *DECSOpening) { op.Tapes = append(op.Tapes, bytes.Repeat([]byte{1}, op.TapeBytes)) },
		"short tape":      func(op *DECSOpening) { op.Tapes[0] = op.Tapes[0][:op.TapeBytes-1] },
		"long tape":       func(op *DECSOpening) { op.Tapes[0] = append(op.Tapes[0], 0) },
		"changed tape":    func(op *DECSOpening) { op.Tapes[0][0] ^= 1 },
		"wrong role":      func(op *DECSOpening) { op.Role = CommitmentRole("wrong") },
		"mixed indices":   func(op *DECSOpening) { op.IndexBits = []byte{0} },
		"missing node":    func(op *DECSOpening) { op.Nodes = op.Nodes[:len(op.Nodes)-1] },
		"surplus node":    func(op *DECSOpening) { op.Nodes = append(op.Nodes, append([]byte(nil), op.Nodes[0]...)) },
		"changed node":    func(op *DECSOpening) { op.Nodes[0][0] ^= 1 },
		"non-canonical P": func(op *DECSOpening) { op.Pvals[0][0] = prover.ringQ.Modulus[0] },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			tampered := cloneOpening(open)
			mutate(tampered)
			if verifier.VerifyEvalAtFormalHash(root, gamma, rRows, tampered, indices) {
				t.Fatalf("accepted %s", name)
			}
		})
	}

	wrongSaltVerifier, err := NewPreparedVerifier(prover.ringQ, prover.rowCount(), prover.params, prepared, testCommitmentContext(CommitmentRoleMain, 10))
	if err != nil {
		t.Fatal(err)
	}
	if wrongSaltVerifier.VerifyEvalAtFormalHash(root, gamma, rRows, open, indices) {
		t.Fatal("accepted opening under changed salt")
	}
	if verifier.VerifyEvalAtFormalHash(root[:16], gamma, rRows, open, indices) {
		t.Fatal("accepted truncated root")
	}

	packed := cloneOpening(open)
	if err := PackOpening(packed, OpeningPackOptions{NLeaves: len(prover.points), FieldBitWidth: 14}); err != nil {
		t.Fatal(err)
	}
	if len(packed.Tapes) != len(indices) {
		t.Fatalf("packing discarded selective tapes")
	}
	if !verifier.VerifyEvalAtFormalHash(root, gamma, rRows, packed, indices) {
		t.Fatal("packed opening rejected")
	}
}

func TestSaltAndTapeChangeRoot(t *testing.T) {
	base := makeFormalProver(t)
	root := commitForTest(t, base, testCommitmentContext(CommitmentRoleMain, 1), CommitOptions{})
	changedSalt := makeFormalProver(t)
	saltRoot := commitForTest(t, changedSalt, testCommitmentContext(CommitmentRoleMain, 2), CommitOptions{})
	changedTape := makeFormalProver(t)
	changedTape.tapes[0] ^= 1
	tapeRoot := commitForTest(t, changedTape, testCommitmentContext(CommitmentRoleMain, 1), CommitOptions{})
	if bytes.Equal(root, saltRoot) || bytes.Equal(root, tapeRoot) {
		t.Fatal("root did not bind salt and tape independently")
	}
}

func TestContextRequiresAndBindsExactIdentity(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x33)
	bad := ctx
	bad.Identity.ManifestDigest = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("incomplete transcript identity was accepted")
	}
	tape := bytes.Repeat([]byte{7}, 16)
	goodHash, err := hashLeafWith(sha3.NewShake256(), ctx, 9, 11, 12289, []uint64{1}, []uint64{2}, tape, 21)
	if err != nil {
		t.Fatal(err)
	}
	changed := ctx
	changed.Identity.Phase = protocolid.PhaseShowing
	badHash, err := hashLeafWith(sha3.NewShake256(), changed, 9, 11, 12289, []uint64{1}, []uint64{2}, tape, 21)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(goodHash, badHash) {
		t.Fatal("leaf encoder did not bind the exact transcript identity")
	}
}

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestTapeAllocationEntropyAndRelease(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 3)
	prover := makeFormalProver(t)
	prover.tapes = nil
	if _, err := prover.CommitWithOptions(ctx, CommitOptions{Entropy: failingEntropyReader{}}); err == nil {
		t.Fatal("accepted failing tape entropy source")
	}
	prover = makeFormalProver(t)
	prover.tapes = nil
	if err := prover.ensureTapes(len(prover.points)*prover.params.TapeBytes - 1); err == nil {
		t.Fatal("ignored configured tape allocation limit")
	}
	prover = makeFormalProver(t)
	commitForTest(t, prover, ctx, CommitOptions{})
	prover.ReleaseTapes()
	if _, err := prover.EvalOpen([]int{1}); err == nil {
		t.Fatal("opened after private tapes were released")
	}
}

func TestEvalOpenRejectsDuplicateAndInvalidIndices(t *testing.T) {
	prover := makeFormalProver(t)
	commitForTest(t, prover, testCommitmentContext(CommitmentRoleMain, 4), CommitOptions{})
	for _, indices := range [][]int{nil, {1, 1}, {2, 1}, {-1}, {len(prover.points)}} {
		if _, err := prover.EvalOpen(indices); err == nil {
			t.Fatalf("accepted malformed indices %v", indices)
		}
	}
}

func TestBuildResponsePolynomialsRejectsMalformedInputs(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 5)
	uncommitted := makeFormalProver(t)
	if _, err := uncommitted.BuildResponsePolynomials(make([][]uint64, uncommitted.params.Eta)); err == nil {
		t.Fatal("built response polynomials before commitment")
	}

	prover := makeFormalProver(t)
	root := commitForTest(t, prover, ctx, CommitOptions{})
	q := prover.ringQ.Modulus[0]
	gamma, err := deriveGamma(ctx, root, prover.params.Eta, prover.rowCount(), q)
	if err != nil {
		t.Fatal(err)
	}
	malformed := []struct {
		name  string
		gamma [][]uint64
	}{
		{name: "missing row", gamma: cloneFormalRows(gamma[:len(gamma)-1])},
		{name: "short row", gamma: func() [][]uint64 {
			out := cloneFormalRows(gamma)
			out[0] = out[0][:len(out[0])-1]
			return out
		}()},
		{name: "noncanonical residue", gamma: func() [][]uint64 {
			out := cloneFormalRows(gamma)
			out[0][0] = q
			return out
		}()},
	}
	for _, test := range malformed {
		t.Run(test.name, func(t *testing.T) {
			if _, err := prover.BuildResponsePolynomials(test.gamma); err == nil {
				t.Fatal("accepted malformed Gamma")
			}
		})
	}

	wantP := prover.pFormal[0][0]
	prover.pFormal[0][0] = q
	if _, err := prover.BuildResponsePolynomials(gamma); err == nil {
		t.Fatal("accepted noncanonical committed P coefficient")
	}
	prover.pFormal[0][0] = wantP
	wantM := append([]uint64(nil), prover.mFormal[0]...)
	prover.mFormal[0] = append(prover.mFormal[0], make([]uint64, prover.params.Degree+2-len(prover.mFormal[0]))...)
	prover.mFormal[0][prover.params.Degree+1] = 1
	if _, err := prover.BuildResponsePolynomials(gamma); err == nil {
		t.Fatal("accepted mask polynomial above the configured degree")
	}
	prover.mFormal[0] = wantM
}

func TestTapeAllocationCapAndCheckedMultiplication(t *testing.T) {
	if defaultMaxTapeBufferBytes != 64<<20 {
		t.Fatalf("default tape cap=%d want=%d", defaultMaxTapeBufferBytes, 64<<20)
	}
	overCap := &Prover{
		params:  Params{TapeBytes: 16},
		nLeaves: defaultMaxTapeBufferBytes/16 + 1,
	}
	if err := overCap.ensureTapes(0); err == nil {
		t.Fatal("accepted tape buffer above the locked 64 MiB cap")
	}
	maxInt := int(^uint(0) >> 1)
	overflow := &Prover{
		params:  Params{TapeBytes: 16},
		nLeaves: maxInt/16 + 1,
	}
	if err := overflow.ensureTapes(0); err == nil {
		t.Fatal("accepted overflowing tape buffer multiplication")
	}
}

func TestFullUint64LeafIndicesAndCanonicalMerklePositions(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 6)
	tape := bytes.Repeat([]byte{3}, 16)
	leaf65535, err := hashLeaf(ctx, 65535, 7, 12289, []uint64{1}, []uint64{2}, tape, 16)
	if err != nil {
		t.Fatal(err)
	}
	leaf65536, err := hashLeaf(ctx, 65536, 7, 12289, []uint64{1}, []uint64{2}, tape, 16)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(leaf65535, leaf65536) {
		t.Fatal("leaf hash truncated uint64 index at 16 bits")
	}
	leaves := make([][]byte, 65537)
	zeroLeaf := bytes.Repeat([]byte{0xa5}, 16)
	for i := range leaves {
		leaves[i] = zeroLeaf
	}
	leaves[65535] = leaf65535
	leaves[65536] = leaf65536
	tree, err := buildMerkleTreeReferenceForTest(ctx, leaves, 16)
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{65535, 65536} {
		path, pathErr := tree.exactPathNodes(idx)
		if pathErr != nil {
			t.Fatal(pathErr)
		}
		if !verifyMerklePathReferenceForTest(ctx, len(leaves), idx, leaves[idx], path, tree.rootHashCopy()) {
			t.Fatalf("Merkle path rejected large index %d", idx)
		}
	}
}

func TestPackedIndicesPreserveUintBoundaries(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	indices := []int{65535, 65536, maxInt}
	open := &DECSOpening{Indices: append([]int(nil), indices...)}
	open.packTailIndicesFixed(strconv.IntSize - 1)
	if err := validateOpeningIndexEncoding(open); err != nil {
		t.Fatalf("validate packed boundary indices: %v", err)
	}
	if got := open.AllIndices(); !reflect.DeepEqual(got, indices) {
		t.Fatalf("packed boundary indices=%v want=%v", got, indices)
	}
}

package decs

import (
	"bytes"
	"fmt"
	"reflect"
	"runtime"
	"testing"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func formalRowsForCommitTest(rowCount int, degree int, mod uint64) [][]uint64 {
	rows := make([][]uint64, rowCount)
	for i := 0; i < rowCount; i++ {
		row := make([]uint64, degree+1)
		for j := range row {
			row[j] = uint64((i*17 + j*29 + 1) % int(mod))
		}
		rows[i] = row
	}
	return rows
}

func maskRowsForCommitTest(maskCount int, degree int, mod uint64) [][]uint64 {
	rows := make([][]uint64, maskCount)
	for i := 0; i < maskCount; i++ {
		row := make([]uint64, degree+1)
		for j := range row {
			row[j] = uint64((i*13 + j*31 + 7) % int(mod))
		}
		rows[i] = row
	}
	return rows
}

func makeDeterministicFormalProver(t testing.TB) *Prover {
	t.Helper()
	ringQ, err := ring.NewRing(1024, []uint64{1017857})
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	const (
		degree    = 32
		rowCount  = 12
		maskCount = 5
		nLeaves   = 256
	)
	mod := ringQ.Modulus[0]
	prepared := samplePreparedDomainForTest(t, mod, nLeaves, testCommitmentContext(CommitmentRoleMain, 0), "parallel-commit")
	prover, err := NewPreparedProver(
		ringQ,
		formalRowsForCommitTest(rowCount, degree, mod),
		Params{Degree: degree, Eta: maskCount, TapeBytes: 16, HashBytes: 16},
		prepared,
	)
	if err != nil {
		t.Fatalf("new prover: %v", err)
	}
	if err := prover.BindMaskPolynomials(maskRowsForCommitTest(maskCount, degree, mod)); err != nil {
		t.Fatalf("bind mask polynomials: %v", err)
	}
	prover.tapes = make([]byte, prover.nLeaves*prover.params.TapeBytes)
	for i := range prover.tapes {
		prover.tapes[i] = byte(17 + i)
	}
	return prover
}

func TestCommitDeterministicAcrossParallelism(t *testing.T) {
	old := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(old)

	prSerial := makeDeterministicFormalProver(t)
	runtime.GOMAXPROCS(1)
	ctx := testCommitmentContext(CommitmentRoleMain, 21)
	rootSerial, err := prSerial.CommitWithOptions(ctx, CommitOptions{})
	if err != nil {
		t.Fatalf("serial commit: %v", err)
	}
	openSerial, err := prSerial.EvalOpen([]int{3, 17, 42})
	if err != nil {
		t.Fatalf("serial opening: %v", err)
	}

	prParallel := makeDeterministicFormalProver(t)
	parallelProcs := old
	if parallelProcs < 2 {
		parallelProcs = 2
	}
	runtime.GOMAXPROCS(parallelProcs)
	rootParallel, err := prParallel.CommitWithOptions(ctx, CommitOptions{})
	if err != nil {
		t.Fatalf("parallel commit: %v", err)
	}
	openParallel, err := prParallel.EvalOpen([]int{3, 17, 42})
	if err != nil {
		t.Fatalf("parallel opening: %v", err)
	}

	if !bytes.Equal(rootSerial, rootParallel) {
		t.Fatalf("root mismatch: serial=%x parallel=%x", rootSerial, rootParallel)
	}
	if !reflect.DeepEqual(openSerial, openParallel) {
		t.Fatalf("opening mismatch between serial and parallel commit")
	}
}

func TestCommitDynamicChunksPreserveRootAndOpening(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 23)
	baseline := makeDeterministicFormalProver(t)
	wantRoot, err := baseline.CommitWithOptions(ctx, CommitOptions{
		WorkerCount: 4,
	})
	if err != nil {
		t.Fatalf("baseline commit: %v", err)
	}
	wantOpening, err := baseline.EvalOpen([]int{0, 1, 63, 127, 255})
	if err != nil {
		t.Fatalf("baseline opening: %v", err)
	}
	for _, scalar := range []bool{true, false} {
		for _, chunkLeaves := range []int{1, 7, 32, 257} {
			name := fmt.Sprintf("scalar-%t/chunk-%d", scalar, chunkLeaves)
			t.Run(name, func(t *testing.T) {
				candidate := makeDeterministicFormalProver(t)
				gotRoot, err := candidate.CommitWithOptions(ctx, CommitOptions{
					forceScalarFormalEval: scalar,
					WorkerCount:           4,
					ChunkLeaves:           chunkLeaves,
				})
				if err != nil {
					t.Fatalf("dynamic commit: %v", err)
				}
				gotOpening, err := candidate.EvalOpen([]int{0, 1, 63, 127, 255})
				if err != nil {
					t.Fatalf("dynamic opening: %v", err)
				}
				if !bytes.Equal(gotRoot, wantRoot) {
					t.Fatalf("root mismatch: got=%x want=%x", gotRoot, wantRoot)
				}
				if !reflect.DeepEqual(gotOpening, wantOpening) {
					t.Fatal("opening mismatch")
				}
			})
		}
	}
}

func TestCommitRejectsInvalidDynamicChunk(t *testing.T) {
	prover := makeDeterministicFormalProver(t)
	if _, err := prover.CommitWithOptions(testCommitmentContext(CommitmentRoleMain, 24), CommitOptions{ChunkLeaves: -1}); err == nil {
		t.Fatal("expected negative chunk size rejection")
	}
}

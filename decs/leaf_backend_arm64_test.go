//go:build darwin && arm64 && cgo && spruce_arm64_native

package decs

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v4/ring"
	"golang.org/x/crypto/sha3"
)

type nativeEvidenceRecorder struct {
	metadata map[string]string
	counters map[string]int64
}

func (r *nativeEvidenceRecorder) RecordDuration(string, time.Duration) {}
func (r *nativeEvidenceRecorder) RecordMetadata(key, value string) {
	if r.metadata == nil {
		r.metadata = make(map[string]string)
	}
	r.metadata[key] = value
}
func (r *nativeEvidenceRecorder) RecordCount(label string, value int64) {
	if r.counters == nil {
		r.counters = make(map[string]int64)
	}
	r.counters[label] += value
}

func TestNativeSHAKE256x4MatchesGo(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x51)
	prefix, err := leafFramePrefix(ctx)
	if err != nil {
		t.Fatal(err)
	}
	builder, err := newExactMerkleBuilder(ctx, 45573, 32, 1)
	if err != nil {
		t.Fatal(err)
	}
	realLeafFrameLength := len(prefix) + 24 + 4 + 8*400 + 4 + 8*43 + 4 + 17
	realPositionalFrameLength := len(builder.leafFramePrefix) + 64
	lengths := []int{0, 1, 135, 136, 137, realLeafFrameLength, realPositionalFrameLength, 4097}
	for _, length := range lengths {
		for _, offset := range []int{0, 1, 7} {
			t.Run(fmt.Sprintf("len-%d/offset-%d", length, offset), func(t *testing.T) {
				var inputs [4][]byte
				for lane := range inputs {
					inputs[lane] = make([]byte, length)
					for i := range inputs[lane] {
						inputs[lane][i] = byte(17*lane + 29*i + length)
					}
				}
				got, err := nativeSHAKE256x4ForTest(inputs, offset)
				if err != nil {
					t.Fatal(err)
				}
				for lane := range inputs {
					want := make([]byte, 32)
					shake := sha3.NewShake256()
					_, _ = shake.Write(inputs[lane])
					_, _ = shake.Read(want)
					if !bytes.Equal(got[lane][:], want) {
						t.Fatalf("lane %d mismatch: got=%x want=%x", lane, got[lane], want)
					}
				}
			})
		}
	}
}

func TestNativeSHAKE256EmptyKnownAnswer(t *testing.T) {
	got, err := nativeSHAKE256x4ForTest([4][]byte{{}, {}, {}, {}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
	if err != nil {
		t.Fatal(err)
	}
	for lane := range got {
		if !bytes.Equal(got[lane][:], want) {
			t.Fatalf("lane %d KAT mismatch: got=%x want=%x", lane, got[lane], want)
		}
	}
}

func TestNativeSHAKE256x4MaintainedOutputWidths(t *testing.T) {
	for _, outputLen := range []int{16, 21, 32, 33, 37, 49, 64} {
		for _, inputLen := range []int{0, 135, 136, 137, 4097} {
			t.Run(fmt.Sprintf("output-%d/input-%d", outputLen, inputLen), func(t *testing.T) {
				var inputs [4][]byte
				for lane := range inputs {
					inputs[lane] = make([]byte, inputLen)
					for i := range inputs[lane] {
						inputs[lane][i] = byte(31*lane + 17*i + outputLen)
					}
				}
				got, err := nativeSHAKE256x4OutputForTest(inputs, 3, outputLen)
				if err != nil {
					t.Fatal(err)
				}
				for lane := range inputs {
					want := make([]byte, outputLen)
					shake := sha3.NewShake256()
					_, _ = shake.Write(inputs[lane])
					_, _ = shake.Read(want)
					if !bytes.Equal(got[lane], want) {
						t.Fatalf("lane %d mismatch: got=%x want=%x", lane, got[lane], want)
					}
				}
			})
		}
	}
}

func TestNativeFormalEvaluationMatchesScalarRandomized(t *testing.T) {
	rng := rand.New(rand.NewSource(0x5eedc0de))
	const modulus = uint64(intGenISISNativeModulus)
	red := newModReducer64(modulus)
	for _, rowCount := range []int{1, 17, 443} {
		for _, degreeCount := range []int{1, 33, 65, 128} {
			t.Run(fmt.Sprintf("rows-%d/degrees-%d", rowCount, degreeCount), func(t *testing.T) {
				coefficients := make([]uint32, rowCount*degreeCount)
				for i := range coefficients {
					coefficients[i] = uint32(rng.Uint64() % modulus)
				}
				points := [4]uint64{rng.Uint64(), rng.Uint64(), rng.Uint64(), rng.Uint64()}
				got, err := nativeFormalEval4ForTest(points, uint32(modulus), coefficients, rowCount, degreeCount)
				if err != nil {
					t.Fatal(err)
				}
				plan := formalEvalPlan{rowCount: rowCount, maxDeg: degreeCount - 1, nnz: rowCount * degreeCount, coeffs: make([]uint64, len(coefficients)), dotSafe: true}
				for i, coefficient := range coefficients {
					plan.coeffs[i] = uint64(coefficient)
				}
				for lane, point := range points {
					powers := make([]uint64, degreeCount)
					want := make([]uint64, rowCount)
					computeFormalEvalPowers(powers, point, red)
					plan.evalIntoPowers(want, red, powers)
					for row, value := range want {
						if got[lane*rowCount+row] != uint32(value) {
							t.Fatalf("lane=%d row=%d got=%d want=%d", lane, row, got[lane*rowCount+row], value)
						}
					}
				}
			})
		}
	}
}

func makeNativeDifferentialProver(t testing.TB, nLeaves int) *Prover {
	return makeNativeDifferentialProverWithWidths(t, nLeaves, 32, 17)
}

func makeNativeDifferentialProverWithWidths(t testing.TB, nLeaves, hashBytes, tapeBytes int) *Prover {
	t.Helper()
	ringQ, err := ring.NewRing(1024, []uint64{intGenISISNativeModulus})
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	const degree = 64
	ctx := testCommitmentContext(CommitmentRoleMain, 0x51)
	prepared := samplePreparedDomainForTest(t, ringQ.Modulus[0], nLeaves, ctx, "native-leaf-differential")
	prover, err := NewPreparedProver(
		ringQ, formalRowsForCommitTest(12, degree, ringQ.Modulus[0]),
		Params{Degree: degree, Eta: 5, TapeBytes: tapeBytes, HashBytes: hashBytes}, prepared,
	)
	if err != nil {
		t.Fatalf("new native differential prover: %v", err)
	}
	if err := prover.BindMaskPolynomials(maskRowsForCommitTest(5, degree, ringQ.Modulus[0])); err != nil {
		t.Fatalf("bind masks: %v", err)
	}
	prover.tapes = make([]byte, nLeaves*prover.params.TapeBytes)
	for i := range prover.tapes {
		prover.tapes[i] = byte(11 + i*37)
	}
	return prover
}

func TestNativeLeafCommitMatchesScalarAcrossPresetWidths(t *testing.T) {
	tests := []struct {
		name                 string
		hashBytes, tapeBytes int
	}{
		{"bq96-q32", 21, 17},
		{"bq96-q96", 37, 25},
		{"wf128", 32, 17},
		{"bq128-q64", 33, 25},
		{"bq128-q128", 49, 33},
	}
	ctx := testCommitmentContext(CommitmentRoleMain, 0x53)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			baseline := makeNativeDifferentialProverWithWidths(t, 259, tc.hashBytes, tc.tapeBytes)
			wantRoot := commitForTest(t, baseline, ctx, CommitOptions{forceScalarFormalEval: true, WorkerCount: 15, ChunkLeaves: 256})
			wantOpening, err := baseline.EvalOpen([]int{0, 1, 128, 258})
			if err != nil {
				t.Fatal(err)
			}
			candidate := makeNativeDifferentialProverWithWidths(t, 259, tc.hashBytes, tc.tapeBytes)
			recorder := &nativeEvidenceRecorder{}
			gotRoot := commitForTest(t, candidate, ctx, CommitOptions{WorkerCount: 15, ChunkLeaves: 256, PhaseRecorder: recorder})
			gotOpening, err := candidate.EvalOpen([]int{0, 1, 128, 258})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotRoot, wantRoot) || !reflect.DeepEqual(gotOpening, wantOpening) {
				t.Fatal("native root or opening differs from scalar reference")
			}
			if len(gotRoot) != tc.hashBytes || recorder.counters["decs.fallback_commits"] != 0 || recorder.counters["decs.native_batches"] == 0 {
				t.Fatalf("unexpected native evidence: root=%d metadata=%v counters=%v", len(gotRoot), recorder.metadata, recorder.counters)
			}
		})
	}
}

func makeNativeRowMajorProver(t testing.TB, nLeaves int) *Prover {
	t.Helper()
	ringQ, err := ring.NewRing(1024, []uint64{intGenISISNativeModulus})
	if err != nil {
		t.Fatal(err)
	}
	const degree = 64
	rows := formalRowsForCommitTest(12, degree, ringQ.Modulus[0])
	for i := 1; i < len(rows); i++ {
		rows[i] = rows[i][:33]
	}
	masks := maskRowsForCommitTest(5, degree, ringQ.Modulus[0])
	for i := range masks {
		masks[i] = masks[i][:33]
	}
	ctx := testCommitmentContext(CommitmentRoleMain, 0x52)
	prepared := samplePreparedDomainForTest(t, ringQ.Modulus[0], nLeaves, ctx, "native-row-major")
	prover, err := NewPreparedProver(ringQ, rows, Params{Degree: degree, Eta: 5, TapeBytes: 17, HashBytes: 32}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err := prover.BindMaskPolynomials(masks); err != nil {
		t.Fatal(err)
	}
	prover.tapes = make([]byte, nLeaves*prover.params.TapeBytes)
	for i := range prover.tapes {
		prover.tapes[i] = byte(91 + i*19)
	}
	return prover
}

func TestNativeRowMajorPlanMatchesScalar(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x52)
	baseline := makeNativeRowMajorProver(t, 260)
	rows := append(append([][]uint64(nil), baseline.pFormal...), baseline.mFormal...)
	plan := newFormalEvalPlan(rows, baseline.ringQ.Modulus[0])
	if len(plan.rowOffsets) != plan.rowCount+1 || len(plan.sparseTerms) != 0 {
		t.Fatalf("fixture is not row-major: offsets=%d sparse=%d", len(plan.rowOffsets), len(plan.sparseTerms))
	}
	if dense, reason := denseNativeCoefficients(plan); reason != "" || len(dense) != (plan.maxDeg+1)*plan.rowCount {
		t.Fatalf("row-major conversion failed: reason=%q length=%d", reason, len(dense))
	}
	want := commitForTest(t, baseline, ctx, CommitOptions{forceScalarFormalEval: true, WorkerCount: 5, ChunkLeaves: 256})
	candidate := makeNativeRowMajorProver(t, 260)
	recorder := &nativeEvidenceRecorder{}
	got := commitForTest(t, candidate, ctx, CommitOptions{WorkerCount: 5, ChunkLeaves: 256, PhaseRecorder: recorder})
	if !bytes.Equal(got, want) || recorder.counters["decs.fallback_commits"] != 0 {
		t.Fatalf("row-major native mismatch or fallback: counters=%v", recorder.counters)
	}
}

func TestNativeSparseAndEmptyPlansHaveExplicitFallback(t *testing.T) {
	sparseRows := make([][]uint64, 8)
	for i := range sparseRows {
		sparseRows[i] = make([]uint64, 65)
		sparseRows[i][i%4] = uint64(i + 1)
	}
	sparseRows[0][64] = 1
	plan := newFormalEvalPlan(sparseRows, intGenISISNativeModulus)
	if len(plan.sparseTerms) == 0 {
		t.Fatal("fixture is not sparse")
	}
	if _, reason := denseNativeCoefficients(plan); reason != "sparse-plan" {
		t.Fatalf("sparse fallback reason=%q", reason)
	}
	if _, reason := denseNativeCoefficients(formalEvalPlan{}); reason != "unsupported-plan-shape" {
		t.Fatalf("empty fallback reason=%q", reason)
	}
}

func TestNativeLeafCommitMatchesScalarAcrossWorkersAndChunks(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x51)
	baseline := makeNativeDifferentialProver(t, 257)
	wantRoot := commitForTest(t, baseline, ctx, CommitOptions{forceScalarFormalEval: true, WorkerCount: 1, ChunkLeaves: 256})
	wantOpening, err := baseline.EvalOpen([]int{0, 1, 63, 128, 256})
	if err != nil {
		t.Fatal(err)
	}
	for _, workers := range []int{1, 5, 10, 15} {
		for _, chunk := range []int{64, 128, 256, 512} {
			t.Run(fmt.Sprintf("workers-%d/chunk-%d", workers, chunk), func(t *testing.T) {
				candidate := makeNativeDifferentialProver(t, 257)
				recorder := &nativeEvidenceRecorder{}
				gotRoot := commitForTest(t, candidate, ctx, CommitOptions{WorkerCount: workers, ChunkLeaves: chunk, PhaseRecorder: recorder})
				gotOpening, openErr := candidate.EvalOpen([]int{0, 1, 63, 128, 256})
				if openErr != nil {
					t.Fatal(openErr)
				}
				if !bytes.Equal(gotRoot, wantRoot) || !reflect.DeepEqual(gotOpening, wantOpening) {
					t.Fatal("native root or opening differs from scalar reference")
				}
				if recorder.metadata["decs.leaf_backend"] != "arm64-neon+xkcp-shake256x4" || recorder.counters["decs.fallback_commits"] != 0 {
					t.Fatalf("unexpected evidence: metadata=%v counters=%v", recorder.metadata, recorder.counters)
				}
				if recorder.counters["decs.native_batches"] == 0 || recorder.counters["decs.scalar_tail_leaves"] != 1 {
					t.Fatalf("unexpected batch accounting: %v", recorder.counters)
				}
			})
		}
	}
}

func TestNativeLeafCommitTailsOneThroughThreeMatchScalar(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x51)
	for tail := 1; tail <= 3; tail++ {
		nLeaves := 256 + tail
		t.Run(fmt.Sprintf("tail-%d", tail), func(t *testing.T) {
			baseline := makeNativeDifferentialProver(t, nLeaves)
			wantRoot := commitForTest(t, baseline, ctx, CommitOptions{forceScalarFormalEval: true, WorkerCount: 15, ChunkLeaves: 256})
			wantOpening, err := baseline.EvalOpen([]int{0, 255, nLeaves - 1})
			if err != nil {
				t.Fatal(err)
			}
			candidate := makeNativeDifferentialProver(t, nLeaves)
			recorder := &nativeEvidenceRecorder{}
			gotRoot := commitForTest(t, candidate, ctx, CommitOptions{WorkerCount: 15, ChunkLeaves: 256, PhaseRecorder: recorder})
			gotOpening, err := candidate.EvalOpen([]int{0, 255, nLeaves - 1})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotRoot, wantRoot) || !reflect.DeepEqual(gotOpening, wantOpening) {
				t.Fatal("native tail changed root or opening")
			}
			if recorder.counters["decs.scalar_tail_leaves"] != int64(tail) || recorder.counters["decs.fallback_commits"] != 0 {
				t.Fatalf("tail accounting=%v", recorder.counters)
			}
		})
	}
}

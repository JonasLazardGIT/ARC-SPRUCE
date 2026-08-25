//go:build darwin && arm64 && cgo && spruce_arm64_native

package decs

import (
	"fmt"
	"testing"

	"github.com/tuneinsight/lattigo/v4/ring"
	"golang.org/x/crypto/sha3"
)

const (
	benchmarkShowingRows    = 400
	benchmarkShowingEta     = 43
	benchmarkShowingDegree  = 53
	benchmarkShowingLeaves  = 45573
	benchmarkShowingWorkers = 15
)

func benchmarkShowingProver(b *testing.B, nLeaves int) *Prover {
	b.Helper()
	ringQ, err := ring.NewRing(1024, []uint64{intGenISISNativeModulus})
	if err != nil {
		b.Fatal(err)
	}
	ctx := testCommitmentContext(CommitmentRoleMain, 0x6d)
	prepared := samplePreparedDomainForTest(b, ringQ.Modulus[0], nLeaves, ctx, "native-leaf-geometry-benchmark")
	prover, err := NewPreparedProver(
		ringQ,
		formalRowsForCommitTest(benchmarkShowingRows, benchmarkShowingDegree, ringQ.Modulus[0]),
		Params{Degree: benchmarkShowingDegree, Eta: benchmarkShowingEta, TapeBytes: 17, HashBytes: 32},
		prepared,
	)
	if err != nil {
		b.Fatal(err)
	}
	if err := prover.BindMaskPolynomials(maskRowsForCommitTest(benchmarkShowingEta, benchmarkShowingDegree, ringQ.Modulus[0])); err != nil {
		b.Fatal(err)
	}
	prover.tapes = make([]byte, nLeaves*prover.params.TapeBytes)
	for i := range prover.tapes {
		prover.tapes[i] = byte(31 + 17*i)
	}
	prover.commitmentContext = cloneCommitmentContext(ctx)
	prover.leafFramePrefix, err = leafFramePrefix(ctx)
	if err != nil {
		b.Fatal(err)
	}
	return prover
}

func BenchmarkNativeFormalEvaluationShowingGeometry(b *testing.B) {
	const rowCount = benchmarkShowingRows + benchmarkShowingEta
	const degreeCount = benchmarkShowingDegree + 1
	coefficients := make([]uint32, rowCount*degreeCount)
	for i := range coefficients {
		coefficients[i] = uint32((i*37 + 11) % intGenISISNativeModulus)
	}
	points := [4]uint64{3, 17, 65537, 1000003}
	b.ReportAllocs()
	b.SetBytes(int64(4 * rowCount * degreeCount * 4))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := nativeFormalEval4ForTest(points, intGenISISNativeModulus, coefficients, rowCount, degreeCount); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScalarFormalEvaluationShowingGeometry(b *testing.B) {
	const rowCount = benchmarkShowingRows + benchmarkShowingEta
	const degreeCount = benchmarkShowingDegree + 1
	plan := formalEvalPlan{rowCount: rowCount, maxDeg: degreeCount - 1, nnz: rowCount * degreeCount, coeffs: make([]uint64, rowCount*degreeCount), dotSafe: true}
	for i := range plan.coeffs {
		plan.coeffs[i] = uint64((i*37 + 11) % intGenISISNativeModulus)
	}
	red := newModReducer64(intGenISISNativeModulus)
	powers := make([]uint64, degreeCount)
	values := make([]uint64, rowCount)
	points := [4]uint64{3, 17, 65537, 1000003}
	b.ReportAllocs()
	b.SetBytes(int64(4 * rowCount * degreeCount * 8))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, point := range points {
			computeFormalEvalPowers(powers, point, red)
			plan.evalIntoPowers(values, red, powers)
		}
	}
}

func BenchmarkNativeFirstSHAKEShowingGeometry(b *testing.B) {
	prover := benchmarkShowingProver(b, 4)
	frameLen := len(prover.leafFramePrefix) + 24 + 4 + 8*benchmarkShowingRows + 4 + 8*benchmarkShowingEta + 4 + prover.params.TapeBytes
	var frames [4][]byte
	for lane := range frames {
		frames[lane] = make([]byte, frameLen)
		for i := range frames[lane] {
			frames[lane][i] = byte(i + 13*lane)
		}
	}
	b.ReportAllocs()
	b.SetBytes(int64(4 * frameLen))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := nativeSHAKE256x4ForTest(frames, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScalarFirstSHAKEShowingGeometry(b *testing.B) {
	prover := benchmarkShowingProver(b, 4)
	frameLen := len(prover.leafFramePrefix) + 24 + 4 + 8*benchmarkShowingRows + 4 + 8*benchmarkShowingEta + 4 + prover.params.TapeBytes
	frames := make([][]byte, 4)
	outputs := make([][]byte, 4)
	for lane := range frames {
		frames[lane] = make([]byte, frameLen)
		outputs[lane] = make([]byte, 32)
	}
	b.ReportAllocs()
	b.SetBytes(int64(4 * frameLen))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for lane := range frames {
			h := sha3.NewShake256()
			_, _ = h.Write(frames[lane])
			_, _ = h.Read(outputs[lane])
		}
	}
}

func BenchmarkNativePositionalSHAKE(b *testing.B) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x6d)
	builder, err := newExactMerkleBuilder(ctx, benchmarkShowingLeaves, 32, 1)
	if err != nil {
		b.Fatal(err)
	}
	wrapperLen := len(builder.leafFramePrefix) + 64
	var frames [4][]byte
	for lane := range frames {
		frames[lane] = make([]byte, wrapperLen)
	}
	b.ReportAllocs()
	b.SetBytes(int64(4 * wrapperLen))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := nativeSHAKE256x4ForTest(frames, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScalarPositionalSHAKE(b *testing.B) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x6d)
	builder, err := newExactMerkleBuilder(ctx, benchmarkShowingLeaves, 32, 1)
	if err != nil {
		b.Fatal(err)
	}
	wrapperLen := len(builder.leafFramePrefix) + 64
	frames := make([][]byte, 4)
	outputs := make([][]byte, 4)
	for lane := range frames {
		frames[lane] = make([]byte, wrapperLen)
		outputs[lane] = make([]byte, 32)
	}
	b.ReportAllocs()
	b.SetBytes(int64(4 * wrapperLen))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for lane := range frames {
			h := sha3.NewShake256()
			_, _ = h.Write(frames[lane])
			_, _ = h.Read(outputs[lane])
		}
	}
}

func BenchmarkFusedLeafKernelShowingGeometry(b *testing.B) {
	for _, workers := range []int{1, 5, 10, 15} {
		for _, chunkLeaves := range []int{64, 128, 256, 512} {
			for _, scalar := range []bool{true, false} {
				name := fmt.Sprintf("backend-%s/workers-%d/chunk-%d", map[bool]string{true: "scalar", false: "native"}[scalar], workers, chunkLeaves)
				b.Run(name, func(b *testing.B) {
					prover := benchmarkShowingProver(b, benchmarkShowingLeaves)
					options := commitInitOptions{workerCount: workers, chunkLeaves: chunkLeaves}
					combined := append(append(make([][]uint64, 0, benchmarkShowingRows+benchmarkShowingEta), prover.pFormal...), prover.mFormal...)
					plan := newFormalEvalPlan(combined, prover.ringQ.Modulus[0])
					b.ReportAllocs()
					b.SetBytes(benchmarkShowingLeaves)
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						targets, err := newLeafHashTargets(prover.commitmentContext, prover.nLeaves, prover.params.HashBytes, workers)
						if err != nil {
							b.Fatal(err)
						}
						if scalar {
							prover.commitInitFormalOptimizedLeafHashesWithPlan(targets, options, benchmarkShowingRows, plan)
						} else if _, err := prover.commitInitFormalOptimizedLeafHashes(targets, options); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}

//go:build darwin && arm64 && cgo && spruce_arm64_native

package decs

/*
#cgo CFLAGS: -O3 -march=armv8.2-a+sha3+crypto -fno-fast-math
#include <stddef.h>
#include <stdint.h>

int spruce_decs_leaf_chunk(
    const uint64_t *points,
    const uint8_t *tapes,
    size_t start,
    size_t end,
    uint32_t modulus,
    uint32_t tape_bytes,
    const uint32_t *coefficients,
    uint32_t row_count,
    uint32_t degree_count,
    uint32_t p_rows,
    const uint8_t *leaf_prefix,
    uint32_t leaf_prefix_len,
    const uint8_t *merkle_leaf_prefix,
    uint32_t merkle_leaf_prefix_len,
    size_t n_leaves,
    uint32_t hash_bytes,
    uint8_t *hash_storage,
    const uint32_t *leaf_nodes,
    uint8_t *scratch,
    size_t scratch_len);

void spruce_shake256x4_equal(const uint8_t *inputs, size_t stride, size_t input_len, uint8_t *outputs, size_t output_len);
int spruce_formal_eval4(const uint64_t points[4], uint32_t modulus, const uint32_t *coefficients, uint32_t row_count, uint32_t degree_count, uint32_t *outputs);
*/
import "C"

import (
	"fmt"
	"math"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/cpu"
)

const intGenISISNativeModulus = 1017857

func leafCommitBackendCapability() LeafCommitBackendInfo {
	if !cpu.ARM64.HasSHA3 {
		info := scalarLeafCommitBackend()
		info.FallbackPolicy = "runtime-sha3-capability"
		return info
	}
	return LeafCommitBackendInfo{
		Name: "arm64-neon+xkcp-shake256x4", FormalEvaluation: "arm64-neon-u32x4",
		LeafSHAKE: "xkcp-armv8.2-sha3-x4", BatchWidth: 4,
		ChunkLeaves: DefaultLeafChunkLeaves, Native: true,
		FallbackPolicy: "scalar-for-unsupported-plan-or-tail",
	}
}

func nativeLeafBackendAvailable() bool { return cpu.ARM64.HasSHA3 }

func denseNativeCoefficients(plan formalEvalPlan) ([]uint32, string) {
	if plan.rowCount <= 0 || plan.maxDeg < 0 || plan.maxDeg > 127 {
		return nil, "unsupported-plan-shape"
	}
	if len(plan.sparseTerms) != 0 {
		return nil, "sparse-plan"
	}
	degreeCount := plan.maxDeg + 1
	out := make([]uint32, degreeCount*plan.rowCount)
	if len(plan.rowOffsets) == plan.rowCount+1 {
		for row := 0; row < plan.rowCount; row++ {
			coefficients := plan.rowCoeffs[plan.rowOffsets[row]:plan.rowOffsets[row+1]]
			for degree, coefficient := range coefficients {
				if coefficient > math.MaxUint32 {
					return nil, "coefficient-width"
				}
				out[degree*plan.rowCount+row] = uint32(coefficient)
			}
		}
		return out, ""
	}
	if len(plan.coeffs) != len(out) {
		return nil, "coefficient-layout"
	}
	for i, coefficient := range plan.coeffs {
		if coefficient > math.MaxUint32 {
			return nil, "coefficient-width"
		}
		out[i] = uint32(coefficient)
	}
	return out, ""
}

func nativeLeafScratchBytes(rowCount, degreeCount, frameBytes, wrapperBytes int) int {
	return 4096 + 16*degreeCount + 16*rowCount + 4*frameBytes + 4*wrapperBytes + 4*32
}

func nativeSHAKE256x4ForTest(inputs [4][]byte, offset int) ([4][32]byte, error) {
	var out [4][32]byte
	variable, err := nativeSHAKE256x4OutputForTest(inputs, offset, len(out[0]))
	if err != nil {
		return out, err
	}
	for lane := range out {
		copy(out[lane][:], variable[lane])
	}
	return out, nil
}

func nativeSHAKE256x4OutputForTest(inputs [4][]byte, offset, outputLen int) ([4][]byte, error) {
	var out [4][]byte
	inputLen := len(inputs[0])
	for lane := 1; lane < 4; lane++ {
		if len(inputs[lane]) != inputLen {
			return out, fmt.Errorf("decs: unequal x4 SHAKE input lengths")
		}
	}
	if offset < 0 {
		return out, fmt.Errorf("decs: negative test offset")
	}
	if outputLen <= 0 || outputLen > 136 {
		return out, fmt.Errorf("decs: invalid x4 SHAKE test output length %d", outputLen)
	}
	stride := inputLen + offset + 1
	packed := make([]byte, offset+4*stride)
	for lane := 0; lane < 4; lane++ {
		copy(packed[offset+lane*stride:], inputs[lane])
	}
	outputs := make([]byte, 4*outputLen)
	C.spruce_shake256x4_equal(
		(*C.uint8_t)(unsafe.Pointer(&packed[offset])), C.size_t(stride), C.size_t(inputLen),
		(*C.uint8_t)(unsafe.Pointer(&outputs[0])), C.size_t(outputLen),
	)
	for lane := range out {
		out[lane] = append([]byte(nil), outputs[lane*outputLen:(lane+1)*outputLen]...)
	}
	return out, nil
}

func nativeFormalEval4ForTest(points [4]uint64, modulus uint32, coefficients []uint32, rowCount, degreeCount int) ([]uint32, error) {
	if rowCount <= 0 || degreeCount <= 0 || len(coefficients) != rowCount*degreeCount {
		return nil, fmt.Errorf("decs: malformed native formal-evaluation test input")
	}
	out := make([]uint32, 4*rowCount)
	code := C.spruce_formal_eval4(
		(*C.uint64_t)(unsafe.Pointer(&points[0])), C.uint32_t(modulus),
		(*C.uint32_t)(unsafe.Pointer(&coefficients[0])), C.uint32_t(rowCount), C.uint32_t(degreeCount),
		(*C.uint32_t)(unsafe.Pointer(&out[0])),
	)
	if code != 0 {
		return nil, fmt.Errorf("decs: native formal-evaluation test failed with code %d", code)
	}
	return out, nil
}

func (pr *Prover) commitInitFormalNativeLeafHashes(leafTargets *leafHashTargets, opts commitInitOptions, pRows int, plan formalEvalPlan) (leafCommitStats, bool, error) {
	stats := leafCommitStats{backend: leafCommitBackendCapability(), formalRows: int64(plan.rowCount), formalDegree: int64(plan.maxDeg)}
	q := pr.ringQ.Modulus[0]
	switch {
	case !stats.backend.Native:
		stats.fallbackReason = "runtime-sha3-unavailable"
		return stats, false, nil
	case q != intGenISISNativeModulus:
		stats.fallbackReason = "unsupported-modulus"
		return stats, false, nil
	case !IsSupportedHashBytes(pr.params.HashBytes):
		stats.fallbackReason = "unsupported-hash-width"
		return stats, false, nil
	case !IsSupportedTapeBytes(pr.params.TapeBytes):
		stats.fallbackReason = "unsupported-tape-width"
		return stats, false, nil
	case !plan.usesPowerEval():
		stats.fallbackReason = "formal-plan-overflow-unsafe"
		return stats, false, nil
	}
	coefficients, reason := denseNativeCoefficients(plan)
	if reason != "" {
		stats.fallbackReason = reason
		return stats, false, nil
	}
	if len(pr.points) != pr.nLeaves || len(pr.tapes) != pr.nLeaves*pr.params.TapeBytes || leafTargets == nil || leafTargets.exact == nil {
		return leafCommitStats{}, false, fmt.Errorf("decs: incomplete native leaf inputs")
	}
	if len(leafTargets.exact.hashStorage) == 0 || len(leafTargets.exact.leafNodes) != pr.nLeaves || len(pr.leafFramePrefix) == 0 || len(leafTargets.exact.leafFramePrefix) == 0 {
		return leafCommitStats{}, false, fmt.Errorf("decs: incomplete native leaf target")
	}
	degreeCount := plan.maxDeg + 1
	frameBytes := len(pr.leafFramePrefix) + 24 + 4 + 8*pRows + 4 + 8*(plan.rowCount-pRows) + 4 + pr.params.TapeBytes
	wrapperBytes := len(leafTargets.exact.leafFramePrefix) + 32 + pr.params.HashBytes
	workers := opts.workerCount
	if workers < 1 {
		workers = 1
	}
	if workers > pr.nLeaves {
		workers = pr.nLeaves
	}
	scratch := make([][]byte, workers)
	scalarScratch := make([]formalCombinedWorkerScratch, workers)
	for worker := range scratch {
		scratch[worker] = make([]byte, nativeLeafScratchBytes(plan.rowCount, degreeCount, frameBytes, wrapperBytes))
		scalarScratch[worker] = newFormalCombinedWorkerScratch(plan.rowCount, degreeCount)
	}
	red := newModReducer64(q)
	var nativeBatches atomic.Int64
	var scalarTail atomic.Int64
	var failure atomic.Int32
	runDECSLeafRanges(workers, pr.nLeaves, opts.chunkLeaves, func(worker, start, end int) {
		if failure.Load() != 0 {
			return
		}
		nativeEnd := end - (end-start)%4
		if nativeEnd > start {
			code := C.spruce_decs_leaf_chunk(
				(*C.uint64_t)(unsafe.Pointer(&pr.points[0])),
				(*C.uint8_t)(unsafe.Pointer(&pr.tapes[0])),
				C.size_t(start), C.size_t(nativeEnd), C.uint32_t(q), C.uint32_t(pr.params.TapeBytes),
				(*C.uint32_t)(unsafe.Pointer(&coefficients[0])), C.uint32_t(plan.rowCount), C.uint32_t(degreeCount), C.uint32_t(pRows),
				(*C.uint8_t)(unsafe.Pointer(&pr.leafFramePrefix[0])), C.uint32_t(len(pr.leafFramePrefix)),
				(*C.uint8_t)(unsafe.Pointer(&leafTargets.exact.leafFramePrefix[0])), C.uint32_t(len(leafTargets.exact.leafFramePrefix)),
				C.size_t(pr.nLeaves), C.uint32_t(pr.params.HashBytes),
				(*C.uint8_t)(unsafe.Pointer(&leafTargets.exact.hashStorage[0])),
				(*C.uint32_t)(unsafe.Pointer(&leafTargets.exact.leafNodes[0])),
				(*C.uint8_t)(unsafe.Pointer(&scratch[worker][0])), C.size_t(len(scratch[worker])),
			)
			if code != 0 {
				failure.CompareAndSwap(0, int32(code))
				return
			}
			nativeBatches.Add(int64((nativeEnd - start) / 4))
		}
		if nativeEnd < end {
			pr.commitInitFormalOptimizedRangeWithScratch(nativeEnd, end, leafTargets, pRows, red, plan, &scalarScratch[worker])
			scalarTail.Add(int64(end - nativeEnd))
		}
	})
	if code := failure.Load(); code != 0 {
		return leafCommitStats{}, false, fmt.Errorf("decs: native leaf kernel failed with code %d", code)
	}
	stats.nativeBatches = nativeBatches.Load()
	stats.scalarTail = scalarTail.Load()
	return stats, true, nil
}

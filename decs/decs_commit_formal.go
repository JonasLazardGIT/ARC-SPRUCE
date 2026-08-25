package decs

import (
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/sha3"
)

type formalScalarWorkerScratch struct {
	pValues     []uint64
	mValues     []uint64
	powers      []uint64
	shake       sha3.ShakeHash
	hashScratch []byte
}

func (pr *Prover) commitInitFormalScalarLeafHashes(leafTargets *leafHashTargets, opts commitInitOptions) {
	r := pr.rowCount()
	N := pr.nLeaves
	q := pr.ringQ.Modulus[0]
	red := newModReducer64(q)
	pPlan := newFormalEvalPlan(pr.pFormal, q)
	mPlan := newFormalEvalPlan(pr.mFormal, q)
	usePowerEval := pPlan.usesPowerEval() || mPlan.usesPowerEval()
	powerCount := pPlan.maxDeg + 1
	if mPlan.maxDeg+1 > powerCount {
		powerCount = mPlan.maxDeg + 1
	}
	workers := opts.workerCount
	if workers < 2 || N < 128 {
		pr.commitInitFormalScalarRange(0, N, leafTargets, r, red, pPlan, mPlan, usePowerEval, powerCount)
		return
	}
	if workers > N {
		workers = N
	}
	scratch := make([]formalScalarWorkerScratch, workers)
	for worker := range scratch {
		scratch[worker] = formalScalarWorkerScratch{
			pValues: make([]uint64, r),
			mValues: make([]uint64, pr.params.Eta),
			shake:   nilShake(),
		}
		if usePowerEval {
			scratch[worker].powers = make([]uint64, powerCount)
		}
	}
	runDECSLeafRanges(workers, N, opts.chunkLeaves, func(worker, start, end int) {
		pr.commitInitFormalScalarRangeWithScratch(start, end, leafTargets, red, pPlan, mPlan, usePowerEval, &scratch[worker])
	})
}

func (pr *Prover) commitInitFormalScalarRange(start, end int, leafTargets *leafHashTargets, r int, red modReducer64, pPlan, mPlan formalEvalPlan, usePowerEval bool, powerCount int) {
	scratch := &formalScalarWorkerScratch{
		pValues: make([]uint64, r),
		mValues: make([]uint64, pr.params.Eta),
		shake:   nilShake(),
	}
	if usePowerEval {
		scratch.powers = make([]uint64, powerCount)
	}
	pr.commitInitFormalScalarRangeWithScratch(start, end, leafTargets, red, pPlan, mPlan, usePowerEval, scratch)
}

func (pr *Prover) commitInitFormalScalarRangeWithScratch(start, end int, leafTargets *leafHashTargets, red modReducer64, pPlan, mPlan formalEvalPlan, usePowerEval bool, scratch *formalScalarWorkerScratch) {
	for i := start; i < end; i++ {
		x := pr.points[i] % red.mod
		if usePowerEval {
			computeFormalEvalPowers(scratch.powers, x, red)
		}
		pPlan.evalIntoPrepared(scratch.pValues, x, red, scratch.powers)
		mPlan.evalIntoPrepared(scratch.mValues, x, red, scratch.powers)
		scratch.hashScratch = hashLeafWithPrefixInto(scratch.shake, scratch.hashScratch, leafTargets.at(i), pr.leafFramePrefix, uint64(i), pr.points[i], red.mod, scratch.pValues, scratch.mValues, pr.tapeAt(i))
		if leafTargets.exact != nil {
			scratch.hashScratch = leafTargets.wrapExactLeaf(scratch.shake, scratch.hashScratch, i)
		}
	}
}

func (pr *Prover) commitInitFormalOptimizedLeafHashes(leafTargets *leafHashTargets, opts commitInitOptions) (leafCommitStats, error) {
	r := pr.rowCount()
	q := pr.ringQ.Modulus[0]
	combinedRows := make([][]uint64, 0, r+pr.params.Eta)
	combinedRows = append(combinedRows, pr.pFormal...)
	combinedRows = append(combinedRows, pr.mFormal...)
	plan := newFormalEvalPlan(combinedRows, q)
	if !plan.usesPowerEval() {
		pr.commitInitFormalScalarLeafHashes(leafTargets, opts)
		stats := leafCommitStats{backend: scalarLeafCommitBackend(), formalRows: int64(len(combinedRows)), formalDegree: int64(plan.maxDeg)}
		if nativeLeafBackendAvailable() {
			stats.fallbackReason = "formal-plan-overflow-unsafe"
		}
		return stats, nil
	}
	if nativeLeafBackendAvailable() {
		stats, used, err := pr.commitInitFormalNativeLeafHashes(leafTargets, opts, r, plan)
		if err != nil {
			return leafCommitStats{}, err
		}
		if used {
			return stats, nil
		}
		pr.commitInitFormalOptimizedLeafHashesWithPlan(leafTargets, opts, r, plan)
		stats.backend = scalarLeafCommitBackend()
		stats.formalRows = int64(plan.rowCount)
		stats.formalDegree = int64(plan.maxDeg)
		return stats, nil
	}
	pr.commitInitFormalOptimizedLeafHashesWithPlan(leafTargets, opts, r, plan)
	return leafCommitStats{backend: scalarLeafCommitBackend(), formalRows: int64(plan.rowCount), formalDegree: int64(plan.maxDeg)}, nil
}

func (pr *Prover) commitInitFormalOptimizedLeafHashesWithPlan(leafTargets *leafHashTargets, opts commitInitOptions, r int, plan formalEvalPlan) {
	N := pr.nLeaves
	q := pr.ringQ.Modulus[0]
	red := newModReducer64(q)
	workers := opts.workerCount
	if workers < 2 || N < 128 {
		pr.commitInitFormalOptimizedRange(0, N, leafTargets, r, red, plan)
		return
	}
	if workers > N {
		workers = N
	}
	scratch := make([]formalCombinedWorkerScratch, workers)
	for worker := range scratch {
		scratch[worker] = newFormalCombinedWorkerScratch(plan.rowCount, plan.maxDeg+1)
	}
	runDECSLeafRanges(workers, N, opts.chunkLeaves, func(worker, start, end int) {
		pr.commitInitFormalOptimizedRangeWithScratch(start, end, leafTargets, r, red, plan, &scratch[worker])
	})
}

type formalCombinedWorkerScratch struct {
	values      []uint64
	powers      []uint64
	shake       sha3.ShakeHash
	hashScratch []byte
}

func newFormalCombinedWorkerScratch(valueCount, powerCount int) formalCombinedWorkerScratch {
	return formalCombinedWorkerScratch{
		values: make([]uint64, valueCount),
		powers: make([]uint64, powerCount),
		shake:  nilShake(),
	}
}

func (pr *Prover) commitInitFormalOptimizedRange(start, end int, leafTargets *leafHashTargets, r int, red modReducer64, plan formalEvalPlan) {
	scratch := newFormalCombinedWorkerScratch(plan.rowCount, plan.maxDeg+1)
	pr.commitInitFormalOptimizedRangeWithScratch(start, end, leafTargets, r, red, plan, &scratch)
}

func (pr *Prover) commitInitFormalOptimizedRangeWithScratch(start, end int, leafTargets *leafHashTargets, r int, red modReducer64, plan formalEvalPlan, scratch *formalCombinedWorkerScratch) {
	for i := start; i < end; i++ {
		x := pr.points[i] % red.mod
		computeFormalEvalPowers(scratch.powers, x, red)
		plan.evalIntoPrepared(scratch.values, x, red, scratch.powers)
		scratch.hashScratch = hashLeafWithPrefixInto(scratch.shake, scratch.hashScratch, leafTargets.at(i), pr.leafFramePrefix, uint64(i), pr.points[i], red.mod, scratch.values[:r], scratch.values[r:r+pr.params.Eta], pr.tapeAt(i))
		if leafTargets.exact != nil {
			scratch.hashScratch = leafTargets.wrapExactLeaf(scratch.shake, scratch.hashScratch, i)
		}
	}
}

// runDECSLeafRanges assigns canonical leaf intervals to a fixed worker pool.
// A positive dynamicChunk enables work stealing through one monotonic counter;
// output locations and entropy have already been fixed by leaf index, so the
// scheduling order cannot affect the commitment. The worker identifier is
// stable and lets callers retain one scratch arena per goroutine.
func runDECSLeafRanges(workers, total, dynamicChunk int, work func(worker, start, end int)) {
	if total <= 0 {
		return
	}
	if workers <= 1 {
		work(0, 0, total)
		return
	}
	if workers > total {
		workers = total
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	if dynamicChunk <= 0 {
		chunk := (total + workers - 1) / workers
		for worker := 0; worker < workers; worker++ {
			start := worker * chunk
			end := start + chunk
			if end > total {
				end = total
			}
			go func(worker, start, end int) {
				defer wg.Done()
				if start < end {
					work(worker, start, end)
				}
			}(worker, start, end)
		}
		wg.Wait()
		return
	}
	if dynamicChunk > total {
		dynamicChunk = total
	}
	var next atomic.Int64
	for worker := 0; worker < workers; worker++ {
		go func(worker int) {
			defer wg.Done()
			for {
				end := int(next.Add(int64(dynamicChunk)))
				start := end - dynamicChunk
				if start >= total {
					return
				}
				if end > total {
					end = total
				}
				work(worker, start, end)
			}
		}(worker)
	}
	wg.Wait()
}

func nilShake() sha3.ShakeHash {
	return sha3.NewShake256()
}

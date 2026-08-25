package piop

import (
	"fmt"
	"sync"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func buildReplayHeadsFromSourceHeads(ringQ *ring.Ring, srcHeads [][]uint64, omega []uint64, replayBlockCount int, name string, requestedWorkers ...int) ([][]uint64, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if len(srcHeads) == 0 {
		return nil, fmt.Errorf("missing source heads for %s", name)
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega for %s", name)
	}
	if replayBlockCount <= 0 {
		return nil, fmt.Errorf("invalid replay block count=%d", replayBlockCount)
	}
	ncols := len(omega)
	for i := range srcHeads {
		if len(srcHeads[i]) != ncols {
			return nil, fmt.Errorf("source head %s[%d] len=%d want %d", name, i, len(srcHeads[i]), ncols)
		}
	}
	basis, err := newTransformBridgeBasisCache(ringQ, omega, replayBlockCount*ncols, len(srcHeads))
	if err != nil {
		return nil, fmt.Errorf("transform basis for %s: %w", name, err)
	}
	q := ringQ.Modulus[0]
	out := make([][]uint64, replayBlockCount)
	useAtOmega := len(basis.TransformHAtOmega) >= replayBlockCount*ncols
	computeBlock := func(block int) {
		head := make([]uint64, ncols)
		for j := 0; j < ncols; j++ {
			t := block*ncols + j
			acc := uint64(0)
			for srcBlock := range srcHeads {
				blockScale := basis.BlockFactors[t][srcBlock] % q
				if blockScale == 0 {
					continue
				}
				inner := uint64(0)
				if useAtOmega && len(basis.TransformHAtOmega[t]) >= ncols {
					weights := basis.TransformHAtOmega[t]
					for k := 0; k < ncols; k++ {
						inner = modAdd(inner, modMul(weights[k]%q, srcHeads[srcBlock][k]%q, q), q)
					}
				} else {
					for k := 0; k < ncols; k++ {
						weight := evalPoly(basis.TransformH[t], omega[k]%q, q) % q
						inner = modAdd(inner, modMul(weight, srcHeads[srcBlock][k]%q, q), q)
					}
				}
				acc = modAdd(acc, modMul(blockScale, inner, q), q)
			}
			head[j] = acc
		}
		out[block] = head
	}
	workers := 1
	if len(requestedWorkers) > 0 && requestedWorkers[0] > 1 {
		workers = minInt(requestedWorkers[0], replayBlockCount)
	}
	if workers <= 1 || replayBlockCount < 4 {
		for block := 0; block < replayBlockCount; block++ {
			computeBlock(block)
		}
		return out, nil
	}
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		start := worker * replayBlockCount / workers
		end := (worker + 1) * replayBlockCount / workers
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for block := start; block < end; block++ {
				computeBlock(block)
			}
		}(start, end)
	}
	wg.Wait()
	return out, nil
}

func centeredLift(v, q uint64) int64 {
	out := int64(v % q)
	if out > int64(q)/2 {
		out -= int64(q)
	}
	return out
}

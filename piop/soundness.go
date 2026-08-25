package piop

import (
	"fmt"
	"sync"

	"arc-spruce.invalid/artifact/internal/modarith"
)

type soundnessBudget struct {
	Eps                   [4]float64
	RawBits               [4]float64
	Bits                  [4]float64
	Clamped               [4]bool
	Grinding              [4]float64
	GrindingBits          [4]float64
	TheoremTerms          [4]float64
	TheoremBits           [4]float64
	AlgebraicTerms        [4]float64
	AlgebraicBits         [4]float64
	AlgebraicTotal        float64
	AlgebraicTotalBits    float64
	Eq8Total              float64
	Eq8TotalBits          float64
	Collision             float64
	CollisionBits         float64
	Total                 float64
	TotalBits             float64
	OneProofTotal         float64
	OneProofTotalBits     float64
	DQ                    int
	DDECS                 int
	WitnessSupportCols    int
	CommittedCols         int
	FSLambdaBits          int
	DECSHashBits          int
	DECSTapeBits          int
	EffectiveLambdaBits   int
	CollisionSpaceBits    int
	FSOutputBits          int
	ObservedFSDigestBits  [4]int
	AggregateQueryBudget  bool
	AggregateQueryCapBits float64
	WorkFactorMode        bool
	WorkFactorBits        float64
	WorkFactorComponents  [6]float64
	NativeAlgebraicTerms  [4]float64
	NativeAlgebraicBits   [4]float64
	QueryCaps             [5]int
	QueryCapBits          [5]float64
	NRows                 int
	M                     int
}

func maxDegreeFromCoeffs(poly []uint64) int {
	for i := len(poly) - 1; i >= 0; i-- {
		if poly[i] != 0 {
			return i
		}
	}
	return -1
}

// IntGenISISDegreeBounds is the canonical degree ledger for the compiled
// relation. The PIOP interpolation count ellPrime determines these bounds;
// the independent DECS/LVCS opening count must not affect them.
type IntGenISISDegreeBounds struct {
	LogicalRow        int
	Parallel          int
	AggregateWeighted int
	GenericEnvelope   int
	DQ                int
}

// IntGenISISRelationDegreeBounds returns the canonical relation-derived degree
// ledger used by proof construction, verification, size projection, and
// offline profile optimization.  It intentionally accepts no physical
// LVCS/DECS geometry.
func IntGenISISRelationDegreeBounds() IntGenISISDegreeBounds {
	bounds, err := computeRelationDegreeBounds(9, 9, 32, 1)
	if err != nil {
		panic("invalid fixed IntGenISIS relation degree geometry: " + err.Error())
	}
	return bounds
}

// computeRelationDegreeBounds applies the relation-level SmallWood degree
// accounting.  A logical witness row has degree ellPrime+s-1.  Parallel
// constraints also carry the degree-(s-1) sum-check factor.  The concrete
// aggregate evaluator includes public interpolation weights of degree at most
// s-1, while the generic total-degree envelope is max(d,dPrime) times the row
// degree.  The accepted Q/mask cap is the maximum of these three branches.
func computeRelationDegreeBounds(d, dPrime, s, ellPrime int) (IntGenISISDegreeBounds, error) {
	if d <= 0 || dPrime <= 0 || s <= 0 || ellPrime <= 0 {
		return IntGenISISDegreeBounds{}, fmt.Errorf(
			"invalid relation degree geometry d=%d d_prime=%d s=%d ell_prime=%d",
			d, dPrime, s, ellPrime,
		)
	}
	maxValue := int(^uint(0) >> 1)
	if s > maxValue-ellPrime+1 {
		return IntGenISISDegreeBounds{}, fmt.Errorf("relation row degree overflows int")
	}
	rowDegree := ellPrime + s - 1
	if d > (maxValue-(s-1))/rowDegree || dPrime > (maxValue-(s-1))/rowDegree {
		return IntGenISISDegreeBounds{}, fmt.Errorf("relation branch degree overflows int")
	}
	maxAlgebraicDegree := d
	if dPrime > maxAlgebraicDegree {
		maxAlgebraicDegree = dPrime
	}
	if maxAlgebraicDegree > maxValue/rowDegree {
		return IntGenISISDegreeBounds{}, fmt.Errorf("relation envelope degree overflows int")
	}
	bounds := IntGenISISDegreeBounds{
		LogicalRow:        rowDegree,
		Parallel:          d*rowDegree + (s - 1),
		AggregateWeighted: dPrime*rowDegree + (s - 1),
		GenericEnvelope:   maxAlgebraicDegree * rowDegree,
	}
	bounds.DQ = maxInt(bounds.Parallel, maxInt(bounds.AggregateWeighted, bounds.GenericEnvelope))
	return bounds, nil
}

// smallFieldMaskChunkCount returns the number of coefficient-row chunks used
// by one mask polynomial.  The fixed retained encoder used floor(dQ/L)+1.
// SmallWood Eq. (2), as implemented by the strict mask encoder, instead has
// mu=ceil(dQ/L) and commits rows 0..mu, hence ceil(dQ/L)+1 chunks.
func smallFieldMaskChunkCount(dQ, ncols int) int {
	if dQ <= 0 || ncols <= 0 {
		return 0
	}
	return ceilDiv(dQ, ncols) + 1
}

func computeVTargets(mod uint64, rows [][]uint64, C [][]uint64, requestedWorkers ...int) [][]uint64 {
	if len(rows) == 0 {
		return nil
	}
	ncols := len(rows[0])
	m := len(C)
	rowsN := len(rows)
	red := modarith.NewReducer64(mod)

	// The maintained modulus is small enough for lazy accumulation. Wider
	// moduli retain the generic 128-bit reduction path, and the block limit
	// leaves room for the reduced accumulator carried between blocks.
	maxLazyTerms := red.MaxLazyAccumulationTerms()
	lazy := maxLazyTerms > 0
	safeBlock := rowsN
	if lazy && maxLazyTerms < uint64(safeBlock) {
		safeBlock = int(maxLazyTerms)
	}

	// One contiguous backing block for all output rows instead of m separate
	// allocations (cuts GC pressure; rows are capped so appends can't overrun).
	backing := make([]uint64, m*ncols)
	res := make([][]uint64, m)
	for k := 0; k < m; k++ {
		res[k] = backing[k*ncols : (k+1)*ncols : (k+1)*ncols]
	}
	compute := func(k int) {
		acc := res[k]
		Ck := C[k]
		if !lazy {
			for i := 0; i < ncols; i++ {
				for j := 0; j < rowsN; j++ {
					acc[i] = modarith.MulAdd(acc[i], Ck[j], rows[j][i], mod)
				}
			}
			return
		}
		sinceReduce := 0
		for j := 0; j < rowsN; j++ {
			c := Ck[j]
			if c >= mod {
				c %= mod
			}
			if c == 0 {
				continue
			}
			row := rows[j]
			jj := 0
			limit := ncols - ncols%4
			for ; jj < limit; jj += 4 {
				r0, r1 := row[jj], row[jj+1]
				r2, r3 := row[jj+2], row[jj+3]
				if r0 >= mod {
					r0 %= mod
				}
				if r1 >= mod {
					r1 %= mod
				}
				if r2 >= mod {
					r2 %= mod
				}
				if r3 >= mod {
					r3 %= mod
				}
				acc[jj] += c * r0
				acc[jj+1] += c * r1
				acc[jj+2] += c * r2
				acc[jj+3] += c * r3
			}
			for ; jj < ncols; jj++ {
				r := row[jj]
				if r >= mod {
					r %= mod
				}
				acc[jj] += c * r
			}
			// Defensive: only relevant for pathologically large row counts;
			// safeBlock ~1.7e7 here so this branch is effectively never taken.
			if sinceReduce++; sinceReduce == safeBlock {
				for i := 0; i < ncols; i++ {
					acc[i] = red.Reduce(acc[i])
				}
				sinceReduce = 0
			}
		}
		for i := 0; i < ncols; i++ {
			acc[i] = red.Reduce(acc[i])
		}
	}
	// Each output row is independent (disjoint writes, read-only inputs), so fan
	// out over rows. Small inputs stay sequential to avoid goroutine overhead.
	workers := 1
	if len(requestedWorkers) > 0 && requestedWorkers[0] > 1 {
		workers = minInt(requestedWorkers[0], m)
	}
	if workers <= 1 || m < 8 || m*ncols < 1<<14 {
		for k := 0; k < m; k++ {
			compute(k)
		}
		return res
	}
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		start := worker * m / workers
		end := (worker + 1) * m / workers
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for k := start; k < end; k++ {
				compute(k)
			}
		}(start, end)
	}
	wg.Wait()
	return res
}

package lvcs

import (
	"bytes"
	"encoding/binary"
	"errors"

	"arc-spruce.invalid/artifact/internal/boundedcache"
	"arc-spruce.invalid/artifact/internal/modarith"
	"github.com/tuneinsight/lattigo/v4/ring"
)

type interpolationPlan struct {
	mod   uint64
	ncols int
	ell   int
	xs    []uint64
	basis [][]uint64
}

const interpolationPlanCacheCapacity = 32

var interpolationPlanCache = boundedcache.New[string, *interpolationPlan](interpolationPlanCacheCapacity)

func interpolationPlanCacheKey(xs []uint64, ncols, ell int, mod uint64) string {
	var buf bytes.Buffer
	buf.Grow(24 + len(xs)*8)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], mod)
	buf.Write(tmp[:])
	binary.LittleEndian.PutUint64(tmp[:], uint64(ncols))
	buf.Write(tmp[:])
	binary.LittleEndian.PutUint64(tmp[:], uint64(ell))
	buf.Write(tmp[:])
	for _, x := range xs {
		binary.LittleEndian.PutUint64(tmp[:], x)
		buf.Write(tmp[:])
	}
	return buf.String()
}

func subMod64Reduced(a, b, mod uint64) uint64 {
	if a >= b {
		return a - b
	}
	return a + mod - b
}

func buildInterpolationPlan(xs []uint64, ncols int, ell int, mod uint64) (*interpolationPlan, error) {
	m := ncols + ell
	if len(xs) != m {
		return nil, errors.New("interpolation plan: domain point length mismatch")
	}
	seen := make(map[uint64]struct{}, len(xs))
	xsMod := make([]uint64, len(xs))
	for i, x := range xs {
		if x >= mod {
			x %= mod
		}
		if _, ok := seen[x]; ok {
			return nil, errors.New("interpolation plan: duplicate domain point")
		}
		seen[x] = struct{}{}
		xsMod[i] = x
	}

	T := make([]uint64, m+1)
	T[0] = 1
	for _, xj := range xsMod {
		for k := m; k >= 1; k-- {
			T[k] = subMod64Reduced(T[k-1], modarith.MulReduced(xj, T[k], mod), mod)
		}
		T[0] = subMod64Reduced(0, modarith.MulReduced(xj, T[0], mod), mod)
	}

	basis := make([][]uint64, m)
	tmp := make([]uint64, m)
	for i, xi := range xsMod {
		tmp[m-1] = T[m]
		for k := m - 2; k >= 0; k-- {
			tmp[k] = modarith.AddReduced(T[k+1], modarith.MulReduced(xi, tmp[k+1], mod), mod)
		}
		denom := uint64(1)
		for j, xj := range xsMod {
			if j == i {
				continue
			}
			denom = modarith.MulReduced(denom, subMod64Reduced(xi, xj, mod), mod)
		}
		if denom == 0 {
			return nil, errors.New("interpolation plan: denom not invertible")
		}
		invDen := ring.ModExp(denom, mod-2, mod)
		rowBasis := make([]uint64, m)
		for k := 0; k < m; k++ {
			rowBasis[k] = modarith.MulReduced(tmp[k], invDen, mod)
		}
		basis[i] = rowBasis
	}

	return &interpolationPlan{
		mod:   mod,
		ncols: ncols,
		ell:   ell,
		xs:    xsMod,
		basis: basis,
	}, nil
}

func getInterpolationPlan(xs []uint64, ncols int, ell int, mod uint64) (*interpolationPlan, error) {
	key := interpolationPlanCacheKey(xs, ncols, ell, mod)
	return interpolationPlanCache.GetOrCreate(key, func() (*interpolationPlan, error) {
		return buildInterpolationPlan(xs, ncols, ell, mod)
	})
}

func interpolateRowCoeffsWithPlan(
	row []uint64,
	mask []uint64,
	plan *interpolationPlan,
) ([]uint64, error) {
	if plan == nil {
		return nil, errors.New("interpolateRow: nil interpolation plan")
	}
	ncols := plan.ncols
	ell := plan.ell
	m := ncols + ell
	if len(row) != ncols || len(mask) != ell {
		return nil, errors.New("interpolateRow: row/mask length mismatch")
	}
	ys := make([]uint64, m)
	copy(ys[:ncols], row)
	copy(ys[ncols:], mask)
	Pcoefs := make([]uint64, m)
	for i, yi := range ys {
		if yi >= plan.mod {
			yi %= plan.mod
		}
		if yi == 0 {
			continue
		}
		basis := plan.basis[i]
		for k := 0; k < m; k++ {
			Pcoefs[k] = modarith.AddReduced(Pcoefs[k], modarith.MulReduced(basis[k], yi, plan.mod), plan.mod)
		}
	}
	for len(Pcoefs) > 1 && Pcoefs[len(Pcoefs)-1] == 0 {
		Pcoefs = Pcoefs[:len(Pcoefs)-1]
	}
	return Pcoefs, nil
}

func evalWeightsWithPlan(plan *interpolationPlan, xs []uint64) ([][]uint64, error) {
	if plan == nil {
		return nil, errors.New("evalWeights: nil interpolation plan")
	}
	weights := make([][]uint64, len(xs))
	for t, x := range xs {
		x %= plan.mod
		row := make([]uint64, len(plan.basis))
		for i := range plan.basis {
			row[i] = evalPolyCoeffs(plan.basis[i], x, plan.mod)
		}
		weights[t] = row
	}
	return weights, nil
}

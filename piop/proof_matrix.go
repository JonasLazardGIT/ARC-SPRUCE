package piop

import (
	"sync"

	decs "arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/modarith"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func copyMatrix(src [][]uint64) [][]uint64 {
	if src == nil {
		return nil
	}
	out := make([][]uint64, len(src))
	for i := range src {
		out[i] = append([]uint64(nil), src[i]...)
	}
	return out
}

func matrixEqual(a, b [][]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if a[i][j] != b[i][j] {
				return false
			}
		}
	}
	return true
}

func kTensor3Equal(a, b [][][]kScalar) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if len(a[i][j]) != len(b[i][j]) {
				return false
			}
			for k := range a[i][j] {
				if len(a[i][j][k]) != len(b[i][j][k]) {
					return false
				}
				for t := range a[i][j][k] {
					if a[i][j][k][t] != b[i][j][k][t] {
						return false
					}
				}
			}
		}
	}
	return true
}

func copyKMatrix(src [][]kScalar) [][]kScalar {
	if src == nil {
		return nil
	}
	out := make([][]kScalar, len(src))
	for i := range src {
		if src[i] == nil {
			continue
		}
		row := make([]kScalar, len(src[i]))
		for j := range src[i] {
			if src[i][j] == nil {
				continue
			}
			scalar := make(kScalar, len(src[i][j]))
			copy(scalar, src[i][j])
			row[j] = scalar
		}
		out[i] = row
	}
	return out
}

func copyKTensor3(src [][][]kScalar) [][][]kScalar {
	if src == nil {
		return nil
	}
	out := make([][][]kScalar, len(src))
	for i := range src {
		if src[i] == nil {
			continue
		}
		out[i] = make([][]kScalar, len(src[i]))
		for j := range src[i] {
			poly := src[i][j]
			if poly == nil {
				continue
			}
			coeffs := make([]kScalar, len(poly))
			for k := range poly {
				if poly[k] == nil {
					continue
				}
				limbs := make(kScalar, len(poly[k]))
				copy(limbs, poly[k])
				coeffs[k] = limbs
			}
			out[i][j] = coeffs
		}
	}
	return out
}

func trimCoeffsCopy(src []uint64, q uint64) []uint64 {
	if len(src) == 0 {
		return []uint64{0}
	}
	out := make([]uint64, len(src))
	for i := range src {
		out[i] = src[i] % q
	}
	last := len(out) - 1
	for last > 0 && out[last] == 0 {
		last--
	}
	return out[:last+1]
}

func cloneDECSOpening(op *decs.DECSOpening) *decs.DECSOpening {
	if op == nil {
		return nil
	}
	clone := &decs.DECSOpening{
		Role:         op.Role,
		TapeBytes:    op.TapeBytes,
		PEncoding:    op.PEncoding,
		PColsEncoded: op.PColsEncoded,
		POmitCols:    append([]int(nil), op.POmitCols...),
		MEncoding:    op.MEncoding,
		MColsEncoded: op.MColsEncoded,
		MOmitCols:    append([]int(nil), op.MOmitCols...),
		MaskBase:     op.MaskBase,
		MaskCount:    op.MaskCount,
		Indices:      append([]int(nil), op.Indices...),
	}
	clone.TailCount = op.TailCount
	clone.IndexBitWidth = op.IndexBitWidth
	if len(op.IndexBits) > 0 {
		clone.IndexBits = append([]byte(nil), op.IndexBits...)
	}
	// copy metadata and packed buffers if present
	clone.R = op.R
	clone.Eta = op.Eta
	if op.PvalsBits != nil {
		clone.PvalsBits = append([]byte(nil), op.PvalsBits...)
	}
	clone.PvalsBitWidth = op.PvalsBitWidth
	if op.MvalsBits != nil {
		clone.MvalsBits = append([]byte(nil), op.MvalsBits...)
	}
	clone.MvalsBitWidth = op.MvalsBitWidth
	if len(op.Pvals) > 0 {
		clone.Pvals = make([][]uint64, len(op.Pvals))
		for i := range op.Pvals {
			clone.Pvals[i] = append([]uint64(nil), op.Pvals[i]...)
		}
	}
	if len(op.Mvals) > 0 {
		clone.Mvals = make([][]uint64, len(op.Mvals))
		for i := range op.Mvals {
			clone.Mvals[i] = append([]uint64(nil), op.Mvals[i]...)
		}
	}
	if len(op.Nodes) > 0 {
		clone.Nodes = make([][]byte, len(op.Nodes))
		for i := range op.Nodes {
			clone.Nodes[i] = append([]byte(nil), op.Nodes[i]...)
		}
	}
	if len(op.Tapes) > 0 {
		clone.Tapes = make([][]byte, len(op.Tapes))
		for i := range op.Tapes {
			clone.Tapes[i] = append([]byte(nil), op.Tapes[i]...)
		}
	}
	return clone
}

func maybeCompressPCSOpeningPvals(open *decs.DECSOpening, coeffMatrix [][]uint64, mod uint64, requestedWorkers ...int) {
	if open == nil || open.R <= 0 || len(open.Pvals) == 0 || len(coeffMatrix) == 0 {
		return
	}
	omitCols, ok := compressionPivotCols(coeffMatrix, open.R, mod, requestedWorkers...)
	if !ok || len(omitCols) == 0 || len(omitCols) >= open.R {
		return
	}
	keepCols := compressionKeepCols(open.R, omitCols)
	if len(keepCols) == 0 {
		return
	}
	compressed := make([][]uint64, len(open.Pvals))
	for i := range open.Pvals {
		if len(open.Pvals[i]) != open.R {
			return
		}
		row := make([]uint64, len(keepCols))
		for j, col := range keepCols {
			row[j] = open.Pvals[i][col] % mod
		}
		compressed[i] = row
	}
	open.PEncoding = 1
	open.PColsEncoded = len(keepCols)
	open.POmitCols = append([]int(nil), omitCols...)
	open.Pvals = compressed
}

func omitAllPCSOpeningMvals(open *decs.DECSOpening) {
	if open == nil {
		return
	}
	eta := open.Eta
	if eta <= 0 && len(open.Mvals) > 0 {
		eta = len(open.Mvals[0])
	}
	if eta <= 0 {
		return
	}
	omit := make([]int, eta)
	for i := range omit {
		omit[i] = i
	}
	open.MEncoding = 1
	open.MColsEncoded = 0
	open.MOmitCols = omit
	open.Mvals = nil
	open.MvalsBits = nil
	open.MvalsBitWidth = 0
}

func compressionKeepCols(total int, omit []int) []int {
	if total <= 0 {
		return nil
	}
	omitSet := make(map[int]struct{}, len(omit))
	for _, col := range omit {
		if col >= 0 && col < total {
			omitSet[col] = struct{}{}
		}
	}
	out := make([]int, 0, total-len(omitSet))
	for col := 0; col < total; col++ {
		if _, drop := omitSet[col]; drop {
			continue
		}
		out = append(out, col)
	}
	return out
}

func compressionPivotCols(coeff [][]uint64, colCount int, mod uint64, requestedWorkers ...int) ([]int, bool) {
	rows := len(coeff)
	if rows == 0 || colCount <= 0 {
		return nil, false
	}
	a := make([][]uint64, rows)
	for i := 0; i < rows; i++ {
		if len(coeff[i]) < colCount {
			return nil, false
		}
		a[i] = make([]uint64, colCount)
		for j := 0; j < colCount; j++ {
			a[i][j] = coeff[i][j] % mod
		}
	}
	// mod is a ~20-bit prime, so entries stay < mod and every product fits in
	// one 64-bit word: use a Barrett reducer instead of a hardware division per
	// multiply, and subtract without redundant reduction guards.
	red := modarith.NewReducer64(mod)
	// Eliminate rows [rStart,rEnd) against the (read-only) pivot row arow. Rows
	// are disjoint, so this range can be split across goroutines safely.
	eliminate := func(rStart, rEnd, col int, arow []uint64) {
		for r := rStart; r < rEnd; r++ {
			factor := a[r][col] % mod
			if factor == 0 {
				continue
			}
			ar := a[r]
			for c := col; c < colCount; c++ {
				term := red.MulReduced(factor, arow[c])
				if av := ar[c]; av >= term {
					ar[c] = av - term
				} else {
					ar[c] = av + mod - term
				}
			}
		}
	}
	workers := 1
	if len(requestedWorkers) > 0 && requestedWorkers[0] > 1 {
		workers = requestedWorkers[0]
	}
	pivots := make([]int, 0, rows)
	row := 0
	for col := 0; col < colCount && row < rows; col++ {
		pivot := -1
		for r := row; r < rows; r++ {
			if a[r][col]%mod != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			continue
		}
		if pivot != row {
			a[row], a[pivot] = a[pivot], a[row]
		}
		arow := a[row]
		invPivot := ring.ModExp(arow[col]%mod, mod-2, mod)
		for c := col; c < colCount; c++ {
			arow[c] = red.MulReduced(arow[c], invPivot)
		}
		// Row elimination is independent per row: fan out when the remaining
		// submatrix is large enough to amortize the goroutine overhead.
		nrem := rows - (row + 1)
		if workers > 1 && nrem >= 2*workers && nrem*(colCount-col) >= 1<<15 {
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				s := row + 1 + w*nrem/workers
				e := row + 1 + (w+1)*nrem/workers
				if s >= e {
					continue
				}
				wg.Add(1)
				go func(s, e int) {
					defer wg.Done()
					eliminate(s, e, col, arow)
				}(s, e)
			}
			wg.Wait()
		} else {
			eliminate(row+1, rows, col, arow)
		}
		pivots = append(pivots, col)
		row++
	}
	return pivots, row == rows
}

func bytesFromUint64Matrix(mat [][]uint64) []byte {
	return bytesU64Mat(mat)
}

// unpackUint64Matrix reconstructs a matrix from a flat little-endian byte slice.
// rows/cols must be provided; returns nil if lengths are inconsistent.

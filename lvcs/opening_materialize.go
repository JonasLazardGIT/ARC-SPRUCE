package lvcs

import (
	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/modarith"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func materializeEncodedPvals(open *decs.DECSOpening, entryCount, cols int) ([][]uint64, bool) {
	if open == nil || cols <= 0 {
		return nil, false
	}
	view, err := decs.NewOpeningView(open)
	if err != nil || view.EntryCount() != entryCount || view.PColumns() != cols {
		return nil, false
	}
	rows := make([][]uint64, entryCount)
	for i := 0; i < entryCount; i++ {
		row := make([]uint64, cols)
		for j := 0; j < cols; j++ {
			value, ok := view.P(i, j)
			if !ok {
				return nil, false
			}
			row[j] = value
		}
		rows[i] = row
	}
	open.Pvals = rows
	open.PvalsBits = nil
	open.PvalsBitWidth = 0
	return rows, true
}

func reconstructMvals(open *decs.DECSOpening, entryCount int, points *swdomain.Prepared, gamma [][]uint64, rFormal [][]uint64, mod uint64) bool {
	if open == nil || points == nil || open.Eta < 0 {
		return false
	}
	if open.MEncoding != decs.ResidueEncodingOmitColumns {
		return false
	}
	if len(gamma) < open.Eta || len(rFormal) < open.Eta || open.R <= 0 {
		return false
	}
	omitCols := append([]int(nil), open.MOmitCols...)
	if !equalIntSlicesExact(omitCols, sortedIntsCopy(omitCols)) {
		return false
	}
	keepCols := complementCols(open.Eta, omitCols)
	if open.MColsEncoded != len(keepCols) {
		return false
	}
	encodedRows, ok := materializeEncodedMvals(open, entryCount, len(keepCols))
	if !ok {
		return false
	}
	fullRows := make([][]uint64, entryCount)
	for t := 0; t < entryCount; t++ {
		idx := open.IndexAt(t)
		if idx < 0 || idx >= points.Len() {
			return false
		}
		x := points.At(idx) % mod
		row := make([]uint64, open.Eta)
		for j, col := range keepCols {
			row[col] = encodedRows[t][j] % mod
		}
		for _, k := range omitCols {
			if len(gamma[k]) < open.R {
				return false
			}
			rkx := evalPolyCoeffs(rFormal[k], x, mod)
			sum := uint64(0)
			for j := 0; j < open.R; j++ {
				sum = modarith.MulAdd(sum, gamma[k][j], open.Pvals[t][j], mod)
			}
			row[k] = subMod64(rkx, sum, mod)
		}
		fullRows[t] = row
	}
	open.Mvals = fullRows
	return true
}

func materializeEncodedMvals(open *decs.DECSOpening, entryCount, cols int) ([][]uint64, bool) {
	if open == nil || cols < 0 {
		return nil, false
	}
	view, err := decs.NewOpeningView(open)
	if err != nil || view.EntryCount() != entryCount || view.MColumns() != cols {
		return nil, false
	}
	rows := make([][]uint64, entryCount)
	for i := 0; i < entryCount; i++ {
		row := make([]uint64, cols)
		for j := 0; j < cols; j++ {
			value, ok := view.M(i, j)
			if !ok {
				return nil, false
			}
			row[j] = value
		}
		rows[i] = row
	}
	open.Mvals = rows
	open.MvalsBits = nil
	open.MvalsBitWidth = 0
	return rows, true
}

func sortedIntsCopy(in []int) []int {
	out := append([]int(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func equalIntSlicesExact(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func indexOfInt(vals []int, target int) int {
	for i, v := range vals {
		if v == target {
			return i
		}
	}
	return -1
}

func complementCols(total int, omit []int) []int {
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

func pivotColumnsFullRank(C [][]uint64, colCount int, mod uint64) ([]int, bool) {
	m := len(C)
	if m == 0 || colCount <= 0 {
		return nil, false
	}
	a := make([][]uint64, m)
	for i := 0; i < m; i++ {
		if len(C[i]) < colCount {
			return nil, false
		}
		a[i] = make([]uint64, colCount)
		for j := 0; j < colCount; j++ {
			a[i][j] = C[i][j] % mod
		}
	}
	pivots := make([]int, 0, m)
	row := 0
	for col := 0; col < colCount && row < m; col++ {
		pivot := -1
		for r := row; r < m; r++ {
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
		invPivot := ring.ModExp(a[row][col]%mod, mod-2, mod)
		for cc := col; cc < colCount; cc++ {
			a[row][cc] = modarith.Mul(a[row][cc], invPivot, mod)
		}
		for rr := row + 1; rr < m; rr++ {
			f := a[rr][col] % mod
			if f == 0 {
				continue
			}
			for cc := col; cc < colCount; cc++ {
				term := modarith.Mul(f, a[row][cc], mod)
				a[rr][cc] = subMod64(a[rr][cc], term, mod)
			}
		}
		pivots = append(pivots, col)
		row++
	}
	return pivots, row == m
}

func invertMatrixMod(a [][]uint64, mod uint64) ([][]uint64, bool) {
	n := len(a)
	if n == 0 {
		return nil, false
	}
	aug := make([][]uint64, n)
	for i := 0; i < n; i++ {
		if len(a[i]) != n {
			return nil, false
		}
		aug[i] = make([]uint64, 2*n)
		for j := 0; j < n; j++ {
			aug[i][j] = a[i][j] % mod
		}
		aug[i][n+i] = 1
	}
	for col := 0; col < n; col++ {
		pivot := -1
		for r := col; r < n; r++ {
			if aug[r][col]%mod != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return nil, false
		}
		if pivot != col {
			aug[col], aug[pivot] = aug[pivot], aug[col]
		}
		invPivot := ring.ModExp(aug[col][col]%mod, mod-2, mod)
		for j := 0; j < 2*n; j++ {
			aug[col][j] = modarith.Mul(aug[col][j], invPivot, mod)
		}
		for r := 0; r < n; r++ {
			if r == col {
				continue
			}
			f := aug[r][col] % mod
			if f == 0 {
				continue
			}
			for j := 0; j < 2*n; j++ {
				term := modarith.Mul(f, aug[col][j], mod)
				aug[r][j] = subMod64(aug[r][j], term, mod)
			}
		}
	}
	inv := make([][]uint64, n)
	for i := 0; i < n; i++ {
		inv[i] = make([]uint64, n)
		copy(inv[i], aug[i][n:])
	}
	return inv, true
}

func mulMatVecMod(a [][]uint64, x []uint64, mod uint64) []uint64 {
	out := make([]uint64, len(a))
	for i := range a {
		sum := uint64(0)
		for j := 0; j < len(a[i]) && j < len(x); j++ {
			sum = modarith.MulAdd(sum, a[i][j], x[j], mod)
		}
		out[i] = sum
	}
	return out
}

func subMod64(a, b, mod uint64) uint64 {
	if a >= mod {
		a %= mod
	}
	if b >= mod {
		b %= mod
	}
	if a >= b {
		return a - b
	}
	return a + mod - b
}

// equalSets checks multisets equality of int slices.
func equalSets(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[int]int, len(a))
	for _, x := range a {
		seen[x]++
	}
	for _, y := range b {
		if seen[y] == 0 {
			return false
		}
		seen[y]--
	}
	return true
}

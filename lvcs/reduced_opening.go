package lvcs

import (
	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/modarith"
)

func prepareReducedOpening(
	open *decs.DECSOpening,
	coefficients [][]uint64,
	tail []int,
	points *swdomain.Prepared,
	targetsAtTail [][]uint64,
	plan *reducedEvaluationReconstructionPlan,
	gamma [][]uint64,
	formalRows [][]uint64,
	modulus uint64,
) bool {
	if open == nil || points == nil || open.MaskCount != 0 {
		return false
	}
	entryCount := open.EntryCount()
	if entryCount <= 0 || entryCount != len(tail) {
		return false
	}
	if open.R <= 0 || len(coefficients) == 0 || len(coefficients[0]) < open.R {
		return false
	}
	if open.PEncoding != decs.ResidueEncodingOmitColumns {
		return false
	}
	if plan == nil || len(plan.omitCols) == 0 || len(plan.omitCols) != len(coefficients) || len(plan.aInv) != len(coefficients) {
		return false
	}
	if len(open.POmitCols) > 0 && !equalIntSlicesExact(plan.omitCols, open.POmitCols) {
		return false
	}
	if open.PColsEncoded != len(plan.keepCols) {
		return false
	}
	encodedRows, ok := materializeEncodedPvals(open, entryCount, open.PColsEncoded)
	if !ok || len(targetsAtTail) != len(coefficients) {
		return false
	}
	for row := range targetsAtTail {
		if len(targetsAtTail[row]) != len(tail) {
			return false
		}
	}
	tailPosition := make(map[int]int, len(tail))
	for position, index := range tail {
		if index < 0 || index >= points.Len() {
			return false
		}
		if _, duplicate := tailPosition[index]; duplicate {
			return false
		}
		tailPosition[index] = position
	}
	seen := make(map[int]struct{}, entryCount)
	fullRows := make([][]uint64, entryCount)
	for rowIndex := 0; rowIndex < entryCount; rowIndex++ {
		index := open.IndexAt(rowIndex)
		if index < 0 || index >= points.Len() {
			return false
		}
		position, ok := tailPosition[index]
		if !ok {
			return false
		}
		if _, duplicate := seen[index]; duplicate {
			return false
		}
		seen[index] = struct{}{}
		rightHandSide := make([]uint64, len(coefficients))
		for query := range coefficients {
			rightHandSide[query] = targetsAtTail[query][position] % modulus
			known := uint64(0)
			for encodedColumn, column := range plan.keepCols {
				known = modarith.MulAdd(known, coefficients[query][column], encodedRows[rowIndex][encodedColumn], modulus)
			}
			rightHandSide[query] = subMod64(rightHandSide[query], known, modulus)
		}
		missing := mulMatVecMod(plan.aInv, rightHandSide, modulus)
		row := make([]uint64, open.R)
		for encodedColumn, column := range plan.keepCols {
			row[column] = encodedRows[rowIndex][encodedColumn] % modulus
		}
		for omittedColumn, column := range plan.omitCols {
			row[column] = missing[omittedColumn] % modulus
		}
		fullRows[rowIndex] = row
	}
	if len(seen) != len(tailPosition) {
		return false
	}
	open.Pvals = fullRows
	if !ensureCanonicalMOmission(open) {
		return false
	}
	return reconstructMvals(open, entryCount, points, gamma, formalRows, modulus)
}

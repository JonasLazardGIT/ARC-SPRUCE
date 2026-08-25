package piop

import (
	"errors"
	"fmt"

	decs "arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/modarith"
)

func resolveProofQPayloadRows(proof *Proof, rhoQ, degreeBound int, q uint64) ([][]uint64, error) {
	if proof == nil {
		return nil, errors.New("nil proof")
	}
	rows := proof.QPayloadMatrix()
	if len(rows) == 0 {
		return nil, errors.New("missing Q coefficient payload")
	}
	if rhoQ > 0 && len(rows) != rhoQ {
		return nil, fmt.Errorf("row count=%d want %d", len(rows), rhoQ)
	}
	for i, row := range rows {
		if len(row) == 0 {
			return nil, fmt.Errorf("row %d is empty", i)
		}
		for j, value := range row {
			if value >= q {
				return nil, fmt.Errorf("row %d coefficient %d is outside the field", i, j)
			}
		}
		for degree := degreeBound + 1; degree < len(row); degree++ {
			if row[degree]%q != 0 {
				return nil, fmt.Errorf("row %d exceeds degree bound %d at coefficient %d", i, degreeBound, degree)
			}
		}
	}
	return rows, nil
}

func buildQPayloadTailOpening(qRows [][]uint64, indices []int, points []uint64, q uint64) (*decs.DECSOpening, error) {
	if len(qRows) == 0 {
		return nil, errors.New("missing Q payload rows")
	}
	if len(indices) == 0 {
		return nil, nil
	}
	pvals := make([][]uint64, len(indices))
	for position, index := range indices {
		if index < 0 || index >= len(points) {
			return nil, fmt.Errorf("tail index %d outside domain", index)
		}
		x := points[index] % q
		pvals[position] = make([]uint64, len(qRows))
		for row := range qRows {
			pvals[position][row] = evalPoly(qRows[row], x, q) % q
		}
	}
	return &decs.DECSOpening{
		Indices:   append([]int(nil), indices...),
		Pvals:     pvals,
		R:         len(qRows),
		TailCount: len(indices),
	}, nil
}

func verifySumOnQPayload(qRows [][]uint64, ncols int, points []uint64, q uint64) (ok bool, badRow int, badSum uint64) {
	if len(qRows) == 0 || ncols <= 0 || ncols > len(points) {
		return false, -1, 0
	}
	for row := range qRows {
		sum := uint64(0)
		for column := 0; column < ncols; column++ {
			sum = modarith.MulAdd(sum, 1, evalPoly(qRows[row], points[column]%q, q)%q, q)
		}
		if sum%q != 0 {
			return false, row, sum % q
		}
	}
	return true, -1, 0
}

func kMatrixEqual(a, b [][]kScalar) bool {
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
			for limb := range a[i][j] {
				if a[i][j][limb] != b[i][j][limb] {
					return false
				}
			}
		}
	}
	return true
}

func equalIntSlices(a, b []int) bool {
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

func validateDistinctIndicesInRange(indices []int, start, end int) error {
	if end < start {
		return fmt.Errorf("invalid range [%d,%d)", start, end)
	}
	previous := -1
	for _, index := range indices {
		if index < start || index >= end {
			return fmt.Errorf("index %d outside [%d,%d)", index, start, end)
		}
		if index <= previous {
			return fmt.Errorf("indices are not strictly increasing at %d", index)
		}
		previous = index
	}
	return nil
}

// expandPackedOpening materializes packed residues and indices while retaining
// the sole positional-frontier authentication representation unchanged.

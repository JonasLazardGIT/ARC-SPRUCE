package piop

import "arc-spruce.invalid/artifact/decs"

func varintSize(value int) int {
	if value < 0 {
		value = -value
	}
	size := 1
	for unsigned := uint64(value); unsigned >= 0x80; unsigned >>= 7 {
		size++
	}
	return size
}

func matrixAuditCols(matrix [][]uint64) int {
	columns := 0
	for _, row := range matrix {
		if len(row) > columns {
			columns = len(row)
		}
	}
	return columns
}

func matrixAuditMaxValue(matrix [][]uint64) uint64 {
	var maximum uint64
	for _, row := range matrix {
		for _, value := range row {
			if value > maximum {
				maximum = value
			}
		}
	}
	return maximum
}

func openingAuditPCols(opening *decs.DECSOpening) int {
	if opening == nil {
		return 0
	}
	if opening.PEncoding != decs.ResidueEncodingPlain {
		return max(opening.PColsEncoded, 0)
	}
	if opening.R > 0 {
		return opening.R
	}
	if len(opening.Pvals) > 0 {
		return len(opening.Pvals[0])
	}
	return 0
}

func openingAuditMCols(opening *decs.DECSOpening) int {
	if opening == nil {
		return 0
	}
	if opening.MEncoding != decs.ResidueEncodingPlain {
		return max(opening.MColsEncoded, 0)
	}
	if opening.Eta > 0 {
		return opening.Eta
	}
	if len(opening.Mvals) > 0 {
		return len(opening.Mvals[0])
	}
	return 0
}

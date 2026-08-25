package decs

import "fmt"

type OpeningPackOptions struct {
	// NLeaves determines the fixed index width.
	NLeaves int
	// FieldBitWidth fixes both P/M residue streams.
	FieldBitWidth uint8
}

// PackOpening uses the manifest-bound fixed widths after validating every
// dimension. Malformed matrices cannot panic or leave a partial mutation.
func PackOpening(op *DECSOpening, opts OpeningPackOptions) error {
	if err := validateOpeningPackInput(op, opts); err != nil {
		return err
	}
	op.packResiduesFixed(int(opts.FieldBitWidth))
	op.packTailIndicesFixed(bitWidthForCount(opts.NLeaves))
	return nil
}

func validateOpeningPackInput(op *DECSOpening, opts OpeningPackOptions) error {
	if op == nil {
		return fmt.Errorf("decs: cannot pack a nil opening")
	}
	if op.PEncoding > ResidueEncodingOmitColumns || op.MEncoding > ResidueEncodingOmitColumns {
		return fmt.Errorf("decs: unsupported residue encoding")
	}
	if err := validateOpeningIndexEncoding(op); err != nil {
		return err
	}
	if opts.FieldBitWidth == 0 || opts.FieldBitWidth > 64 {
		return fmt.Errorf("decs: field width=%d outside [1,64]", opts.FieldBitWidth)
	}
	if opts.NLeaves <= 0 {
		return fmt.Errorf("decs: opening requires a positive leaf count")
	}
	if _, err := NewOpeningView(op); err != nil {
		return fmt.Errorf("decs: invalid opening before packing: %w", err)
	}
	for position := 0; position < op.EntryCount(); position++ {
		index := op.IndexAt(position)
		if index < 0 || index >= opts.NLeaves {
			return fmt.Errorf("decs: opening index[%d]=%d outside [0,%d)", position, index, opts.NLeaves)
		}
	}
	if err := validateOpeningMatrixForPack("P", op.Pvals, openingPackPCols(op), op.EntryCount()); err != nil {
		return err
	}
	if err := validateOpeningMatrixForPack("M", op.Mvals, openingPackMCols(op), op.EntryCount()); err != nil {
		return err
	}
	width := int(opts.FieldBitWidth)
	if selectBitWidth(maxMatrixValue(op.Pvals)) > width || selectBitWidth(maxMatrixValue(op.Mvals)) > width {
		return fmt.Errorf("decs: opening residue exceeds fixed field width=%d", width)
	}
	return nil
}

func openingPackPCols(op *DECSOpening) int {
	if op.PEncoding == ResidueEncodingOmitColumns {
		return op.PColsEncoded
	}
	return op.R
}

func openingPackMCols(op *DECSOpening) int {
	if op.MEncoding == ResidueEncodingOmitColumns {
		return op.MColsEncoded
	}
	return op.Eta
}

func validateOpeningMatrixForPack(name string, rows [][]uint64, columns, entries int) error {
	if columns < 0 {
		return fmt.Errorf("decs: %s matrix column count=%d is negative", name, columns)
	}
	if columns == 0 {
		if len(rows) != 0 {
			return fmt.Errorf("decs: %s matrix carries rows with no encoded columns", name)
		}
		return nil
	}
	if len(rows) != entries {
		return fmt.Errorf("decs: %s row count=%d want=%d", name, len(rows), entries)
	}
	for rowIndex, row := range rows {
		if len(row) != columns {
			return fmt.Errorf("decs: %s row[%d] width=%d want=%d", name, rowIndex, len(row), columns)
		}
	}
	return nil
}

func bitWidthForCount(n int) int {
	if n <= 1 {
		return 1
	}
	width := 0
	for value := n - 1; value > 0; value >>= 1 {
		width++
	}
	return width
}

func (op *DECSOpening) packResiduesFixed(width int) {
	op.packPvalsFixed(width)
	op.packMvalsFixed(width)
}

func (op *DECSOpening) packPvalsFixed(width int) {
	if op == nil || len(op.Pvals) == 0 {
		return
	}
	pCols := openingPackPCols(op)
	op.PvalsBits = packFlatUintMatrix(op.Pvals, pCols, width)
	op.PvalsBitWidth = uint8(width)
	op.Pvals = nil
}

func (op *DECSOpening) packMvalsFixed(width int) {
	if op == nil || len(op.Mvals) == 0 {
		return
	}
	mCols := openingPackMCols(op)
	op.MvalsBits = packFlatUintMatrix(op.Mvals, mCols, width)
	op.MvalsBitWidth = uint8(width)
	op.Mvals = nil
}

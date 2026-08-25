package decs

import "fmt"

// OpeningView is an immutable, structurally validated view of the indices and
// residues in a DECS opening. It owns every byte and value it reads; later
// mutation of the source cannot change the view.
type OpeningView struct {
	indices []int
	p       openingResidueView
	m       openingResidueView
}

type openingAuthenticationView struct {
	tapes [][]byte
	nodes [][]byte
}

type openingResidueView struct {
	columns  int
	bitWidth int
	values   []uint64
	bits     []byte
}

// NewOpeningView validates the exact index and residue representation before
// copying it into an immutable view. Omission-compressed values may be in one
// of two precise states: transmitted columns, or the full matrix reconstructed
// by the verifier. Plain and packed representations may never be mixed.
func NewOpeningView(open *DECSOpening) (*OpeningView, error) {
	if open == nil {
		return nil, fmt.Errorf("decs: nil opening")
	}
	if err := validateOpeningIndexEncoding(open); err != nil {
		return nil, err
	}
	entries := open.EntryCount()
	if entries <= 0 {
		return nil, fmt.Errorf("decs: opening has no entries")
	}
	indices := make([]int, entries)
	for position := range indices {
		index := open.IndexAt(position)
		if index < 0 {
			return nil, fmt.Errorf("decs: malformed opening index at position %d", position)
		}
		indices[position] = index
	}
	p, err := newOpeningResidueView("P", entries, open.R, open.PEncoding, open.PColsEncoded, open.POmitCols, open.Pvals, open.PvalsBits, open.PvalsBitWidth)
	if err != nil {
		return nil, err
	}
	m, err := newOpeningResidueView("M", entries, open.Eta, open.MEncoding, open.MColsEncoded, open.MOmitCols, open.Mvals, open.MvalsBits, open.MvalsBitWidth)
	if err != nil {
		return nil, err
	}
	return &OpeningView{
		indices: indices,
		p:       p,
		m:       m,
	}, nil
}

func newOpeningAuthenticationView(open *DECSOpening, entries int) (*openingAuthenticationView, error) {
	if open == nil || entries <= 0 {
		return nil, fmt.Errorf("decs: opening authentication requires positive entries")
	}
	if len(open.Tapes) == 0 {
		if open.TapeBytes != 0 {
			return nil, fmt.Errorf("decs: opening declares tape width=%d without tapes", open.TapeBytes)
		}
		return &openingAuthenticationView{nodes: cloneOpeningByteRows(open.Nodes)}, nil
	}
	if open.TapeBytes <= 0 {
		return nil, fmt.Errorf("decs: opening has tapes without a positive tape width")
	}
	if len(open.Tapes) != entries {
		return nil, fmt.Errorf("decs: opening tape count=%d want=%d", len(open.Tapes), entries)
	}
	for position, tape := range open.Tapes {
		if len(tape) != open.TapeBytes {
			return nil, fmt.Errorf("decs: opening tape[%d] width=%d want=%d", position, len(tape), open.TapeBytes)
		}
	}
	return &openingAuthenticationView{
		tapes: cloneOpeningByteRows(open.Tapes),
		nodes: cloneOpeningByteRows(open.Nodes),
	}, nil
}

func cloneOpeningByteRows(rows [][]byte) [][]byte {
	if rows == nil {
		return nil
	}
	cloned := make([][]byte, len(rows))
	for row := range rows {
		cloned[row] = append([]byte(nil), rows[row]...)
	}
	return cloned
}

func newOpeningResidueView(
	name string,
	entries, fullColumns int,
	encoding uint8,
	encodedColumns int,
	omittedColumns []int,
	rows [][]uint64,
	bits []byte,
	bitWidth uint8,
) (openingResidueView, error) {
	if fullColumns < 0 {
		return openingResidueView{}, fmt.Errorf("decs: %s full column count=%d is negative", name, fullColumns)
	}
	if encoding > ResidueEncodingOmitColumns {
		return openingResidueView{}, fmt.Errorf("decs: unsupported %s residue encoding %d", name, encoding)
	}
	if encoding == ResidueEncodingPlain {
		if encodedColumns != 0 || len(omittedColumns) != 0 {
			return openingResidueView{}, fmt.Errorf("decs: plain %s residues carry omission metadata", name)
		}
		encodedColumns = fullColumns
	} else {
		if encodedColumns < 0 || encodedColumns > fullColumns {
			return openingResidueView{}, fmt.Errorf("decs: encoded %s columns=%d outside [0,%d]", name, encodedColumns, fullColumns)
		}
		if err := validateOmittedColumns(name, omittedColumns, fullColumns, encodedColumns); err != nil {
			return openingResidueView{}, err
		}
	}

	if len(rows) > 0 && len(bits) > 0 {
		return openingResidueView{}, fmt.Errorf("decs: %s residues mix plain and packed storage", name)
	}
	if len(rows) > 0 {
		if bitWidth != 0 {
			return openingResidueView{}, fmt.Errorf("decs: plain %s residues carry bit width %d", name, bitWidth)
		}
		if len(rows) != entries {
			return openingResidueView{}, fmt.Errorf("decs: %s row count=%d want=%d", name, len(rows), entries)
		}
		columns := len(rows[0])
		if columns != encodedColumns && !(encoding == ResidueEncodingOmitColumns && columns == fullColumns) {
			return openingResidueView{}, fmt.Errorf("decs: %s row width=%d want encoded=%d or reconstructed=%d", name, columns, encodedColumns, fullColumns)
		}
		values, err := flattenOpeningRows(name, rows, entries, columns)
		if err != nil {
			return openingResidueView{}, err
		}
		return openingResidueView{columns: columns, values: values}, nil
	}

	if len(bits) == 0 {
		if bitWidth != 0 {
			return openingResidueView{}, fmt.Errorf("decs: empty %s residue stream carries bit width %d", name, bitWidth)
		}
		if encodedColumns != 0 {
			return openingResidueView{}, fmt.Errorf("decs: missing %s residues for %d encoded columns", name, encodedColumns)
		}
		return openingResidueView{}, nil
	}
	width := int(bitWidth)
	if width <= 0 || width > 64 {
		return openingResidueView{}, fmt.Errorf("decs: packed %s width=%d outside [1,64]", name, width)
	}
	if encodedColumns <= 0 {
		return openingResidueView{}, fmt.Errorf("decs: packed %s residues have no encoded columns", name)
	}
	if err := validatePackedResidueBytes(name, bits, entries, encodedColumns, width); err != nil {
		return openingResidueView{}, err
	}
	return openingResidueView{
		columns:  encodedColumns,
		bitWidth: width,
		bits:     append([]byte(nil), bits...),
	}, nil
}

func validateOmittedColumns(name string, columns []int, fullColumns, encodedColumns int) error {
	// Reduced LVCS verification may derive the omission set from its trusted
	// linear map before materialization. A present list is canonical and exact;
	// an absent list is validated by that reconstruction stage.
	if len(columns) == 0 {
		return nil
	}
	if len(columns) != fullColumns-encodedColumns {
		return fmt.Errorf("decs: %s omitted column count=%d want=%d", name, len(columns), fullColumns-encodedColumns)
	}
	previous := -1
	for position, column := range columns {
		if column < 0 || column >= fullColumns {
			return fmt.Errorf("decs: %s omitted column[%d]=%d outside [0,%d)", name, position, column, fullColumns)
		}
		if column <= previous {
			return fmt.Errorf("decs: %s omitted columns are not strictly increasing", name)
		}
		previous = column
	}
	return nil
}

func flattenOpeningRows(name string, rows [][]uint64, entries, columns int) ([]uint64, error) {
	if columns < 0 || (columns > 0 && entries > int(^uint(0)>>1)/columns) {
		return nil, fmt.Errorf("decs: %s residue dimensions overflow", name)
	}
	values := make([]uint64, 0, entries*columns)
	for rowIndex, row := range rows {
		if len(row) != columns {
			return nil, fmt.Errorf("decs: %s row[%d] width=%d want=%d", name, rowIndex, len(row), columns)
		}
		values = append(values, row...)
	}
	return values, nil
}

func validatePackedResidueBytes(name string, bits []byte, entries, columns, width int) error {
	maxInt := int(^uint(0) >> 1)
	if columns > 0 && entries > maxInt/columns {
		return fmt.Errorf("decs: packed %s residue count overflows", name)
	}
	values := entries * columns
	if width > 0 && values > maxInt/width {
		return fmt.Errorf("decs: packed %s residue size overflows", name)
	}
	totalBits := values * width
	if totalBits > maxInt-7 {
		return fmt.Errorf("decs: packed %s residue byte length overflows", name)
	}
	wantBytes := (totalBits + 7) / 8
	if len(bits) != wantBytes {
		return fmt.Errorf("decs: packed %s bytes=%d want=%d", name, len(bits), wantBytes)
	}
	if unused := wantBytes*8 - totalBits; unused > 0 {
		usedBits := 8 - unused
		if bits[wantBytes-1]>>usedBits != 0 {
			return fmt.Errorf("decs: non-canonical packed %s padding", name)
		}
	}
	return nil
}

// EntryCount returns the number of opened positions in the view.
func (view *OpeningView) EntryCount() int {
	if view == nil {
		return 0
	}
	return len(view.indices)
}

// PColumns returns the exact number of P columns represented by the view.
func (view *OpeningView) PColumns() int {
	if view == nil {
		return 0
	}
	return view.p.columns
}

// MColumns returns the exact number of M columns represented by the view.
func (view *OpeningView) MColumns() int {
	if view == nil {
		return 0
	}
	return view.m.columns
}

// PBitWidth returns zero for plain values and the validated packed width otherwise.
func (view *OpeningView) PBitWidth() int {
	if view == nil {
		return 0
	}
	return view.p.bitWidth
}

// Index returns one validated opening index.
func (view *OpeningView) Index(position int) (int, bool) {
	if view == nil || position < 0 || position >= len(view.indices) {
		return 0, false
	}
	return view.indices[position], true
}

// P returns one P residue when row and column are in range.
func (view *OpeningView) P(row, column int) (uint64, bool) {
	if view == nil {
		return 0, false
	}
	return view.p.value(row, column, len(view.indices))
}

// M returns one M residue when row and column are in range.
func (view *OpeningView) M(row, column int) (uint64, bool) {
	if view == nil {
		return 0, false
	}
	return view.m.value(row, column, len(view.indices))
}

func (view openingResidueView) value(row, column, entries int) (uint64, bool) {
	if row < 0 || row >= entries || column < 0 || column >= view.columns {
		return 0, false
	}
	index := row*view.columns + column
	if view.values != nil {
		return view.values[index], true
	}
	return unpackFlatUint(view.bits, index, view.bitWidth), true
}

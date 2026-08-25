package decs

import "testing"

func TestOpeningViewOwnsValidatedPackedData(t *testing.T) {
	opening := &DECSOpening{
		Indices:   []int{2, 5},
		Pvals:     [][]uint64{{1, 2}, {3, 4}},
		Mvals:     [][]uint64{{5}, {6}},
		Tapes:     [][]byte{{7, 8}, {9, 10}},
		TapeBytes: 2,
		Nodes:     [][]byte{{11, 12}},
		R:         2,
		Eta:       1,
	}
	if err := PackOpening(opening, OpeningPackOptions{NLeaves: 8, FieldBitWidth: 4}); err != nil {
		t.Fatal(err)
	}
	view, err := NewOpeningView(opening)
	if err != nil {
		t.Fatal(err)
	}
	authentication, err := newOpeningAuthenticationView(opening, view.EntryCount())
	if err != nil {
		t.Fatal(err)
	}
	opening.PvalsBits[0] = 0xff
	opening.MvalsBits[0] = 0xff
	opening.IndexBits[0] = 0
	opening.Tapes[0][0] = 0xff
	opening.Nodes[0][0] = 0xff
	if value, ok := view.P(0, 0); !ok || value != 1 {
		t.Fatalf("immutable P value=(%d,%v) want=(1,true)", value, ok)
	}
	if value, ok := view.M(1, 0); !ok || value != 6 {
		t.Fatalf("immutable M value=(%d,%v) want=(6,true)", value, ok)
	}
	if index, ok := view.Index(1); !ok || index != 5 {
		t.Fatalf("immutable index=(%d,%v) want=(5,true)", index, ok)
	}
	if authentication.tapes[0][0] != 7 {
		t.Fatalf("immutable tape=%v want first byte 7", authentication.tapes[0])
	}
	if len(authentication.nodes) != 1 || authentication.nodes[0][0] != 11 {
		t.Fatalf("immutable frontier=%v want first byte 11", authentication.nodes)
	}
	if index, _ := view.Index(0); index != 2 {
		t.Fatalf("source mutation changed owned index: got %d want 2", index)
	}
}

func TestOpeningViewRejectsMalformedResidues(t *testing.T) {
	tests := map[string]*DECSOpening{
		"ragged plain": {
			Indices: []int{1, 2}, R: 2, Pvals: [][]uint64{{1, 2}, {3}},
		},
		"mixed storage": {
			Indices: []int{1}, R: 1, Pvals: [][]uint64{{1}}, PvalsBits: []byte{1}, PvalsBitWidth: 1,
		},
		"packed zero width": {
			Indices: []int{1}, R: 1, PvalsBits: []byte{1},
		},
		"truncated packed": {
			Indices: []int{1, 2}, R: 2, PvalsBits: []byte{0}, PvalsBitWidth: 4,
		},
		"noncanonical padding": {
			Indices: []int{1}, R: 1, PvalsBits: []byte{0x81}, PvalsBitWidth: 3,
		},
		"inconsistent omission metadata": {
			Indices: []int{1}, R: 3, PEncoding: ResidueEncodingOmitColumns, PColsEncoded: 1,
			POmitCols: []int{0}, Pvals: [][]uint64{{1}},
		},
	}
	for name, opening := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := NewOpeningView(opening); err == nil {
				t.Fatal("accepted malformed opening")
			}
		})
	}
}

func TestOpeningAuthenticationViewRejectsMalformedTapes(t *testing.T) {
	for name, opening := range map[string]*DECSOpening{
		"tape count": {Tapes: [][]byte{{1}}, TapeBytes: 1},
		"tape width": {Tapes: [][]byte{{1}, {2}}, TapeBytes: 2},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newOpeningAuthenticationView(opening, 2); err == nil {
				t.Fatal("accepted malformed opening authentication")
			}
		})
	}
}

func TestOpeningViewAcceptsExactReconstructedMatrices(t *testing.T) {
	opening := &DECSOpening{
		Indices:      []int{1, 2},
		R:            3,
		Eta:          2,
		PEncoding:    ResidueEncodingOmitColumns,
		PColsEncoded: 2,
		POmitCols:    []int{1},
		Pvals:        [][]uint64{{1, 2, 3}, {4, 5, 6}},
		MEncoding:    ResidueEncodingOmitColumns,
		MColsEncoded: 0,
		MOmitCols:    []int{0, 1},
		Mvals:        [][]uint64{{7, 8}, {9, 10}},
	}
	view, err := NewOpeningView(opening)
	if err != nil {
		t.Fatal(err)
	}
	if view.EntryCount() != 2 || view.PColumns() != 3 || view.MColumns() != 2 {
		t.Fatalf("view dimensions entries=%d P=%d M=%d", view.EntryCount(), view.PColumns(), view.MColumns())
	}
	if _, ok := view.P(2, 0); ok {
		t.Fatal("accepted out-of-range P row")
	}
	if _, ok := view.M(0, 2); ok {
		t.Fatal("accepted out-of-range M column")
	}
}

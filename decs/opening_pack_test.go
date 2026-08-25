package decs

import (
	"bytes"
	"reflect"
	"testing"
)

func TestPackOpeningFixedBytes(t *testing.T) {
	open := &DECSOpening{
		Indices: []int{2, 5},
		Pvals:   [][]uint64{{1, 2}, {3, 4}},
		Mvals:   [][]uint64{{5}, {6}},
		R:       2,
		Eta:     1,
	}
	if err := PackOpening(open, OpeningPackOptions{NLeaves: 8, FieldBitWidth: 4}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(open.PvalsBits, []byte{0x21, 0x43}) {
		t.Fatalf("fixed P bytes=%x want=2143", open.PvalsBits)
	}
	if !bytes.Equal(open.MvalsBits, []byte{0x65}) {
		t.Fatalf("fixed M bytes=%x want=65", open.MvalsBits)
	}
	if open.IndexBitWidth != 3 || !bytes.Equal(open.IndexBits, []byte{0x2a}) {
		t.Fatalf("fixed index encoding width=%d bytes=%x want width=3 bytes=2a", open.IndexBitWidth, open.IndexBits)
	}
}

func TestPackOpeningRejectsMalformedInputWithoutMutation(t *testing.T) {
	tests := map[string]struct {
		opening *DECSOpening
		options OpeningPackOptions
	}{
		"nil": {
			opening: nil,
		},
		"ragged P": {
			opening: &DECSOpening{R: 2, Pvals: [][]uint64{{1, 2}, {3}}},
		},
		"ragged M": {
			opening: &DECSOpening{Eta: 2, Mvals: [][]uint64{{1, 2}, {3}}},
		},
		"bad encoding": {
			opening: &DECSOpening{PEncoding: ResidueEncodingOmitColumns + 1},
		},
		"fixed without domain": {
			opening: &DECSOpening{},
			options: OpeningPackOptions{},
		},
		"fixed index outside domain": {
			opening: &DECSOpening{Indices: []int{4}},
			options: OpeningPackOptions{NLeaves: 4, FieldBitWidth: 4},
		},
		"missing P residues": {
			opening: &DECSOpening{Indices: []int{1}, R: 2, Eta: 1, Mvals: [][]uint64{{1}}},
			options: OpeningPackOptions{NLeaves: 4, FieldBitWidth: 4},
		},
		"missing M residues": {
			opening: &DECSOpening{Indices: []int{1}, R: 2, Eta: 1, Pvals: [][]uint64{{1, 2}}},
			options: OpeningPackOptions{NLeaves: 4, FieldBitWidth: 4},
		},
		"duplicate indices": {
			opening: &DECSOpening{Indices: []int{2, 2}},
		},
		"oversized field width": {
			opening: &DECSOpening{},
			options: OpeningPackOptions{NLeaves: 4, FieldBitWidth: 65},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			before := cloneOpeningForPackTest(test.opening)
			if err := PackOpening(test.opening, test.options); err == nil {
				t.Fatal("accepted malformed opening")
			}
			if !reflect.DeepEqual(test.opening, before) {
				t.Fatal("packing mutated opening before reporting validation error")
			}
		})
	}
}

func cloneOpeningForPackTest(opening *DECSOpening) *DECSOpening {
	if opening == nil {
		return nil
	}
	clone := *opening
	clone.Indices = append([]int(nil), opening.Indices...)
	clone.Pvals = cloneUint64Matrix(opening.Pvals)
	clone.Mvals = cloneUint64Matrix(opening.Mvals)
	return &clone
}

func cloneUint64Matrix(rows [][]uint64) [][]uint64 {
	if rows == nil {
		return nil
	}
	clone := make([][]uint64, len(rows))
	for rowIndex := range rows {
		clone[rowIndex] = append([]uint64(nil), rows[rowIndex]...)
	}
	return clone
}

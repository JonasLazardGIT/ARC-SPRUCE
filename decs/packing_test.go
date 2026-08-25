package decs

import (
	"bytes"
	"reflect"
	"testing"
)

func TestPackedMatrixDecoderRequiresCanonicalFraming(t *testing.T) {
	encoded, rows, columns, width, err := PackUintMatrix([][]uint64{{1, 2}, {3, 4}})
	if err != nil {
		t.Fatal(err)
	}
	wantEncoding := []byte{2, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0xd1, 0x08}
	if !bytes.Equal(encoded, wantEncoding) {
		t.Fatalf("canonical encoding=%x want=%x", encoded, wantEncoding)
	}
	decoded, gotRows, gotColumns, gotWidth, err := UnpackUintMatrix(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if gotRows != rows || gotColumns != columns || gotWidth != width || len(decoded) != rows {
		t.Fatal("canonical packed matrix metadata changed")
	}

	tests := map[string][]byte{
		"truncated":          append([]byte(nil), encoded[:len(encoded)-1]...),
		"trailing":           append(append([]byte(nil), encoded...), 0),
		"reserved":           append([]byte(nil), encoded...),
		"nonzero padding":    packUintMatrixForPaddingTest(),
		"zero row dimension": append([]byte(nil), encoded...),
	}
	tests["reserved"][9] = 1
	for i := 0; i < 4; i++ {
		tests["zero row dimension"][i] = 0
	}
	for name, malformed := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, err := UnpackUintMatrix(malformed); err == nil {
				t.Fatal("accepted noncanonical packed matrix")
			}
		})
	}
}

func TestPackedMatrixEncoderRejectsNonRectangularInput(t *testing.T) {
	for name, matrix := range map[string][][]uint64{
		"empty":       nil,
		"zero-column": {{}},
		"short row":   {{1, 2}, {3}},
		"long row":    {{1}, {2, 3}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, err := PackUintMatrix(matrix); err == nil {
				t.Fatal("accepted non-rectangular matrix")
			}
		})
	}
}

func TestPackedMatrixRoundTripsEveryUint64Width(t *testing.T) {
	for width := 1; width <= 64; width++ {
		maxValue := ^uint64(0)
		if width < 64 {
			maxValue = uint64(1<<uint(width)) - 1
		}
		matrix := [][]uint64{{maxValue, maxValue - 1, maxValue}}
		encoded, _, _, gotWidth, err := PackUintMatrix(matrix)
		if err != nil {
			t.Fatalf("width %d: %v", width, err)
		}
		if gotWidth != width {
			t.Fatalf("selected width=%d want=%d", gotWidth, width)
		}
		decoded, _, _, _, err := UnpackUintMatrix(encoded)
		if err != nil {
			t.Fatalf("width %d decode: %v", width, err)
		}
		if !reflect.DeepEqual(decoded, matrix) {
			t.Fatalf("width %d decoded=%v want=%v", width, decoded, matrix)
		}
	}
}

func packUintMatrixForPaddingTest() []byte {
	encoded, _, _, _, err := PackUintMatrix([][]uint64{{1}})
	if err != nil {
		return nil
	}
	if len(encoded) == 0 {
		return nil
	}
	encoded[len(encoded)-1] |= 0x80
	return encoded
}

package piop

import (
	"encoding/binary"
	"fmt"
)

const (
	vTargetsDenseMarker = byte(1)
	vTargetsHeaderSize  = 10
)

func (p *Proof) setVTargets(mat [][]uint64) {
	if len(mat) == 0 {
		p.VTargets = nil
		p.VTargetsBits = nil
		p.VTargetsRows = 0
		p.VTargetsCols = 0
		p.VTargetsBitWidth = 0
		return
	}
	setCanonicalProofVTargets20(p, mat)
}

func (p *Proof) ensureVTargetsPacked() {
	if len(p.VTargetsBits) == 0 && len(p.VTargets) > 0 {
		p.setVTargets(p.VTargets)
	}
}

func (p *Proof) VTargetsMatrix() [][]uint64 {
	if len(p.VTargets) > 0 {
		return p.VTargets
	}
	if len(p.VTargetsBits) == 0 {
		return nil
	}
	mat, rows, cols, width, err := unpackProofVTargets(p.VTargetsBits)
	if err != nil {
		return nil
	}
	p.VTargets = mat
	p.VTargetsRows = rows
	p.VTargetsCols = cols
	p.VTargetsBitWidth = uint8(width)
	return mat
}

func unpackProofVTargets(bits []byte) ([][]uint64, int, int, int, error) {
	if len(bits) < vTargetsHeaderSize {
		return nil, 0, 0, 0, fmt.Errorf("proof: VTargets too short")
	}
	rows := int(binary.LittleEndian.Uint32(bits[0:4]))
	cols := int(binary.LittleEndian.Uint32(bits[4:8]))
	width := int(bits[8])
	if bits[9] != vTargetsDenseMarker {
		return nil, 0, 0, 0, fmt.Errorf("proof: invalid VTargets encoding marker %d", bits[9])
	}
	if rows <= 0 || cols <= 0 {
		return nil, 0, 0, 0, fmt.Errorf("proof: invalid VTargets dimensions rows=%d cols=%d", rows, cols)
	}
	if width <= 0 || width > 64 {
		return nil, 0, 0, 0, fmt.Errorf("proof: invalid VTargets bit width %d", width)
	}
	rowWidths := make([]int, rows)
	for i := range rowWidths {
		rowWidths[i] = cols
	}
	mat, err := unpackVariableWidthUintRows(bits[vTargetsHeaderSize:], rows, cols, rowWidths, width)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	return mat, rows, cols, width, nil
}

func unpackVariableWidthUintRows(bits []byte, rows, cols int, rowWidths []int, width int) ([][]uint64, error) {
	if rows <= 0 || cols <= 0 || width <= 0 || len(rowWidths) != rows {
		return nil, fmt.Errorf("proof: invalid variable-width matrix shape")
	}
	totalVals := 0
	for _, rowWidth := range rowWidths {
		if rowWidth < 0 || rowWidth > cols {
			return nil, fmt.Errorf("proof: invalid row width %d for cols=%d", rowWidth, cols)
		}
		totalVals += rowWidth
	}
	expectedBits := totalVals * width
	if len(bits)*8 < expectedBits {
		return nil, fmt.Errorf("proof: truncated variable-width matrix payload")
	}
	out := make([][]uint64, rows)
	var mask uint64
	if width >= 64 {
		mask = ^uint64(0)
	} else {
		mask = (uint64(1) << width) - 1
	}
	bitPos := 0
	for r := 0; r < rows; r++ {
		row := make([]uint64, cols)
		for c := 0; c < rowWidths[r]; c++ {
			bytePos := bitPos >> 3
			shift := uint(bitPos & 7)
			var chunk uint64
			bytesNeeded := (width + int(shift) + 7) / 8
			for k := 0; k < bytesNeeded && (bytePos+k) < len(bits); k++ {
				chunk |= uint64(bits[bytePos+k]) << (8 * k)
			}
			row[c] = (chunk >> shift) & mask
			bitPos += width
		}
		out[r] = row
	}
	return out, nil
}

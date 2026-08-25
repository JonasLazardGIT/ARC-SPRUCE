package decs

import (
	"encoding/binary"
	"errors"
	"fmt"

	"arc-spruce.invalid/artifact/internal/packedwidth"
)

const packedMatrixHeaderSize = 10

// PackUintMatrix encodes a matrix into a bitstream prefixed with a 10-byte header:
// 4 bytes rows, 4 bytes cols, 1 byte bit width, 1 reserved byte. The bit width
// is chosen automatically as the exact width of the largest entry. The input
// must be a non-empty exact rectangle; missing cells are never synthesized.
func PackUintMatrix(rows [][]uint64) ([]byte, int, int, int, error) {
	if len(rows) == 0 {
		return nil, 0, 0, 0, errors.New("decs: cannot pack an empty matrix")
	}
	columns := len(rows[0])
	if columns == 0 {
		return nil, 0, 0, 0, errors.New("decs: cannot pack a zero-column matrix")
	}
	if uint64(len(rows)) > uint64(^uint32(0)) || uint64(columns) > uint64(^uint32(0)) {
		return nil, 0, 0, 0, errors.New("decs: matrix dimensions exceed the uint32 header")
	}
	for rowIndex, row := range rows {
		if len(row) != columns {
			return nil, 0, 0, 0, fmt.Errorf("decs: matrix row[%d] width=%d want=%d", rowIndex, len(row), columns)
		}
	}
	width := selectBitWidth(maxMatrixValue(rows))
	maxInt := int(^uint(0) >> 1)
	if len(rows) > maxInt/columns || len(rows)*columns > maxInt/width {
		return nil, 0, 0, 0, errors.New("decs: packed matrix dimensions overflow")
	}
	totalBits := len(rows) * columns * width
	if totalBits > maxInt-7 {
		return nil, 0, 0, 0, errors.New("decs: packed matrix byte length overflows")
	}
	payload := packUintMatrixBody(rows, columns, width)
	buf := make([]byte, packedMatrixHeaderSize+len(payload))
	binary.LittleEndian.PutUint32(buf[0:], uint32(len(rows)))
	binary.LittleEndian.PutUint32(buf[4:], uint32(columns))
	buf[8] = byte(width)
	buf[9] = 0
	copy(buf[packedMatrixHeaderSize:], payload)
	return buf, len(rows), columns, width, nil
}

// UnpackUintMatrix parses the header emitted by PackUintMatrix and reconstructs
// the original matrix together with its dimensions and bit width.
func UnpackUintMatrix(bits []byte) ([][]uint64, int, int, int, error) {
	rows, cols, width, payload, err := parsePackedMatrix(bits)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	mat := unpackUintMatrixBody(payload, rows, cols, width)
	return mat, rows, cols, width, nil
}

func parsePackedMatrix(bits []byte) (int, int, int, []byte, error) {
	if len(bits) < packedMatrixHeaderSize {
		return 0, 0, 0, nil, errors.New("decs: packed matrix too short")
	}
	if bits[9] != 0 {
		return 0, 0, 0, nil, errors.New("decs: packed matrix reserved byte is nonzero")
	}
	rows := int(binary.LittleEndian.Uint32(bits[0:4]))
	cols := int(binary.LittleEndian.Uint32(bits[4:8]))
	width := int(bits[8])
	if rows <= 0 || cols <= 0 {
		return 0, 0, 0, nil, errors.New("decs: invalid matrix dimensions")
	}
	if width <= 0 || width > 64 {
		return 0, 0, 0, nil, errors.New("decs: invalid matrix bit width")
	}
	maxInt := int(^uint(0) >> 1)
	if rows > maxInt/cols || rows*cols > maxInt/width {
		return 0, 0, 0, nil, errors.New("decs: packed matrix dimensions overflow")
	}
	expectedBits := rows * cols * width
	if expectedBits > maxInt-7 {
		return 0, 0, 0, nil, errors.New("decs: packed matrix byte length overflows")
	}
	payload := bits[packedMatrixHeaderSize:]
	expectedBytes := (expectedBits + 7) / 8
	if len(payload) != expectedBytes {
		return 0, 0, 0, nil, errors.New("decs: packed matrix payload has noncanonical length")
	}
	if unused := expectedBytes*8 - expectedBits; unused > 0 {
		usedBits := 8 - unused
		if payload[expectedBytes-1]>>usedBits != 0 {
			return 0, 0, 0, nil, errors.New("decs: packed matrix has noncanonical padding")
		}
	}
	return rows, cols, width, payload, nil
}

func packUintMatrixBody(rows [][]uint64, rowLen, width int) []byte {
	if rowLen <= 0 || width <= 0 {
		return nil
	}
	totalVals := len(rows) * rowLen
	totalBits := totalVals * width
	out := make([]byte, (totalBits+7)/8)
	var mask uint64
	if width >= 64 {
		mask = ^uint64(0)
	} else {
		mask = (uint64(1) << width) - 1
	}
	bitPos := 0
	for _, row := range rows {
		for j := 0; j < rowLen; j++ {
			packFlatUintAt(out, bitPos, width, row[j]&mask)
			bitPos += width
		}
	}
	return out
}

func packFlatUintAt(out []byte, bitPosition, width int, value uint64) {
	remaining := width
	for remaining > 0 {
		bytePosition := bitPosition >> 3
		bitOffset := bitPosition & 7
		take := 8 - bitOffset
		if take > remaining {
			take = remaining
		}
		mask := uint64(1<<uint(take)) - 1
		out[bytePosition] |= byte(value&mask) << uint(bitOffset)
		value >>= uint(take)
		bitPosition += take
		remaining -= take
	}
}

func packFlatUintMatrix(rows [][]uint64, rowLen, width int) []byte {
	return packUintMatrixBody(rows, rowLen, width)
}

func unpackFlatUint(bits []byte, index, width int) uint64 {
	if index < 0 || width <= 0 || width > 64 {
		return 0
	}
	maxInt := int(^uint(0) >> 1)
	if index > maxInt/width {
		return 0
	}
	bitPosition := index * width
	if len(bits) > maxInt/8 || bitPosition > len(bits)*8-width {
		return 0
	}
	remaining := width
	valueShift := 0
	var value uint64
	for remaining > 0 {
		bytePosition := bitPosition >> 3
		bitOffset := bitPosition & 7
		take := 8 - bitOffset
		if take > remaining {
			take = remaining
		}
		mask := byte(1<<uint(take)) - 1
		chunk := (bits[bytePosition] >> uint(bitOffset)) & mask
		value |= uint64(chunk) << uint(valueShift)
		valueShift += take
		bitPosition += take
		remaining -= take
	}
	return value
}

func unpackUintMatrixBody(bits []byte, rows, rowLen, width int) [][]uint64 {
	if rows <= 0 || rowLen <= 0 || width <= 0 {
		return nil
	}
	out := make([][]uint64, rows)
	var mask uint64
	if width >= 64 {
		mask = ^uint64(0)
	} else {
		mask = (uint64(1) << width) - 1
	}
	for r := 0; r < rows; r++ {
		row := make([]uint64, rowLen)
		for c := 0; c < rowLen; c++ {
			row[c] = unpackFlatUint(bits, r*rowLen+c, width) & mask
		}
		out[r] = row
	}
	return out
}

func maxMatrixValue(rows [][]uint64) uint64 {
	var max uint64
	for _, row := range rows {
		for _, v := range row {
			if v > max {
				max = v
			}
		}
	}
	return max
}

func selectBitWidth(max uint64) int {
	return packedwidth.ExactForMax(max)
}

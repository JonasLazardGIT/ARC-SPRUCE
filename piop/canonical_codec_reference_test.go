package piop

import (
	"errors"
	"fmt"
	"math/big"
)

func canonicalRadixQGroupParams(count int, q uint64) (int, *big.Int, error) {
	plan, err := canonicalRadixQGroupParamsCached(count, q)
	if err != nil {
		return 0, nil, err
	}
	return plan.width, new(big.Int).Set(plan.limit), nil
}

func unpackCanonicalFqMatrix20(data []byte, rows, cols int, q uint64) ([][]uint64, error) {
	count, err := checkedCanonicalElementCount(rows, cols)
	if err != nil {
		return nil, err
	}
	want := canonicalPackedByteLen(count, canonicalFqBitWidth)
	if len(data) != want {
		return nil, fmt.Errorf("field payload bytes=%d want=%d", len(data), want)
	}
	usedBits := count * canonicalFqBitWidth
	if spare := want*8 - usedBits; spare > 0 && data[want-1]>>(8-spare) != 0 {
		return nil, errors.New("nonzero spare field bits")
	}
	out := make([][]uint64, rows)
	values := make([]uint64, count)
	bytePos := 0
	bufferBits := uint(0)
	var buffer uint64
	const valueMask = uint64(1<<canonicalFqBitWidth) - 1
	for i := 0; i < rows; i++ {
		start, end := i*cols, (i+1)*cols
		out[i] = values[start:end:end]
		for j := 0; j < cols; j++ {
			for bufferBits < canonicalFqBitWidth {
				buffer |= uint64(data[bytePos]) << bufferBits
				bytePos++
				bufferBits += 8
			}
			value := buffer & valueMask
			buffer >>= canonicalFqBitWidth
			bufferBits -= canonicalFqBitWidth
			if value >= q {
				return nil, fmt.Errorf("field value at (%d,%d)=%d is >=q", i, j, value)
			}
			out[i][j] = value
		}
	}
	return out, nil
}

func canonicalPackUint(out []byte, bitPos, width int, value uint64) {
	for bit := 0; bit < width; bit++ {
		if value&(uint64(1)<<bit) != 0 {
			pos := bitPos + bit
			out[pos>>3] |= 1 << uint(pos&7)
		}
	}
}

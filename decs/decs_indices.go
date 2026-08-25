package decs

func (op *DECSOpening) tailLen() int {
	if op == nil {
		return 0
	}
	if len(op.Indices) > 0 {
		return len(op.Indices)
	}
	if op.TailCount > 0 {
		return op.TailCount
	}
	return 0
}

func (op *DECSOpening) packTailIndicesFixed(width int) {
	if op == nil {
		return
	}
	if width > 63 {
		width = 63
	}
	if len(op.IndexBits) > 0 && len(op.Indices) == 0 && op.TailCount > 0 && int(op.IndexBitWidth) == width {
		return
	}
	tailLen := len(op.Indices)
	if tailLen == 0 {
		op.IndexBits = nil
		op.TailCount = 0
		op.IndexBitWidth = 0
		return
	}
	op.TailCount = tailLen
	op.IndexBits = packIndexBitsWidth(op.Indices, width)
	op.IndexBitWidth = uint8(width)
	op.Indices = nil
}

func (op *DECSOpening) tailIndexAt(pos int) int {
	if op == nil || pos < 0 || pos >= op.TailCount || len(op.IndexBits) == 0 {
		return -1
	}
	v, ok := unpackIndexAtWidth(op.IndexBits, pos, op.tailIndexBitWidth())
	if !ok {
		return -1
	}
	return v
}

func (op *DECSOpening) decodeTailInto(dst []int) {
	if op == nil || len(dst) == 0 {
		return
	}
	if len(op.Indices) > 0 {
		n := len(dst)
		if n > len(op.Indices) {
			n = len(op.Indices)
		}
		copy(dst, op.Indices[:n])
		return
	}
	if op.TailCount == 0 || len(op.IndexBits) == 0 {
		for i := range dst {
			dst[i] = 0
		}
		return
	}
	for i := 0; i < len(dst) && i < op.TailCount; i++ {
		if val, ok := unpackIndexAtWidth(op.IndexBits, i, op.tailIndexBitWidth()); ok {
			dst[i] = val
		} else {
			dst[i] = 0
		}
	}
}

func (op *DECSOpening) tailIndexBitWidth() int {
	if op == nil {
		return 0
	}
	return int(op.IndexBitWidth)
}

func packIndexBitsWidth(values []int, width int) []byte {
	if len(values) == 0 {
		return nil
	}
	if width <= 0 {
		return nil
	}
	if width > 63 {
		width = 63
	}
	mask := uint64(1<<uint(width)) - 1
	if width == 63 {
		mask = (uint64(1) << 63) - 1
	}
	totalBits := len(values) * width
	out := make([]byte, (totalBits+7)/8)
	bitPos := 0
	for _, v := range values {
		val := uint64(v) & mask
		packIndexUintAt(out, bitPos, width, val)
		bitPos += width
	}
	return out
}

func unpackIndexAtWidth(bits []byte, pos int, width int) (int, bool) {
	if pos < 0 {
		return 0, false
	}
	if width <= 0 {
		return 0, false
	}
	if width > 63 {
		width = 63
	}
	maxInt := int(^uint(0) >> 1)
	if pos > maxInt/width {
		return 0, false
	}
	bitPos := pos * width
	if bitPos > maxInt-width || bitPos+width > len(bits)*8 {
		return 0, false
	}
	var raw uint64
	for i := 0; i < width; i++ {
		absoluteBit := bitPos + i
		if bits[absoluteBit>>3]&(1<<uint(absoluteBit&7)) != 0 {
			raw |= uint64(1) << uint(i)
		}
	}
	if raw > uint64(^uint(0)>>1) {
		return 0, false
	}
	return int(raw), true
}

func packIndexUintAt(out []byte, bitPos, width int, val uint64) {
	if width <= 0 {
		return
	}
	for i := 0; i < width; i++ {
		absoluteBit := bitPos + i
		if absoluteBit < 0 || absoluteBit >= len(out)*8 {
			return
		}
		if val&(uint64(1)<<uint(i)) != 0 {
			out[absoluteBit>>3] |= 1 << uint(absoluteBit&7)
		}
	}
}

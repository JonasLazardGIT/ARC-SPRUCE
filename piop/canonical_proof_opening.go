package piop

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	decs "arc-spruce.invalid/artifact/decs"
)

func marshalCanonicalOpening(open *decs.DECSOpening, tail []int, g *canonicalProofGeometry) ([]byte, error) {
	if open == nil {
		return nil, errors.New("PIOP: canonical proof: missing authoritative DECS opening")
	}
	if open.Role != decs.CommitmentRoleMain || open.R != g.totalRows || open.Eta != g.opts.Eta || open.TapeBytes != g.tapeBytes {
		return nil, errors.New("PIOP: canonical proof: DECS opening header does not match trusted geometry")
	}
	if open.MaskCount != 0 || open.EntryCount() != g.openingEntries || !equalIntSlices(open.AllIndices(), tail) {
		return nil, errors.New("PIOP: canonical proof: DECS indices are not the Fiat-Shamir tail")
	}
	if open.PEncoding != decs.ResidueEncodingOmitColumns {
		return nil, errors.New("PIOP: canonical proof: DECS P opening is not omission-compressed")
	}
	if open.PColsEncoded != g.openingPCols || len(open.POmitCols) != 0 {
		return nil, errors.New("PIOP: canonical proof: DECS P omission plan is noncanonical")
	}
	if open.MEncoding != decs.ResidueEncodingOmitColumns {
		return nil, errors.New("PIOP: canonical proof: DECS M opening is not omission-compressed")
	}
	if open.MColsEncoded != 0 || len(open.Mvals) != 0 || len(open.MvalsBits) != 0 {
		return nil, errors.New("PIOP: canonical proof: DECS M values must be reconstructed")
	}
	if len(open.Tapes) != g.openingEntries {
		return nil, errors.New("PIOP: canonical proof: DECS tape count mismatch")
	}
	view, err := decs.NewOpeningView(open)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: invalid DECS opening values: %w", err)
	}
	if view.EntryCount() != g.openingEntries || view.PColumns() != g.openingPCols {
		return nil, errors.New("PIOP: canonical proof: DECS opening value dimensions do not match trusted geometry")
	}
	if view.PBitWidth() != 0 && view.PBitWidth() != canonicalFqBitWidth {
		return nil, fmt.Errorf("PIOP: canonical proof: DECS P width=%d want=%d", view.PBitWidth(), canonicalFqBitWidth)
	}
	// Stream the opening values directly into radix-q groups. Materializing a
	// second dense ell-by-P matrix was both unnecessary and expensive for the
	// showing profiles; the generic packer still validates every coordinate.
	validCoordinates := true
	packedP, err := packCanonicalFqValuesRadixQ(g.openingEntries, g.openingPCols, g.q, func(index int) uint64 {
		value, ok := view.P(index/g.openingPCols, index%g.openingPCols)
		validCoordinates = validCoordinates && ok
		return value
	})
	if err != nil {
		return nil, err
	}
	if !validCoordinates {
		return nil, errors.New("PIOP: canonical proof: missing DECS P value")
	}
	out := make([]byte, 0, len(packedP)+g.openingEntries*g.tapeBytes+g.worstAuthNodes*g.hashBytes)
	out = append(out, packedP...)
	for i, tape := range open.Tapes {
		if len(tape) != g.tapeBytes {
			return nil, fmt.Errorf("PIOP: canonical proof: tape %d width=%d want=%d", i, len(tape), g.tapeBytes)
		}
		out = append(out, tape...)
	}
	nodes, err := canonicalOpeningPositionNodes(open, tail, g)
	if err != nil {
		return nil, err
	}
	for _, node := range nodes {
		out = append(out, node...)
	}
	if len(nodes) > g.worstAuthNodes {
		return nil, errors.New("PIOP: canonical proof: authentication multiproof exceeds public bound")
	}
	return out, nil
}

func unmarshalCanonicalOpening(reader *canonicalProofReader, tail []int, g *canonicalProofGeometry) (*decs.DECSOpening, error) {
	if reader == nil {
		return nil, errors.New("PIOP: canonical proof: nil opening reader")
	}
	pCount, err := checkedCanonicalElementCount(g.openingEntries, g.openingPCols)
	if err != nil {
		return nil, err
	}
	pBytes, err := canonicalRadixQElementsByteLen(pCount, g.q)
	if err != nil {
		return nil, err
	}
	pPayload, err := reader.take(pBytes)
	if err != nil {
		return nil, err
	}
	pvals, err := unpackCanonicalFqMatrixRadixQ(pPayload, g.openingEntries, g.openingPCols, g.q)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: DECS P values: %w", err)
	}
	tapePayload, err := reader.take(g.openingEntries * g.tapeBytes)
	if err != nil {
		return nil, err
	}
	keys := canonicalOpeningPositionKeys(tail, g.opts.NLeaves)
	if len(keys) > g.worstAuthNodes {
		return nil, errors.New("PIOP: canonical proof: authentication position count exceeds public bound")
	}
	authPayload, err := reader.take(len(keys) * g.hashBytes)
	if err != nil {
		return nil, err
	}
	opening := &decs.DECSOpening{
		Role:          decs.CommitmentRoleMain,
		TapeBytes:     g.tapeBytes,
		PEncoding:     decs.ResidueEncodingOmitColumns,
		PColsEncoded:  g.openingPCols,
		MEncoding:     decs.ResidueEncodingOmitColumns,
		MColsEncoded:  0,
		Indices:       append([]int(nil), tail...),
		R:             g.totalRows,
		Eta:           g.opts.Eta,
		PvalsBitWidth: canonicalFqBitWidth,
	}
	opening.PvalsBits, err = packCanonicalFqMatrix20(pvals, g.q)
	if err != nil {
		return nil, err
	}
	opening.Tapes = make([][]byte, g.openingEntries)
	for i := range opening.Tapes {
		start := i * g.tapeBytes
		opening.Tapes[i] = append([]byte(nil), tapePayload[start:start+g.tapeBytes]...)
	}
	opening.Nodes = make([][]byte, len(keys))
	for i := range keys {
		start := i * g.hashBytes
		opening.Nodes[i] = append([]byte(nil), authPayload[start:start+g.hashBytes]...)
	}
	return opening, nil
}

type canonicalAuthPosition struct {
	start int
	end   int
}

func canonicalOpeningPositionKeys(tail []int, nLeaves int) []canonicalAuthPosition {
	if nLeaves <= 0 {
		return nil
	}
	positions, err := decs.MerkleFrontierPositions(tail, nLeaves)
	if err != nil {
		return nil
	}
	keys := make([]canonicalAuthPosition, len(positions))
	for i, position := range positions {
		keys[i] = canonicalAuthPosition{start: position.Start, end: position.End}
	}
	return keys
}

func canonicalOpeningPositionNodes(open *decs.DECSOpening, tail []int, g *canonicalProofGeometry) ([][]byte, error) {
	keys := canonicalOpeningPositionKeys(tail, g.opts.NLeaves)
	if len(keys) == 0 {
		return nil, errors.New("PIOP: canonical proof: empty or invalid authentication frontier")
	}
	if len(open.Nodes) != len(keys) {
		return nil, fmt.Errorf("PIOP: canonical proof: authentication frontier nodes=%d want=%d", len(open.Nodes), len(keys))
	}
	nodes := make([][]byte, len(keys))
	for i, node := range open.Nodes {
		if len(node) != g.hashBytes {
			return nil, fmt.Errorf("PIOP: canonical proof: authentication node width=%d want=%d", len(node), g.hashBytes)
		}
		nodes[i] = node
	}
	return nodes, nil
}

func packCanonicalFqMatrix20(matrix [][]uint64, q uint64) ([]byte, error) {
	if len(matrix) == 0 || len(matrix[0]) == 0 {
		return nil, errors.New("PIOP: canonical proof: cannot pack empty field matrix")
	}
	cols := len(matrix[0])
	count, err := checkedCanonicalElementCount(len(matrix), cols)
	if err != nil {
		return nil, err
	}
	out := make([]byte, canonicalPackedByteLen(count, canonicalFqBitWidth))
	bytePos := 0
	bufferBits := uint(0)
	var buffer uint64
	for i, row := range matrix {
		if len(row) != cols {
			return nil, fmt.Errorf("PIOP: canonical proof: ragged field matrix row %d", i)
		}
		for j, value := range row {
			if value >= q || value >= 1<<canonicalFqBitWidth {
				return nil, fmt.Errorf("PIOP: canonical proof: noncanonical field value at (%d,%d)", i, j)
			}
			buffer |= value << bufferBits
			bufferBits += canonicalFqBitWidth
			for bufferBits >= 8 {
				out[bytePos] = byte(buffer)
				bytePos++
				buffer >>= 8
				bufferBits -= 8
			}
		}
	}
	if bufferBits > 0 {
		out[bytePos] = byte(buffer)
	}
	return out, nil
}

func setCanonicalProofQPayload20(proof *Proof, matrix [][]uint64) {
	targetCols := 0
	if proof != nil && proof.QDegreeBound >= 0 {
		targetCols = proof.QDegreeBound + 1
	}
	matrix = canonicalPadMatrixRows(matrix, targetCols)
	payload, _ := packCanonicalFqMatrix20(matrix, math.MaxUint64)
	proof.QPayloadBits = canonicalPackedMatrixFrame20(matrix, payload)
	proof.QPayloadRows = len(matrix)
	proof.QPayloadCols = len(matrix[0])
	proof.QPayloadBitWidth = canonicalFqBitWidth
	proof.QPayload = copyMatrix(matrix)
}

func canonicalPadMatrixRows(matrix [][]uint64, targetCols int) [][]uint64 {
	maxCols := 0
	for _, row := range matrix {
		if len(row) > maxCols {
			maxCols = len(row)
		}
	}
	if targetCols < maxCols {
		targetCols = maxCols
	}
	out := make([][]uint64, len(matrix))
	for i, row := range matrix {
		out[i] = make([]uint64, targetCols)
		copy(out[i], row)
	}
	return out
}

func setCanonicalProofVTargets20(proof *Proof, matrix [][]uint64) {
	setCanonicalProofVTargets20Mode(proof, matrix, true)
}

func setCanonicalProofVTargets20Borrowed(proof *Proof, matrix [][]uint64) {
	setCanonicalProofVTargets20Mode(proof, matrix, false)
}

func setCanonicalProofVTargets20Mode(proof *Proof, matrix [][]uint64, ownMatrix bool) {
	payload, _ := packCanonicalFqMatrix20(matrix, math.MaxUint64)
	proof.VTargetsBits = canonicalPackedMatrixFrame20(matrix, payload)
	proof.VTargetsBits[9] = vTargetsDenseMarker
	proof.VTargetsRows = len(matrix)
	proof.VTargetsCols = len(matrix[0])
	proof.VTargetsBitWidth = canonicalFqBitWidth
	proof.VTargets = matrix
	if ownMatrix {
		proof.VTargets = copyMatrix(matrix)
	}
}

func setCanonicalProofBarSets20(proof *Proof, matrix [][]uint64) {
	setCanonicalProofBarSets20Mode(proof, matrix, true)
}

func setCanonicalProofBarSets20Borrowed(proof *Proof, matrix [][]uint64) {
	setCanonicalProofBarSets20Mode(proof, matrix, false)
}

func setCanonicalProofBarSets20Mode(proof *Proof, matrix [][]uint64, ownMatrix bool) {
	payload, _ := packCanonicalFqMatrix20(matrix, math.MaxUint64)
	proof.BarSetsBits = canonicalPackedMatrixFrame20(matrix, payload)
	proof.BarSetsRows = len(matrix)
	proof.BarSetsCols = len(matrix[0])
	proof.BarSetsBitWidth = canonicalFqBitWidth
	proof.BarSets = matrix
	if ownMatrix {
		proof.BarSets = copyMatrix(matrix)
	}
}

func canonicalPackedMatrixFrame20(matrix [][]uint64, payload []byte) []byte {
	out := make([]byte, 10+len(payload))
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(matrix)))
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(matrix[0])))
	out[8] = canonicalFqBitWidth
	out[9] = 0
	copy(out[10:], payload)
	return out
}

func appendCanonicalUvarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}

type canonicalProofReader struct {
	data []byte
	off  int
}

func (r *canonicalProofReader) remaining() int {
	if r == nil || r.off >= len(r.data) {
		return 0
	}
	return len(r.data) - r.off
}

func (r *canonicalProofReader) take(n int) ([]byte, error) {
	if r == nil || n < 0 || n > r.remaining() {
		return nil, errors.New("PIOP: canonical proof: truncated input")
	}
	out := r.data[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *canonicalProofReader) uvarint() (uint64, error) {
	start := r.off
	var value uint64
	for shift := uint(0); shift < 70; shift += 7 {
		b, err := r.take(1)
		if err != nil {
			return 0, err
		}
		if shift == 63 && b[0] > 1 {
			return 0, errors.New("unsigned LEB128 overflow")
		}
		value |= uint64(b[0]&0x7f) << shift
		if b[0]&0x80 == 0 {
			encoded := appendCanonicalUvarint(nil, value)
			if !bytes.Equal(encoded, r.data[start:r.off]) {
				return 0, errors.New("nonminimal unsigned LEB128")
			}
			return value, nil
		}
	}
	return 0, errors.New("unsigned LEB128 overflow")
}

func checkedCanonicalElementCount(rows, cols int) (int, error) {
	if rows <= 0 || cols <= 0 || rows > canonicalProofMaxElements/cols {
		return 0, fmt.Errorf("PIOP: canonical proof: invalid or excessive dimensions %dx%d", rows, cols)
	}
	count := rows * cols
	if count > canonicalProofMaxElements {
		return 0, fmt.Errorf("PIOP: canonical proof: element count %d exceeds limit", count)
	}
	return count, nil
}

func canonicalPackedByteLen(count, width int) int {
	return (count*width + 7) / 8
}

func canonicalMerkleDepth(nLeaves int) (int, error) {
	if nLeaves <= 0 {
		return 0, errors.New("PIOP: canonical proof: invalid Merkle leaf count")
	}
	depth := 0
	for size := uint64(1); size < uint64(nLeaves); size <<= 1 {
		depth++
		if depth > 63 {
			return 0, errors.New("PIOP: canonical proof: Merkle depth overflow")
		}
	}
	return depth, nil
}

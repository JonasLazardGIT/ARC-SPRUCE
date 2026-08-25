package decs

const (
	ResidueEncodingPlain       uint8 = 0
	ResidueEncodingOmitColumns uint8 = 1
)

// IsSupportedHashBytes reports whether hashBytes is one of the maintained
// byte-aligned Merkle widths.
func IsSupportedHashBytes(hashBytes int) bool {
	return hashBytes >= 16 && hashBytes <= 64
}

// IsSupportedTapeBytes reports whether tapeBytes is within the maintained
// byte-aligned private-tape range.
func IsSupportedTapeBytes(tapeBytes int) bool {
	return tapeBytes >= 12 && tapeBytes <= 64
}

func supportedHashBytesList() string {
	return "16..64"
}

func supportedTapeBytesList() string {
	return "12..64"
}

// DECSOpening holds the DECS opening data sent by the prover.
type DECSOpening struct {
	// Role identifies the commitment that this opening belongs to.
	Role CommitmentRole
	// Tapes contains exactly one independently sampled tape per logical opened
	// leaf, in the same order as Pvals, Mvals, and AllIndices().
	Tapes     [][]byte
	TapeBytes int

	// PEncoding selects the P-value encoding.
	PEncoding uint8
	// PColsEncoded is the number of transmitted P columns per opened index.
	PColsEncoded int
	POmitCols    []int
	// MEncoding selects the M-value encoding.
	MEncoding uint8
	// MColsEncoded is the number of transmitted M columns per opened index.
	MColsEncoded int
	MOmitCols    []int

	MaskBase  int
	MaskCount int
	Indices   []int  // explicit indices after the mask segment (optional)
	TailCount int    // number of tail indices when Indices is packed
	IndexBits []byte // packed tail indices using IndexBitWidth bits per entry
	// IndexBitWidth is mandatory whenever IndexBits is present.
	IndexBitWidth uint8
	Pvals         [][]uint64 // optional: P_j(e) for each e∈E, j∈[0..r)
	Mvals         [][]uint64 // optional: M_k(e) for each e∈E, k∈[0..η)
	// Width 0 keeps the full residue encoding.
	PvalsBits     []byte
	MvalsBits     []byte
	PvalsBitWidth uint8
	MvalsBitWidth uint8
	R             int // number of P columns (rows committed)
	Eta           int // number of mask polys (η)
	// Nodes is the canonical bottom-up Merkle frontier. Positions are derived
	// from AllIndices() and are never accepted from the proof wire.
	Nodes [][]byte
}

// EntryCount returns the total number of opened indices.
func (op *DECSOpening) EntryCount() int {
	if op == nil {
		return 0
	}
	return op.MaskCount + op.tailLen()
}

// IndexAt returns the logical index at position i within the opening.
func (op *DECSOpening) IndexAt(i int) int {
	if op == nil || i < 0 || i >= op.EntryCount() {
		return -1
	}
	if i < op.MaskCount {
		return op.MaskBase + i
	}
	tailPos := i - op.MaskCount
	if tailPos < len(op.Indices) {
		return op.Indices[tailPos]
	}
	if tailPos < op.TailCount {
		return op.tailIndexAt(tailPos)
	}
	return -1
}

// AllIndices materialises the full index set (mask prefix + explicit tail).
func (op *DECSOpening) AllIndices() []int {
	if op == nil {
		return nil
	}
	total := op.EntryCount()
	if total == 0 {
		return nil
	}
	out := make([]int, total)
	for i := 0; i < op.MaskCount; i++ {
		out[i] = op.MaskBase + i
	}
	switch {
	case len(op.Indices) > 0:
		copy(out[op.MaskCount:], op.Indices)
	case op.TailCount > 0 && len(op.IndexBits) > 0:
		op.decodeTailInto(out[op.MaskCount:])
	}
	return out
}

// Params bundles the protocol parameters for DECS.
type Params struct {
	Degree int // maximum polynomial degree d
	Eta    int // number of mask polynomials η
	// TapeBytes is the width of each independent private tape.
	TapeBytes int
	HashBytes int // Merkle digest width in bytes
}

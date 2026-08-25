package piop

import (
	"math"
	mathbits "math/bits"

	decs "arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/packedwidth"
)

// paperTranscriptBucket tracks one paper transcript bucket in bits first, with
// bytes derived by ceiling division only for presentation.
type paperTranscriptBucket struct {
	NaiveBits      float64 `json:"naive_bits"`
	OptimizedBits  float64 `json:"optimized_bits"`
	NaiveBytes     int     `json:"naive_bytes"`
	OptimizedBytes int     `json:"optimized_bytes"`
}

// paperTranscriptReport tracks the paper-facing proof transcript buckets. This
// is the optimization target; it intentionally differs from the verifier-side
// working payload stored in the Proof object.
type paperTranscriptReport struct {
	RingDegree   int                   `json:"ring_degree"`
	X0Len        int                   `json:"x0_len"`
	Counters     paperTranscriptBucket `json:"counters"`
	SaltRoot     paperTranscriptBucket `json:"salt_root"`
	ExtraHash    paperTranscriptBucket `json:"extra_hash"`
	R            paperTranscriptBucket `json:"r"`
	Q            paperTranscriptBucket `json:"q"`
	SigShortness paperTranscriptBucket `json:"sig_shortness"`
	VTargets     paperTranscriptBucket `json:"vtargets"`
	BarSets      paperTranscriptBucket `json:"barsets"`
	Pdecs        paperTranscriptBucket `json:"pdecs"`
	Mdecs        paperTranscriptBucket `json:"mdecs"`
	Auth         paperTranscriptBucket `json:"auth"`
	Tapes        paperTranscriptBucket `json:"tapes"`
	Audit        paperTranscriptAudit  `json:"audit,omitempty"`

	NaiveBits      float64 `json:"naive_bits"`
	OptimizedBits  float64 `json:"optimized_bits"`
	NaiveBytes     int     `json:"naive_bytes"`
	OptimizedBytes int     `json:"optimized_bytes"`
}

// paperTranscriptAudit decomposes the broad paper transcript buckets into the
// concrete serializer subcomponents that are most useful for transcript-size
// analysis. It is diagnostic only; it does not alter the proof payload.
type paperTranscriptAudit struct {
	Fixed    fixedPaperAudit          `json:"fixed,omitempty"`
	Pdecs    openingResiduePaperAudit `json:"pdecs,omitempty"`
	Mdecs    openingResiduePaperAudit `json:"mdecs,omitempty"`
	Auth     openingAuthPaperAudit    `json:"auth,omitempty"`
	Tapes    openingTapePaperAudit    `json:"tapes,omitempty"`
	VTargets matrixPayloadAudit       `json:"vtargets,omitempty"`
	BarSets  matrixPayloadAudit       `json:"barsets,omitempty"`
}

// fixedPaperAudit names every phase-independent byte retained by the
// paper accounting. These are paper/verifier-message accounting
// frames, not a claim about fields serialized by the canonical proof codec.
// In particular, DECSOpeningFrameBytes preserves the fixed
// positional-opening frame while the canonical retained wire derives positions.
type fixedPaperAudit struct {
	CounterBytes            int `json:"counter_bytes,omitempty"`
	SaltBytes               int `json:"salt_bytes,omitempty"`
	RootBytes               int `json:"root_bytes,omitempty"`
	RoundDigestBytes        int `json:"round_digest_bytes,omitempty"`
	SmallFieldMetadataBytes int `json:"smallfield_metadata_bytes,omitempty"`
	DECSOpeningFrameBytes   int `json:"decs_opening_frame_bytes,omitempty"`
	EmptyMOpeningFrameBytes int `json:"empty_m_opening_frame_bytes,omitempty"`
	TapeWidthFrameBytes     int `json:"tape_width_frame_bytes,omitempty"`
	TotalBytes              int `json:"total_bytes,omitempty"`
}

type openingResiduePaperAudit struct {
	MetadataBytes           int   `json:"metadata_bytes,omitempty"`
	StreamBytes             int   `json:"stream_bytes,omitempty"`
	TotalBytes              int   `json:"total_bytes,omitempty"`
	EncodedCols             int   `json:"encoded_cols,omitempty"`
	OmittedCols             []int `json:"omitted_cols,omitempty"`
	BitWidth                int   `json:"bit_width,omitempty"`
	Rows                    int   `json:"rows,omitempty"`
	Omitted                 bool  `json:"omitted,omitempty"`
	ReconstructedBytesSaved int   `json:"reconstructed_bytes_saved,omitempty"`
	OmissionMapBytes        int   `json:"omission_map_bytes,omitempty"`
	NonReconstructibleBytes int   `json:"non_reconstructible_bytes,omitempty"`
}

type openingAuthPaperAudit struct {
	MaskMetadataBytes int `json:"mask_metadata_bytes,omitempty"`
	IndexBytes        int `json:"index_bytes,omitempty"`
	IndexBitWidth     int `json:"index_bit_width,omitempty"`
	TailCount         int `json:"tail_count,omitempty"`
	NodeBytes         int `json:"node_bytes,omitempty"`
	NodeCount         int `json:"node_count,omitempty"`
	EntryCount        int `json:"entry_count,omitempty"`
	TotalBytes        int `json:"total_bytes,omitempty"`
}

type openingTapePaperAudit struct {
	TapeBytes         int `json:"tape_bytes,omitempty"`
	TapeCount         int `json:"tape_count,omitempty"`
	TapeMetadataBytes int `json:"tape_metadata_bytes,omitempty"`
	TotalBytes        int `json:"total_bytes,omitempty"`
}

type matrixPayloadAudit struct {
	Bytes                   int  `json:"bytes,omitempty"`
	Rows                    int  `json:"rows,omitempty"`
	Cols                    int  `json:"cols,omitempty"`
	BitWidth                int  `json:"bit_width,omitempty"`
	Omitted                 bool `json:"omitted,omitempty"`
	ReconstructedBytesSaved int  `json:"reconstructed_bytes_saved,omitempty"`
	OmissionMapBytes        int  `json:"omission_map_bytes,omitempty"`
	NonReconstructibleBytes int  `json:"non_reconstructible_bytes,omitempty"`
}

type openingPaperReport struct {
	PdecsBits float64
	MdecsBits float64
	AuthBits  float64
	TapeBits  float64
	Audit     paperTranscriptAudit
}

type paperTranscriptParams struct {
	Lambda       int
	SaltBits     int
	DECSHashBits int
	DECSTapeBits int
	RingDegree   int
	X0Len        int
	Eta          int
	Ell          int
	EllPrime     int
	Rho          int
	Theta        int
	DQ           int
	DDECS        int
}

func buildPaperTranscriptReportLeaf(proof *Proof, q uint64, p paperTranscriptParams) paperTranscriptReport {
	if proof == nil {
		return paperTranscriptReport{}
	}
	proof.ensureVTargetsPacked()
	proof.ensureBarSetsPacked()

	logQ := math.Log2(float64(q))
	if p.Lambda <= 0 {
		p.Lambda = 128
	}
	if p.Rho < 1 {
		p.Rho = 1
	}
	if p.Theta < 1 {
		p.Theta = 1
	}
	if p.EllPrime < 1 {
		p.EllPrime = 1
	}
	if p.X0Len <= 0 {
		p.X0Len = proof.rowLayout.X0Len
	}

	openingRep := buildOpeningPaperReport(proof.PCSOpening)
	smallFieldEncoding, _ := smallFieldTranscriptBytes(proof.SmallField)
	smallFieldBits := float64(len(smallFieldEncoding) * 8)
	extraMetadataBits := smallFieldBits
	omission := (*smallFieldTranscriptOmission)(nil)
	omissionMapBytes := 0
	if proof.SmallField != nil {
		omission = proof.SmallField.TranscriptOmission
		omissionEncoding, _ := smallFieldTranscriptOmissionBytes(omission)
		omissionMapBytes = len(omissionEncoding)
	}
	vTargetsBits := bitsForPackedMatrixPayload(proof.VTargetsBits, proof.VTargets)
	barSetsBits := bitsForPackedMatrixPayload(proof.BarSetsBits, proof.BarSets)

	saltRootBits := float64(4 * p.Lambda)
	if p.SaltBits > 0 && p.DECSHashBits > 0 {
		saltRootBits = float64(p.SaltBits + p.DECSHashBits)
	}
	out := paperTranscriptReport{
		RingDegree: p.RingDegree,
		X0Len:      p.X0Len,
		Counters:   newPaperBucket(128, 128),
		SaltRoot:   newPaperBucket(saltRootBits, saltRootBits),
		ExtraHash:  newPaperBucket(extraMetadataBits, float64(2*p.Lambda)+extraMetadataBits),
		R: newPaperBucket(
			float64(p.Eta)*float64(maxInt(p.DDECS+1, 0))*logQ,
			float64(p.Eta)*float64(maxInt(p.DDECS+1-p.Ell, 0))*logQ,
		),
		Q: newPaperBucket(
			float64(p.Rho*p.DQ*qThetaMultiplier(p.Theta))*logQ,
			float64(p.Rho*maxInt(p.DQ-(p.EllPrime+1), 0)*qThetaMultiplier(p.Theta))*logQ,
		),
		SigShortness: newPaperBucket(0, 0),
		VTargets:     newPaperBucket(vTargetsBits, vTargetsBits),
		BarSets:      newPaperBucket(barSetsBits, barSetsBits),
		Pdecs:        newPaperBucket(openingRep.PdecsBits, openingRep.PdecsBits),
		Mdecs:        newPaperBucket(openingRep.MdecsBits, openingRep.MdecsBits),
		Auth:         newPaperBucket(openingRep.AuthBits, openingRep.AuthBits),
		Tapes:        newPaperBucket(openingRep.TapeBits, openingRep.TapeBits),
		Audit:        openingRep.Audit,
	}
	out.Audit.VTargets = matrixPayloadPaperAudit(proof.VTargetsBits, proof.VTargets, proof.VTargetsRows, proof.VTargetsCols, proof.VTargetsBitWidth)
	out.Audit.BarSets = matrixPayloadPaperAudit(proof.BarSetsBits, proof.BarSets, proof.BarSetsRows, proof.BarSetsCols, proof.BarSetsBitWidth)
	// A report must never use optimistic R/Q formulas when its trusted geometry
	// is incomplete. Returning an empty report makes size gates fail closed.
	if !applyStrictPaperAccounting(proof, q, p, proof.PCSOpening, &out) {
		return paperTranscriptReport{}
	}
	if omission != nil && omission.OmitPdecsReconstructibleCols {
		out.Audit.Pdecs.Omitted = true
		out.Audit.Pdecs.ReconstructedBytesSaved = openingReconstructedResidueBytesSaved(proof.PCSOpening, out.Audit.Pdecs)
		out.Audit.Pdecs.OmissionMapBytes = omissionMapBytes
		out.Audit.Pdecs.NonReconstructibleBytes = out.Audit.Pdecs.TotalBytes
	}
	finalizePaperTranscriptReport(&out)
	return out
}

// applyStrictPaperAccounting replaces serializer-residue accounting with
// the maintained strict paper projection. The varying part is derived
// solely from trusted geometry: exact 20-bit Fq payloads, the public
// worst-case Merkle path bound, and independent full-width tapes. The fixed
// part is decomposed explicitly in fixedPaperAudit instead of being a
// target-total calibration constant.
func applyStrictPaperAccounting(proof *Proof, q uint64, p paperTranscriptParams, open *decs.DECSOpening, out *paperTranscriptReport) bool {
	if proof == nil || proof.SmallField == nil || open == nil || out == nil || q <= 1 ||
		p.Eta <= 0 || p.Ell <= 0 || p.EllPrime <= 0 || p.Rho <= 0 || p.Theta <= 0 ||
		p.DQ < p.EllPrime || p.DDECS < p.Ell ||
		p.SaltBits <= 0 || p.DECSHashBits <= 0 || p.DECSTapeBits <= 0 {
		return false
	}
	nLeaves := proof.NLeavesUsed
	if nLeaves <= 1 {
		return false
	}
	depth := mathbits.Len(uint(nLeaves - 1))
	if depth <= 0 {
		return false
	}

	meta := proof.SmallField
	if meta.QueryCount <= 0 || open.R <= meta.QueryCount || (meta.NRows > 0 && meta.NRows != open.R) {
		return false
	}
	expectedPCols := open.R - meta.QueryCount
	pCols := open.PColsEncoded
	if pCols <= 0 {
		pCols = expectedPCols
	}
	if pCols != expectedPCols {
		return false
	}

	logQ := math.Log2(float64(q))
	// The canonical retained representation transmits all d_DECS+1 coefficients of
	// every R polynomial and omits M(e) from the DECS opening. The paper's
	// alternative representation trims ell R coefficients only because it
	// transmits those ell M(e) values instead. Mixing trimmed R with omitted M
	// loses eta*ell independent field elements, so the two choices must remain
	// mutually exclusive in the accounting.
	fullRBits := float64(p.Eta*(p.DDECS+1)) * logQ
	out.R = newPaperBucket(fullRBits, fullRBits)

	// Degree dQ means dQ+1 coefficients. K is represented by theta base-field
	// limbs in the strict small-field profile.
	qNaiveBits := float64(p.Rho*(p.DQ+1)*qThetaMultiplier(p.Theta)) * logQ
	// Q is sent before the verifier samples the ellPrime evaluation points.
	// Those later values therefore cannot justify omitting free Q coordinates:
	// doing so would let a prover repair Q(e) after seeing e.  The only safe
	// omission here is the one constant K coefficient fixed in advance by
	// sum_{omega in Omega} Q(omega)=0.
	qOptimizedBits := float64(p.Rho*p.DQ*qThetaMultiplier(p.Theta)) * logQ
	out.Q = newPaperBucket(qNaiveBits, qOptimizedBits)

	// VTargets uses the same trusted ragged geometry as the canonical wire.
	// Each theta-fold witness query needs only the logical columns present in
	// its layer, while the mask query needs only the nu columns of Eq. (2).
	// These suffixes are fixed zeroes, so they carry no independently necessary
	// verifier message. Derive every width from the validated relation/PCS
	// geometry; never infer it from a serializer frame or a prover-supplied map.
	ncols := p.DDECS - p.Ell + 1
	logicalRows := proof.rowLayout.SigCount
	if ncols <= 0 || logicalRows <= 0 || proof.pcsGeometry.LogicalWitnessPolys != logicalRows {
		return false
	}
	witnessLayers := ceilDiv(logicalRows, ncols)
	queryCount := (witnessLayers + 1) * p.Theta
	if meta.NCols != ncols || meta.Theta != p.Theta || meta.WitnessLayers != witnessLayers ||
		meta.QueryCount != queryCount || meta.VHeadRows != queryCount || meta.VHeadCols != ncols {
		return false
	}
	maskShape, err := deriveSmallFieldMaskShape(p.DQ, ncols, p.Theta)
	if err != nil {
		return false
	}
	vRowWidths, vElements, err := deriveCanonicalVTargetRowWidths(
		logicalRows, witnessLayers, ncols, p.Theta, maskShape.Nu,
	)
	if err != nil || len(vRowWidths) != queryCount {
		return false
	}
	vTargets := proof.VTargetsMatrix()
	if len(vTargets) != queryCount {
		return false
	}
	for i, row := range vTargets {
		if len(row) != ncols {
			return false
		}
		for j := vRowWidths[i]; j < ncols; j++ {
			if row[j] != 0 {
				return false
			}
		}
	}
	denseVBits := float64(queryCount * ncols * canonicalFqBitWidth)
	compactVBits := float64(vElements * canonicalFqBitWidth)
	out.VTargets = newPaperBucket(denseVBits, compactVBits)
	out.Audit.VTargets = matrixPayloadAudit{
		Bytes:                   bitsToBytes(compactVBits),
		Rows:                    queryCount,
		Cols:                    ncols,
		BitWidth:                canonicalFqBitWidth,
		Omitted:                 compactVBits < denseVBits,
		ReconstructedBytesSaved: bitsToBytes(denseVBits) - bitsToBytes(compactVBits),
		NonReconstructibleBytes: bitsToBytes(compactVBits),
	}

	pBits := float64(p.Ell * pCols * canonicalFqBitWidth)
	authNodes := p.Ell * depth
	authBits := float64(authNodes * p.DECSHashBits)
	tapeBits := float64(p.Ell * p.DECSTapeBits)

	// The paper report fixedly used a fixed positional-opening frame:
	// packed tail positions, their width, the tail count, and path depth. 's
	// canonical wire derives these values, but the accepted paper projection
	// retains this phase-independent frame for like-for-like paper accounting.
	positionBitsBytes := (p.Ell*depth + 7) / 8
	decsOpeningFrameBytes := positionBitsBytes + 1 + varintSize(p.Ell) + varintSize(depth)
	metadataEncoding, _ := smallFieldTranscriptBytes(meta)
	metadataBytes := len(metadataEncoding)
	rootBytes := (p.DECSHashBits + 7) / 8
	saltBytes := (p.SaltBits + 7) / 8
	fixed := fixedPaperAudit{
		CounterBytes:            16, // four paper-accounted uint32 counters
		SaltBytes:               saltBytes,
		RootBytes:               rootBytes,
		RoundDigestBytes:        (2*p.Lambda + 7) / 8,
		SmallFieldMetadataBytes: metadataBytes,
		DECSOpeningFrameBytes:   decsOpeningFrameBytes,
		EmptyMOpeningFrameBytes: 1,
		TapeWidthFrameBytes:     1,
	}
	fixed.TotalBytes = fixed.CounterBytes + fixed.SaltBytes + fixed.RootBytes +
		fixed.RoundDigestBytes + fixed.SmallFieldMetadataBytes +
		fixed.DECSOpeningFrameBytes + fixed.EmptyMOpeningFrameBytes + fixed.TapeWidthFrameBytes
	out.Audit.Fixed = fixed

	out.Counters = newPaperBucket(float64(fixed.CounterBytes*8), float64(fixed.CounterBytes*8))
	out.SaltRoot = newPaperBucket(float64((fixed.SaltBytes+fixed.RootBytes)*8), float64((fixed.SaltBytes+fixed.RootBytes)*8))
	extraBytes := fixed.RoundDigestBytes + fixed.SmallFieldMetadataBytes + fixed.DECSOpeningFrameBytes +
		fixed.EmptyMOpeningFrameBytes + fixed.TapeWidthFrameBytes
	out.ExtraHash = newPaperBucket(float64(extraBytes*8), float64(extraBytes*8))
	out.Pdecs = newPaperBucket(pBits, pBits)
	out.Mdecs = newPaperBucket(0, 0)
	out.Auth = newPaperBucket(authBits, authBits)
	out.Tapes = newPaperBucket(tapeBits, tapeBits)

	pBytes := bitsToBytes(pBits)
	omittedCols := []int(nil)
	omittedCols = append(omittedCols, meta.POmitCols...)
	out.Audit.Pdecs = openingResiduePaperAudit{
		StreamBytes:             pBytes,
		TotalBytes:              pBytes,
		EncodedCols:             pCols,
		OmittedCols:             omittedCols,
		BitWidth:                canonicalFqBitWidth,
		Rows:                    p.Ell,
		Omitted:                 true,
		NonReconstructibleBytes: pBytes,
	}
	out.Audit.Mdecs = openingResiduePaperAudit{Omitted: true}
	out.Audit.Auth = openingAuthPaperAudit{
		NodeBytes:  bitsToBytes(authBits),
		NodeCount:  authNodes,
		EntryCount: p.Ell,
		TotalBytes: bitsToBytes(authBits),
	}
	out.Audit.Tapes = openingTapePaperAudit{
		TapeBytes:  bitsToBytes(tapeBits),
		TapeCount:  p.Ell,
		TotalBytes: bitsToBytes(tapeBits),
	}
	return true
}

// buildOpeningPaperReport decomposes a DECS opening into the four paper-facing
// components used in the proof-size formulas: P residues, M residues,
// authentication material, and selectively disclosed tapes.
func buildOpeningPaperReport(open *decs.DECSOpening) openingPaperReport {
	if open == nil {
		return openingPaperReport{}
	}
	pMetaBits := residueMetadataBits(open.PEncoding, open.PColsEncoded, open.POmitCols)
	pStreamBits := residueStreamBits(open.Pvals, open.PvalsBits, open.PvalsBitWidth, openingAuditPCols(open))
	pdecsBits := pMetaBits + pStreamBits

	mMetaBits := residueMetadataBits(open.MEncoding, open.MColsEncoded, open.MOmitCols)
	mStreamBits := residueStreamBits(open.Mvals, open.MvalsBits, open.MvalsBitWidth, openingAuditMCols(open))
	mdecsBits := mMetaBits + mStreamBits

	authBits := 0.0
	authAudit := openingAuthPaperAudit{EntryCount: open.EntryCount()}
	if open.MaskCount > 0 {
		authAudit.MaskMetadataBytes = varintSize(open.MaskBase) + varintSize(open.MaskCount)
		authBits += float64(8 * authAudit.MaskMetadataBytes)
	}
	if len(open.IndexBits) > 0 && open.TailCount > 0 && len(open.Indices) == 0 {
		authAudit.IndexBytes = len(open.IndexBits)
		authBits += float64(authAudit.IndexBytes * 8)
		if open.IndexBitWidth > 0 {
			authAudit.IndexBytes++
			authAudit.IndexBitWidth = int(open.IndexBitWidth)
			authBits += 8
		}
		authAudit.TailCount = open.TailCount
		tailBytes := varintSize(open.TailCount)
		authAudit.IndexBytes += tailBytes
		authBits += float64(8 * tailBytes)
	} else {
		for _, idx := range open.Indices {
			n := varintSize(idx)
			authAudit.IndexBytes += n
			authBits += float64(8 * n)
		}
	}
	for _, node := range open.Nodes {
		authAudit.NodeBytes += len(node)
		authAudit.NodeCount++
		authBits += float64(len(node) * 8)
	}
	authAudit.TotalBytes = bitsToBytes(authBits)

	tapeBits := 0.0
	tapeAudit := openingTapePaperAudit{}
	for _, tape := range open.Tapes {
		tapeAudit.TapeBytes += len(tape)
		tapeAudit.TapeCount++
		tapeBits += float64(len(tape) * 8)
	}
	if open.TapeBytes > 0 {
		tapeAudit.TapeMetadataBytes = varintSize(open.TapeBytes)
		tapeBits += float64(8 * tapeAudit.TapeMetadataBytes)
	}
	tapeAudit.TotalBytes = bitsToBytes(tapeBits)

	return openingPaperReport{
		PdecsBits: pdecsBits,
		MdecsBits: mdecsBits,
		AuthBits:  authBits,
		TapeBits:  tapeBits,
		Audit: paperTranscriptAudit{
			Pdecs: residuePaperAudit(pMetaBits, pStreamBits, open.PEncoding, open.PColsEncoded, open.POmitCols, open.Pvals, open.PvalsBitWidth, openingAuditPCols(open)),
			Mdecs: residuePaperAudit(mMetaBits, mStreamBits, open.MEncoding, open.MColsEncoded, open.MOmitCols, open.Mvals, open.MvalsBitWidth, openingAuditMCols(open)),
			Auth:  authAudit,
			Tapes: tapeAudit,
		},
	}
}

func residuePaperAudit(metadataBits, streamBits float64, encoding uint8, encodedCols int, omitCols []int, rows [][]uint64, width uint8, cols int) openingResiduePaperAudit {
	bitWidth := int(width)
	if bitWidth == 0 && len(rows) > 0 && cols > 0 {
		bitWidth = packedwidth.ExactForMax(matrixAuditMaxValue(rows))
	}
	out := openingResiduePaperAudit{
		MetadataBytes: bitsToBytes(metadataBits),
		StreamBytes:   bitsToBytes(streamBits),
		TotalBytes:    bitsToBytes(metadataBits + streamBits),
		EncodedCols:   cols,
		OmittedCols:   append([]int(nil), omitCols...),
		BitWidth:      bitWidth,
		Rows:          len(rows),
	}
	if encoding != decs.ResidueEncodingPlain && encodedCols > 0 {
		out.EncodedCols = encodedCols
	}
	return out
}

func openingReconstructedResidueBytesSaved(open *decs.DECSOpening, audit openingResiduePaperAudit) int {
	if open == nil {
		return 0
	}
	omittedCols := len(open.POmitCols)
	if omittedCols == 0 && open.R > open.PColsEncoded {
		omittedCols = open.R - open.PColsEncoded
	}
	if omittedCols <= 0 {
		return 0
	}
	rows := audit.Rows
	if rows <= 0 {
		rows = len(open.Pvals)
	}
	if rows <= 0 && open.Eta > 0 {
		rows = open.Eta
	}
	width := audit.BitWidth
	if width <= 0 {
		width = int(open.PvalsBitWidth)
	}
	if width <= 0 {
		width = 20
	}
	return bitsToBytes(float64(rows * omittedCols * width))
}

func matrixPayloadPaperAudit(bits []byte, mat [][]uint64, rows, cols int, width uint8) matrixPayloadAudit {
	if rows <= 0 {
		rows = len(mat)
	}
	if cols <= 0 {
		cols = matrixAuditCols(mat)
	}
	bitWidth := int(width)
	if bitWidth == 0 && (len(bits) > 0 || len(mat) > 0) {
		bitWidth = packedwidth.ExactForMax(matrixAuditMaxValue(mat))
	}
	return matrixPayloadAudit{
		Bytes:    bitsToBytes(bitsForPackedMatrixPayload(bits, mat)),
		Rows:     rows,
		Cols:     cols,
		BitWidth: bitWidth,
	}
}

func newPaperBucket(naiveBits, optimizedBits float64) paperTranscriptBucket {
	b := paperTranscriptBucket{
		NaiveBits:     naiveBits,
		OptimizedBits: optimizedBits,
	}
	finalizePaperBucket(&b)
	return b
}

func finalizePaperBucket(b *paperTranscriptBucket) {
	if b == nil {
		return
	}
	b.NaiveBytes = bitsToBytes(b.NaiveBits)
	b.OptimizedBytes = bitsToBytes(b.OptimizedBits)
}

func finalizePaperTranscriptReport(r *paperTranscriptReport) {
	if r == nil {
		return
	}
	buckets := []*paperTranscriptBucket{
		&r.Counters,
		&r.SaltRoot,
		&r.ExtraHash,
		&r.R,
		&r.Q,
		&r.SigShortness,
		&r.VTargets,
		&r.BarSets,
		&r.Pdecs,
		&r.Mdecs,
		&r.Auth,
		&r.Tapes,
	}
	r.NaiveBits = 0
	r.OptimizedBits = 0
	for _, bucket := range buckets {
		finalizePaperBucket(bucket)
		r.NaiveBits += bucket.NaiveBits
		r.OptimizedBits += bucket.OptimizedBits
	}
	r.NaiveBytes = bitsToBytes(r.NaiveBits)
	r.OptimizedBytes = bitsToBytes(r.OptimizedBits)
	if r.Audit.Fixed.TotalBytes > 0 {
		// Strict buckets are independently byte-framed verifier messages.
		// Their padding bits cannot be shared across adjacent messages, so the
		// exact paper byte total is the sum of each bucket's own ceiling. Keep
		// the aggregate bit counts above as the unpadded algebraic diagnostic.
		r.NaiveBytes = 0
		r.OptimizedBytes = 0
		for _, bucket := range buckets {
			r.NaiveBytes += bucket.NaiveBytes
			r.OptimizedBytes += bucket.OptimizedBytes
		}
	}
}

func residueMetadataBits(encoding uint8, encodedCols int, omitCols []int) float64 {
	bits := 0.0
	if encoding != 0 {
		bits += 8
	}
	if encodedCols > 0 {
		bits += float64(8 * varintSize(encodedCols))
	}
	for _, col := range omitCols {
		bits += float64(8 * varintSize(col))
	}
	return bits
}

func residueStreamBits(rows [][]uint64, bits []byte, width uint8, cols int) float64 {
	if len(bits) > 0 {
		out := float64(len(bits) * 8)
		if width != 0 {
			out += 8
		}
		return out
	}
	if len(rows) == 0 || cols <= 0 {
		return 0
	}
	bitWidth := int(width)
	if bitWidth == 0 {
		bitWidth = packedwidth.ExactForMax(matrixAuditMaxValue(rows))
	}
	return 8 + float64(len(rows)*cols*bitWidth)
}

func bitsForPackedMatrixPayload(bits []byte, mat [][]uint64) float64 {
	if len(bits) > 0 {
		return float64(len(bits) * 8)
	}
	if len(mat) == 0 {
		return 0
	}
	packed, _, _, _, err := decs.PackUintMatrix(mat)
	if err != nil {
		return 0
	}
	return float64(len(packed) * 8)
}

func qThetaMultiplier(theta int) int {
	if theta > 1 {
		return theta
	}
	return 1
}

func bitsToBytes(bits float64) int {
	if bits <= 0 {
		return 0
	}
	return int(math.Ceil(bits / 8.0))
}

func maxInt(a, b int) int {
	if a >= b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a <= b {
		return a
	}
	return b
}

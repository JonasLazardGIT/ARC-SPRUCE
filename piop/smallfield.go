package piop

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	decs "arc-spruce.invalid/artifact/decs"
	kf "arc-spruce.invalid/artifact/internal/kfield"
	"arc-spruce.invalid/artifact/internal/protocolid"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const (
	smallFieldHeadDomain     = lvcs.ReducedEvaluationHeadDomain
	smallFieldStatusLive     = "small-field-reduction-live"
	smallFieldStatusRejected = "small-field-reduction-rejected"

	smallFieldTranscriptOmissionMode = credential.IntGenISISTranscriptOmissionMode
)

// smallFieldTranscriptOmission describes reconstructible paper-transcript
// payloads that are bound through the SmallField payload digest. Matrix
// payload omission is intentionally rejected until a reconstruction theorem
// exists; the live descriptor is limited to existing DECS opening omissions.
type smallFieldTranscriptOmission struct {
	Mode                         string `json:"mode"`
	OmitVTargets                 bool   `json:"omit_vtargets,omitempty"`
	OmitBarSets                  bool   `json:"omit_barsets,omitempty"`
	OmitPdecsReconstructibleCols bool   `json:"omit_pdecs_reconstructible_cols,omitempty"`
	AuthMultiproofCompact        bool   `json:"auth_multiproof_compact,omitempty"`
}

// smallFieldLVCSProof binds the paper-shaped small-field LVCS payload
// metadata. It is intentionally separate from codec metadata: when
// ReductionEnabled is true, the verifier must use the strict
// EvalStep2SmallField branch and must not fall back to dense EvalStep2.
type smallFieldLVCSProof struct {
	Mode               string                        `json:"mode"`
	Status             string                        `json:"status"`
	ReductionEnabled   bool                          `json:"reduction_enabled"`
	HeadDomainMode     string                        `json:"head_domain_mode"`
	NRows              int                           `json:"nrows"`
	NCols              int                           `json:"ncols"`
	Theta              int                           `json:"theta"`
	WitnessLayers      int                           `json:"witness_layers"`
	MaskRows           int                           `json:"mask_rows"`
	QueryCount         int                           `json:"query_count"`
	VHeadRows          int                           `json:"vhead_rows"`
	VHeadCols          int                           `json:"vhead_cols"`
	VBarRows           int                           `json:"vbar_rows"`
	VBarCols           int                           `json:"vbar_cols"`
	POmitCols          []int                         `json:"p_omit_cols,omitempty"`
	MOmitCols          []int                         `json:"m_omit_cols,omitempty"`
	MatrixDigest       []byte                        `json:"matrix_digest,omitempty"`
	PayloadDigest      []byte                        `json:"payload_digest,omitempty"`
	TranscriptOmission *smallFieldTranscriptOmission `json:"transcript_omission,omitempty"`
	Notes              string                        `json:"notes,omitempty"`
}

type smallFieldCoeffPlan struct {
	C             [][]uint64
	ReplayRows    int
	WitnessLayers int
	QueryCount    int
	POmitCols     []int
}

func smallFieldAllCols(n int) []int {
	if n <= 0 {
		return nil
	}
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func proofUsesSmallFieldLVCS(proof *Proof) bool {
	return proof != nil &&
		true &&
		proof.SmallField != nil &&
		proof.SmallField.ReductionEnabled
}

func validateSmallFieldProof(proof *Proof) error {
	if proof == nil {
		return nil
	}
	mode := lvcs.ReducedEvaluationMode
	if proof.SmallField == nil {
		return fmt.Errorf("%s requires SmallField metadata", mode)
	}
	meta := proof.SmallField
	if meta.Mode != mode ||
		meta.HeadDomainMode != smallFieldHeadDomain {
		return fmt.Errorf("smallfield metadata header mismatch")
	}
	if proof.Theta <= 1 {
		return fmt.Errorf("%s requires theta>1", mode)
	}
	if proof.pcsGeometry.Kind != pcsGeometryKindSmallFieldMatrix {
		return fmt.Errorf("%s requires %s geometry", mode, pcsGeometryKindSmallFieldMatrix)
	}
	if rows := proof.QPayloadMatrix(); len(rows) != proof.Theta {
		return fmt.Errorf("%s requires rho=1 Q payload rows=%d theta=%d", mode, len(rows), proof.Theta)
	}
	if len(proof.KPoint) != 1 {
		return fmt.Errorf("%s requires ell_prime=1 K point count, got %d", mode, len(proof.KPoint))
	}
	if !meta.ReductionEnabled {
		if meta.Status != smallFieldStatusRejected {
			return fmt.Errorf("smallfield disabled metadata must use status %q", smallFieldStatusRejected)
		}
		return nil
	}
	if meta.Status != smallFieldStatusLive {
		return fmt.Errorf("smallfield live reduction must use status %q", smallFieldStatusLive)
	}
	if meta.WitnessLayers <= 0 || meta.QueryCount != (meta.WitnessLayers+1)*meta.Theta {
		return fmt.Errorf("smallfield query count=%d inconsistent with witness_layers=%d theta=%d", meta.QueryCount, meta.WitnessLayers, meta.Theta)
	}
	open := proof.PCSOpening
	if open == nil {
		return fmt.Errorf("smallfield missing PCS opening")
	}
	if open.MaskCount != 0 {
		return fmt.Errorf("smallfield opening must not serialize mask rows")
	}
	if len(proof.Tail) == 0 {
		return fmt.Errorf("smallfield missing tail indices")
	}
	if open.EntryCount() != len(proof.Tail) {
		return fmt.Errorf("smallfield opening entries=%d want tail count %d", open.EntryCount(), len(proof.Tail))
	}
	vHead := proof.VTargetsMatrix()
	vBar := proof.BarSetsMatrix()
	rows, headCols, ok := matrixShape(vHead)
	if !ok {
		return fmt.Errorf("smallfield invalid VHead matrix")
	}
	barRows, barCols, ok := matrixShape(vBar)
	if !ok {
		return fmt.Errorf("smallfield invalid VBar matrix")
	}
	if len(proof.CoeffMatrix) != rows || barRows != rows {
		return fmt.Errorf("smallfield matrix row mismatch")
	}
	if meta.NRows != open.R ||
		meta.NCols != headCols ||
		meta.Theta != proof.Theta ||
		meta.MaskRows != barCols ||
		meta.QueryCount != rows ||
		meta.VHeadRows != rows ||
		meta.VHeadCols != headCols ||
		meta.VBarRows != barRows ||
		meta.VBarCols != barCols {
		return fmt.Errorf("smallfield dimension metadata mismatch")
	}
	if open.PEncoding != decs.ResidueEncodingOmitColumns {
		return fmt.Errorf("smallfield requires omitted P opening format")
	}
	if open.PColsEncoded != open.R-meta.QueryCount {
		return fmt.Errorf("smallfield PColsEncoded=%d want %d", open.PColsEncoded, open.R-meta.QueryCount)
	}
	if len(open.POmitCols) > 0 && len(open.POmitCols) != meta.QueryCount {
		return fmt.Errorf("smallfield P omitted column count=%d want %d", len(open.POmitCols), meta.QueryCount)
	}
	if len(meta.POmitCols) > 0 && len(meta.POmitCols) != meta.QueryCount {
		return fmt.Errorf("smallfield metadata P omitted column count=%d want %d", len(meta.POmitCols), meta.QueryCount)
	}
	if len(open.POmitCols) > 0 && len(meta.POmitCols) > 0 && !equalIntSlices(open.POmitCols, meta.POmitCols) {
		return fmt.Errorf("smallfield P omitted columns mismatch")
	}
	if open.MEncoding != decs.ResidueEncodingOmitColumns {
		return fmt.Errorf("smallfield requires omitted M opening format")
	}
	if open.MColsEncoded != 0 {
		return fmt.Errorf("smallfield MColsEncoded=%d want 0", open.MColsEncoded)
	}
	if len(open.MOmitCols) > 0 && !equalIntSlices(open.MOmitCols, smallFieldAllCols(open.Eta)) {
		return fmt.Errorf("smallfield M omitted columns must be all M columns")
	}
	if len(meta.MOmitCols) > 0 && !equalIntSlices(meta.MOmitCols, smallFieldAllCols(open.Eta)) {
		return fmt.Errorf("smallfield metadata M omitted columns must be all M columns")
	}
	matrixDigest, err := smallFieldMatrixDigest(proof.CoeffMatrix)
	if err != nil {
		return err
	}
	if !equalByteSlices(meta.MatrixDigest, matrixDigest) {
		return fmt.Errorf("smallfield matrix digest mismatch")
	}
	if err := validateSmallFieldTranscriptOmission(proof, meta.TranscriptOmission); err != nil {
		return err
	}
	payloadDigest, err := smallFieldPayloadDigest(proof, meta)
	if err != nil {
		return err
	}
	if !equalByteSlices(meta.PayloadDigest, payloadDigest) {
		return fmt.Errorf("smallfield payload digest mismatch")
	}
	return nil
}

func attachSmallFieldProof(proof *Proof, plan smallFieldCoeffPlan, eta int, transcriptOmissionMode string) error {
	_ = eta // M omissions are deterministic in strict mode: every M column is omitted.
	if proof == nil {
		return fmt.Errorf("nil proof")
	}
	if len(plan.C) == 0 || len(plan.POmitCols) != len(plan.C) {
		return fmt.Errorf("invalid smallfield plan")
	}
	vHead := proof.VTargetsMatrix()
	vBar := proof.BarSetsMatrix()
	vRows, vCols, ok := matrixShape(vHead)
	if !ok {
		return fmt.Errorf("invalid smallfield VHead")
	}
	bRows, bCols, ok := matrixShape(vBar)
	if !ok {
		return fmt.Errorf("invalid smallfield VBar")
	}
	if vRows != len(plan.C) || bRows != len(plan.C) {
		return fmt.Errorf("smallfield payload rows mismatch C=%d VHead=%d VBar=%d", len(plan.C), vRows, bRows)
	}
	omission, err := newSmallFieldTranscriptOmission(transcriptOmissionMode)
	if err != nil {
		return err
	}
	matrixDigest, err := smallFieldMatrixDigest(plan.C)
	if err != nil {
		return err
	}
	meta := &smallFieldLVCSProof{
		Mode:               lvcs.ReducedEvaluationMode,
		Status:             smallFieldStatusLive,
		ReductionEnabled:   true,
		HeadDomainMode:     smallFieldHeadDomain,
		NRows:              len(plan.C[0]),
		NCols:              vCols,
		Theta:              proof.Theta,
		WitnessLayers:      plan.WitnessLayers,
		MaskRows:           bCols,
		QueryCount:         len(plan.C),
		VHeadRows:          vRows,
		VHeadCols:          vCols,
		VBarRows:           bRows,
		VBarCols:           bCols,
		MatrixDigest:       matrixDigest,
		TranscriptOmission: omission,
		Notes:              "strict paper-shaped small-field LVCS payload",
	}
	proof.SmallField = meta
	meta.PayloadDigest, err = smallFieldPayloadDigest(proof, meta)
	if err != nil {
		proof.SmallField = nil
		return err
	}
	return nil
}

func applySmallFieldPCSOpeningCompression(open *decs.DECSOpening, coeffMatrix [][]uint64, omitCols []int, mod uint64, requestedWorkers ...int) error {
	if open == nil {
		return fmt.Errorf("nil opening")
	}
	maybeCompressPCSOpeningPvals(open, coeffMatrix, mod, requestedWorkers...)
	if open.PEncoding != decs.ResidueEncodingOmitColumns {
		return fmt.Errorf("smallfield opening was not P-compressed")
	}
	pivots, ok := compressionPivotCols(coeffMatrix, open.R, mod, requestedWorkers...)
	if !ok || len(pivots) != len(coeffMatrix) {
		return fmt.Errorf("smallfield opening coefficient matrix is not full row rank")
	}
	if len(omitCols) > 0 && !equalIntSlices(omitCols, pivots) {
		return fmt.Errorf("smallfield expected POmitCols=%v want deterministic %v", omitCols, pivots)
	}
	if len(open.POmitCols) > 0 && !equalIntSlices(open.POmitCols, pivots) {
		return fmt.Errorf("smallfield opening POmitCols=%v want deterministic %v", open.POmitCols, pivots)
	}
	if open.PColsEncoded != open.R-len(pivots) {
		return fmt.Errorf("smallfield opening PColsEncoded=%d want %d", open.PColsEncoded, open.R-len(pivots))
	}
	open.POmitCols = nil
	return nil
}

func verifySmallFieldCoeffPlan(proof *Proof, ringQ *ring.Ring, omegaWitness []uint64, rowCount int, seed3 []byte) error {
	if proof == nil || !proofUsesSmallFieldLVCS(proof) {
		return nil
	}
	if ringQ == nil {
		return fmt.Errorf("nil ring")
	}
	if len(proof.KPoint) != 1 {
		return fmt.Errorf("strict smallfield expects exactly one K point")
	}
	params, profileErr := deriveSmallFieldParamsNoRows(ringQ, omegaWitness, proof.Theta)
	if profileErr != nil {
		return profileErr
	}
	K, zeta, muInv := params.K, params.OmegaS1, params.MuInv
	binding, err := proof.protocolBinding()
	if err != nil {
		return err
	}
	rng, err := newFSRNGForBinding(binding, protocolid.PurposeEvaluationPoint, seed3)
	if err != nil {
		return err
	}
	expectedKPoints, expectedElems, err := sampleSmallFieldKPoints(K, omegaWitness, 1, rng)
	if err != nil {
		return err
	}
	if !matrixEqual(expectedKPoints, proof.KPoint) {
		return fmt.Errorf("smallfield K point mismatch")
	}
	// Derive the mask-query shape from the trusted PCS width. The coefficient
	// plan only needs the matrix dimensions here, so zero rows are sufficient.
	if proof.PCSNColsUsed <= 0 {
		return fmt.Errorf("invalid retained PCS width %d", proof.PCSNColsUsed)
	}
	rows := make([][]uint64, rowCount)
	for i := range rows {
		rows[i] = make([]uint64, proof.PCSNColsUsed)
	}
	plan, err := buildSmallFieldCoeffPlan(
		ringQ, K, omegaWitness, rows, expectedElems[0], zeta, muInv,
		proof.pcsGeometry.ReplayWitnessRows, proof.MaskRowOffset,
		proof.MaskRowCount, proof.MaskDegreeBound,
	)
	if err != nil {
		return err
	}
	if !matrixEqual(plan.C, proof.CoeffMatrix) {
		return fmt.Errorf("smallfield coefficient matrix mismatch")
	}
	open := proof.PCSOpening
	if open == nil {
		return fmt.Errorf("smallfield missing PCS opening")
	}
	if open.PColsEncoded != open.R-len(plan.POmitCols) {
		return fmt.Errorf("smallfield PColsEncoded=%d want %d", open.PColsEncoded, open.R-len(plan.POmitCols))
	}
	if len(open.POmitCols) > 0 && !equalIntSlices(plan.POmitCols, open.POmitCols) {
		return fmt.Errorf("smallfield opening POmitCols mismatch")
	}
	if len(proof.SmallField.POmitCols) > 0 && !equalIntSlices(plan.POmitCols, proof.SmallField.POmitCols) {
		return fmt.Errorf("smallfield metadata POmitCols mismatch")
	}
	if open.MColsEncoded != 0 {
		return fmt.Errorf("smallfield MColsEncoded=%d want 0", open.MColsEncoded)
	}
	allMOmit := smallFieldAllCols(open.Eta)
	if len(open.MOmitCols) > 0 && !equalIntSlices(open.MOmitCols, allMOmit) {
		return fmt.Errorf("smallfield opening MOmitCols mismatch")
	}
	if len(proof.SmallField.MOmitCols) > 0 && !equalIntSlices(proof.SmallField.MOmitCols, allMOmit) {
		return fmt.Errorf("smallfield metadata MOmitCols mismatch")
	}
	return nil
}

func sampleSmallFieldKPoints(K *kf.Field, omega []uint64, count int, rng *fsRNG) ([][]uint64, []kf.Elem, error) {
	if K == nil {
		return nil, nil, fmt.Errorf("nil K field")
	}
	if rng == nil {
		return nil, nil, fmt.Errorf("nil RNG")
	}
	if count <= 0 {
		return nil, nil, fmt.Errorf("invalid K point count %d", count)
	}
	limbRows := make([][]uint64, 0, count)
	elems := make([]kf.Elem, 0, count)
	for len(elems) < count {
		limbs := make([]uint64, K.Theta)
		for i := 0; i < K.Theta; i++ {
			value, err := rng.nextMod(K.Q)
			if err != nil {
				return nil, nil, fmt.Errorf("sample K-point limb %d: %w", i, err)
			}
			limbs[i] = value
		}
		// The retained challenge space is K\Omega, so embedded base-field
		// elements remain valid unless they are themselves in Omega.
		candidate := K.Phi(limbs)
		conflict := false
		for _, w := range omega {
			if elemEqual(K, candidate, K.EmbedF(w%K.Q)) {
				conflict = true
				break
			}
		}
		if !conflict {
			for _, prev := range elems {
				if elemEqual(K, candidate, prev) {
					conflict = true
					break
				}
			}
		}
		if conflict {
			continue
		}
		limbRows = append(limbRows, limbs)
		elems = append(elems, candidate)
	}
	return limbRows, elems, nil
}

func smallFieldMuDenomInv(K *kf.Field, omega []uint64, omegaS1 kf.Elem) (kf.Elem, error) {
	if K == nil {
		return kf.Elem{}, fmt.Errorf("nil K field")
	}
	denom := K.One()
	for _, w := range omega {
		diff := K.Sub(omegaS1, K.EmbedF(w%K.Q))
		if K.IsZero(diff) {
			return kf.Elem{}, fmt.Errorf("omegaS1 collides with omega point")
		}
		denom = K.Mul(denom, diff)
	}
	if K.IsZero(denom) {
		return kf.Elem{}, fmt.Errorf("zero smallfield denominator")
	}
	return K.Inv(denom), nil
}

func smallFieldEvalInput(proof *Proof, opening *decs.DECSOpening, coeffMatrix, vHead, vBar [][]uint64) lvcs.ReducedEvaluationInput {
	meta := proof.SmallField
	return lvcs.ReducedEvaluationInput{
		VHead:   vHead,
		VBar:    vBar,
		Tail:    append([]int(nil), proof.Tail...),
		Opening: opening,
		C:       coeffMatrix,
		Metadata: lvcs.ReducedEvaluationMetadata{
			Mode:             meta.Mode,
			HeadDomainMode:   meta.HeadDomainMode,
			ReductionEnabled: meta.ReductionEnabled,
			NRows:            meta.NRows,
			NCols:            meta.NCols,
			Theta:            meta.Theta,
			WitnessLayers:    meta.WitnessLayers,
			MaskRows:         meta.MaskRows,
			QueryCount:       meta.QueryCount,
			VHeadRows:        meta.VHeadRows,
			VHeadCols:        meta.VHeadCols,
			VBarRows:         meta.VBarRows,
			VBarCols:         meta.VBarCols,
			POmitCols:        append([]int(nil), meta.POmitCols...),
			MOmitCols:        append([]int(nil), meta.MOmitCols...),
		},
	}
}

func newSmallFieldTranscriptOmission(mode string) (*smallFieldTranscriptOmission, error) {
	switch mode {
	case smallFieldTranscriptOmissionMode:
		return &smallFieldTranscriptOmission{
			Mode:                         smallFieldTranscriptOmissionMode,
			OmitPdecsReconstructibleCols: true,
			AuthMultiproofCompact:        true,
		}, nil
	default:
		return nil, fmt.Errorf("unknown smallfield transcript omission mode %q", mode)
	}
}

func isExactSmallFieldTranscriptOmission(desc *smallFieldTranscriptOmission) bool {
	return desc != nil &&
		desc.Mode == smallFieldTranscriptOmissionMode &&
		!desc.OmitVTargets &&
		!desc.OmitBarSets &&
		desc.OmitPdecsReconstructibleCols &&
		desc.AuthMultiproofCompact
}

func validateSmallFieldTranscriptOmission(proof *Proof, desc *smallFieldTranscriptOmission) error {
	if desc == nil {
		return fmt.Errorf("smallfield live transcript requires an omission descriptor")
	}
	if !isExactSmallFieldTranscriptOmission(desc) {
		return fmt.Errorf("smallfield transcript omission descriptor mismatch")
	}
	if desc.OmitPdecsReconstructibleCols {
		if proof == nil || proof.SmallField == nil || !proof.SmallField.ReductionEnabled {
			return fmt.Errorf("smallfield Pdecs omission requires live reduction metadata")
		}
		open := proof.PCSOpening
		if open == nil {
			return fmt.Errorf("smallfield Pdecs omission needs PCS opening")
		}
		if open.PEncoding != decs.ResidueEncodingOmitColumns {
			return fmt.Errorf("smallfield Pdecs omission needs omitted-column opening")
		}
	}
	return nil
}

func smallFieldTranscriptOmissionBytes(desc *smallFieldTranscriptOmission) ([]byte, error) {
	if desc == nil {
		return nil, nil
	}
	out := make([]byte, 0, 96)
	appendString := func(s string) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s)))
		out = append(out, lenBuf[:]...)
		out = append(out, []byte(s)...)
	}
	appendU64 := func(v uint64) {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], v)
		out = append(out, buf[:]...)
	}
	frame, err := protocolid.SemanticFrame(protocolid.SemanticSmallFieldOmission)
	if err != nil {
		return nil, fmt.Errorf("frame small-field transcript omission: %w", err)
	}
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(frame)))
	out = append(out, lenBuf[:]...)
	out = append(out, frame...)
	appendString(desc.Mode)
	appendU64(boolToUint64(desc.OmitVTargets))
	appendU64(boolToUint64(desc.OmitBarSets))
	appendU64(boolToUint64(desc.OmitPdecsReconstructibleCols))
	appendU64(boolToUint64(desc.AuthMultiproofCompact))
	return out, nil
}

func smallFieldRound4DirectPayloads(proof *Proof) [][]byte {
	if proof == nil {
		return nil
	}
	proof.ensureVTargetsPacked()
	proof.ensureBarSetsPacked()
	out := make([][]byte, 0, 2)
	out = append(out, proof.VTargetsBits)
	out = append(out, proof.BarSetsBits)
	return out
}

func smallFieldTranscriptBytes(meta *smallFieldLVCSProof) ([]byte, error) {
	if meta == nil {
		return nil, nil
	}
	out := make([]byte, 0, 256)
	appendString := func(s string) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s)))
		out = append(out, lenBuf[:]...)
		out = append(out, []byte(s)...)
	}
	appendBytes := func(b []byte) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(b)))
		out = append(out, lenBuf[:]...)
		out = append(out, b...)
	}
	appendInts := func(vals []int) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(vals)))
		out = append(out, lenBuf[:]...)
		for _, v := range vals {
			var buf [8]byte
			binary.LittleEndian.PutUint64(buf[:], uint64(v))
			out = append(out, buf[:]...)
		}
	}
	appendU64s := func(vals ...uint64) {
		for _, v := range vals {
			var buf [8]byte
			binary.LittleEndian.PutUint64(buf[:], v)
			out = append(out, buf[:]...)
		}
	}
	frame, err := protocolid.SemanticFrame(protocolid.SemanticSmallFieldProof)
	if err != nil {
		return nil, fmt.Errorf("frame small-field proof: %w", err)
	}
	appendBytes(frame)
	appendString(meta.Mode)
	appendString(meta.Status)
	appendString(meta.HeadDomainMode)
	appendU64s(
		boolToUint64(meta.ReductionEnabled),
		uint64(meta.NRows),
		uint64(meta.NCols),
		uint64(meta.Theta),
		uint64(meta.WitnessLayers),
		uint64(meta.MaskRows),
		uint64(meta.QueryCount),
		uint64(meta.VHeadRows),
		uint64(meta.VHeadCols),
		uint64(meta.VBarRows),
		uint64(meta.VBarCols),
	)
	appendInts(meta.POmitCols)
	appendInts(meta.MOmitCols)
	appendBytes(meta.MatrixDigest)
	omissionBytes, err := smallFieldTranscriptOmissionBytes(meta.TranscriptOmission)
	if err != nil {
		return nil, err
	}
	appendBytes(omissionBytes)
	appendBytes(meta.PayloadDigest)
	return out, nil
}

func smallFieldMatrixDigest(matrix [][]uint64) ([]byte, error) {
	h := sha256.New()
	frame, err := protocolid.SemanticFrame(protocolid.SemanticSmallFieldMatrix)
	if err != nil {
		return nil, fmt.Errorf("frame small-field matrix: %w", err)
	}
	_, _ = h.Write(frame)
	_, _ = h.Write(bytesFromUint64Matrix(matrix))
	return h.Sum(nil), nil
}

func smallFieldPayloadDigest(proof *Proof, meta *smallFieldLVCSProof) ([]byte, error) {
	h := sha256.New()
	frame, err := protocolid.SemanticFrame(protocolid.SemanticSmallFieldPayload)
	if err != nil {
		return nil, fmt.Errorf("frame small-field payload: %w", err)
	}
	_, _ = h.Write(frame)
	var matrix [][]uint64
	if proof != nil {
		proof.ensureVTargetsPacked()
		proof.ensureBarSetsPacked()
		_, _ = h.Write(proof.VTargetsBits)
		_, _ = h.Write(proof.BarSetsBits)
		matrix = proof.CoeffMatrix
	}
	matrixDigest, err := smallFieldMatrixDigest(matrix)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write(matrixDigest)
	if meta != nil {
		omissionBytes, err := smallFieldTranscriptOmissionBytes(meta.TranscriptOmission)
		if err != nil {
			return nil, err
		}
		_, _ = h.Write(omissionBytes)
	}
	return h.Sum(nil), nil
}

func boolToUint64(v bool) uint64 {
	if v {
		return 1
	}
	return 0
}

func matrixShape(mat [][]uint64) (rows, cols int, ok bool) {
	if len(mat) == 0 || len(mat[0]) == 0 {
		return 0, 0, false
	}
	cols = len(mat[0])
	for i := range mat {
		if len(mat[i]) != cols {
			return 0, 0, false
		}
	}
	return len(mat), cols, true
}

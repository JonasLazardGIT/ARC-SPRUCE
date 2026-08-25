package lvcs

import (
	"fmt"

	decs "arc-spruce.invalid/artifact/decs"
	swdomain "arc-spruce.invalid/artifact/internal/domain"
	"arc-spruce.invalid/artifact/internal/modarith"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// VerifierState holds verifier-side LVCS state.
type VerifierState struct {
	ringQ          *ring.Ring
	r              int
	params         decs.Params
	ncols          int // tail start boundary, supplied by caller
	preparedDomain *swdomain.Prepared
	nLeaves        int
	decsVerifier   *decs.Verifier

	rootHash            []byte
	gamma               [][]uint64
	responsePolynomials [][]uint64
}

// VerifierTranscript contains the Fiat–Shamir-derived values needed to verify
// one LVCS commitment. NewPreparedVerifier validates and copies every slice;
// callers may therefore reuse or clear their decoding buffers after return.
type VerifierTranscript struct {
	RootHash            []byte
	Gamma               [][]uint64
	ResponsePolynomials [][]uint64
}

const (
	// ReducedEvaluationMode identifies the retained batched reduction.
	ReducedEvaluationMode = "batched-reduced-evaluation"
	// ReducedEvaluationHeadDomain identifies prepared-domain head evaluations.
	ReducedEvaluationHeadDomain = "prepared-evaluation-domain"
)

// ReducedEvaluationMetadata binds the dimensions and omitted columns used by
// one reduced LVCS opening.
type ReducedEvaluationMetadata struct {
	Mode             string
	HeadDomainMode   string
	ReductionEnabled bool
	NRows            int
	NCols            int
	Theta            int
	WitnessLayers    int
	MaskRows         int
	QueryCount       int
	VHeadRows        int
	VHeadCols        int
	VBarRows         int
	VBarCols         int
	POmitCols        []int
	MOmitCols        []int
}

// ReducedEvaluationInput contains the public values needed to verify and
// reconstruct one reduced LVCS opening.
type ReducedEvaluationInput struct {
	VHead    [][]uint64
	VBar     [][]uint64
	Tail     []int
	Opening  *decs.DECSOpening
	C        [][]uint64
	Metadata ReducedEvaluationMetadata
}

type reducedEvaluationReconstructionPlan struct {
	omitCols []int
	keepCols []int
	aInv     [][]uint64
}

// NewPreparedVerifier constructs a fully bound LVCS verifier from a validated
// immutable domain and canonical transcript values.
func NewPreparedVerifier(
	ringQ *ring.Ring,
	r int,
	params decs.Params,
	ncols int,
	prepared *swdomain.Prepared,
	ctx decs.CommitmentContext,
	transcript VerifierTranscript,
) (*VerifierState, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if r <= 0 {
		return nil, fmt.Errorf("lvcs: verifier row count=%d must be positive", r)
	}
	if ncols <= 0 {
		return nil, fmt.Errorf("lvcs: verifier column count=%d must be positive", ncols)
	}
	if prepared == nil {
		return nil, fmt.Errorf("lvcs: prepared domain is nil")
	}
	binding := prepared.Binding()
	if binding.OmegaSize != ncols {
		return nil, fmt.Errorf("lvcs: prepared-domain omega size=%d want=%d", binding.OmegaSize, ncols)
	}
	decsVerifier, err := decs.NewPreparedVerifier(ringQ, r, params, prepared, ctx)
	if err != nil {
		return nil, err
	}
	rootHash, gamma, responsePolynomials, err := validateAndCloneVerifierTranscript(ringQ.Modulus[0], r, params, transcript)
	if err != nil {
		return nil, err
	}
	v := &VerifierState{
		ringQ:               ringQ,
		r:                   r,
		params:              params,
		ncols:               ncols,
		preparedDomain:      prepared,
		nLeaves:             prepared.Len(),
		decsVerifier:        decsVerifier,
		rootHash:            rootHash,
		gamma:               gamma,
		responsePolynomials: responsePolynomials,
	}
	return v, nil
}

func (v *VerifierState) rootHashBytes() []byte {
	if v == nil {
		return nil
	}
	if len(v.rootHash) != v.params.HashBytes {
		return nil
	}
	return v.rootHash
}

func (v *VerifierState) verifyDECSFormal(open *decs.DECSOpening, indices []int) bool {
	if v == nil || v.decsVerifier == nil {
		return false
	}
	return v.decsVerifier.VerifyEvalAtFormalHash(v.rootHashBytes(), v.gamma, v.responsePolynomials, open, indices)
}

func validateAndCloneVerifierTranscript(
	modulus uint64,
	r int,
	params decs.Params,
	transcript VerifierTranscript,
) ([]byte, [][]uint64, [][]uint64, error) {
	if len(transcript.RootHash) != params.HashBytes {
		return nil, nil, nil, fmt.Errorf("lvcs: root width=%d want=%d", len(transcript.RootHash), params.HashBytes)
	}
	if len(transcript.Gamma) != params.Eta {
		return nil, nil, nil, fmt.Errorf("lvcs: gamma rows=%d want=%d", len(transcript.Gamma), params.Eta)
	}
	if len(transcript.ResponsePolynomials) != params.Eta {
		return nil, nil, nil, fmt.Errorf("lvcs: response rows=%d want=%d", len(transcript.ResponsePolynomials), params.Eta)
	}
	for rowIndex, row := range transcript.Gamma {
		if len(row) != r {
			return nil, nil, nil, fmt.Errorf("lvcs: gamma row %d width=%d want=%d", rowIndex, len(row), r)
		}
		for columnIndex, value := range row {
			if value >= modulus {
				return nil, nil, nil, fmt.Errorf("lvcs: gamma[%d][%d]=%d is not canonical modulo %d", rowIndex, columnIndex, value, modulus)
			}
		}
	}
	for rowIndex, row := range transcript.ResponsePolynomials {
		for coefficientIndex, value := range row {
			if value >= modulus {
				return nil, nil, nil, fmt.Errorf("lvcs: response[%d][%d]=%d is not canonical modulo %d", rowIndex, coefficientIndex, value, modulus)
			}
		}
	}
	if err := decs.ValidateFormalRowsDegree(transcript.ResponsePolynomials, params.Degree, modulus); err != nil {
		return nil, nil, nil, fmt.Errorf("lvcs: response polynomials: %w", err)
	}
	return append([]byte(nil), transcript.RootHash...), cloneUint64Rows(transcript.Gamma), cloneUint64Rows(transcript.ResponsePolynomials), nil
}

func cloneUint64Rows(rows [][]uint64) [][]uint64 {
	out := make([][]uint64, len(rows))
	for i := range rows {
		out[i] = append([]uint64(nil), rows[i]...)
	}
	return out
}

// VerifyReducedEvaluationOpening verifies a compressed opening and returns an
// owned opening containing the reconstructed P and M rows required by later
// relation replay. It never aliases or mutates the opening supplied in in.
func (v *VerifierState) VerifyReducedEvaluationOpening(in ReducedEvaluationInput) (*decs.DECSOpening, bool) {
	plan, ok := v.validateReducedEvaluationInput(in)
	if !ok {
		return nil, false
	}
	in.Opening = cloneOpeningForReducedVerification(in.Opening)
	if !v.verifyReducedEvaluationCore(in, plan) {
		return nil, false
	}
	return in.Opening, true
}

func cloneOpeningForReducedVerification(open *decs.DECSOpening) *decs.DECSOpening {
	if open == nil {
		return nil
	}
	out := *open
	out.Tapes = cloneByteRows(open.Tapes)
	out.POmitCols = append([]int(nil), open.POmitCols...)
	out.MOmitCols = append([]int(nil), open.MOmitCols...)
	out.Indices = append([]int(nil), open.Indices...)
	out.IndexBits = append([]byte(nil), open.IndexBits...)
	out.Pvals = cloneUint64Rows(open.Pvals)
	out.Mvals = cloneUint64Rows(open.Mvals)
	out.PvalsBits = append([]byte(nil), open.PvalsBits...)
	out.MvalsBits = append([]byte(nil), open.MvalsBits...)
	out.Nodes = cloneByteRows(open.Nodes)
	return &out
}

func cloneByteRows(rows [][]byte) [][]byte {
	out := make([][]byte, len(rows))
	for i := range rows {
		out[i] = append([]byte(nil), rows[i]...)
	}
	return out
}

func (v *VerifierState) validateReducedEvaluationInput(in ReducedEvaluationInput) (*reducedEvaluationReconstructionPlan, bool) {
	meta := in.Metadata
	if meta.Mode != ReducedEvaluationMode || meta.HeadDomainMode != ReducedEvaluationHeadDomain {
		return nil, false
	}
	if !meta.ReductionEnabled || meta.Theta <= 1 {
		return nil, false
	}
	if meta.WitnessLayers <= 0 || meta.QueryCount != (meta.WitnessLayers+1)*meta.Theta {
		return nil, false
	}
	if in.Opening == nil {
		return nil, false
	}
	m := len(in.C)
	if m == 0 || len(in.VHead) != m || len(in.VBar) != m {
		return nil, false
	}
	if meta.QueryCount != m || meta.VHeadRows != len(in.VHead) || meta.VBarRows != len(in.VBar) {
		return nil, false
	}
	if meta.NRows != v.r || meta.NCols != v.ncols {
		return nil, false
	}
	if meta.VHeadCols != v.ncols {
		return nil, false
	}
	if len(in.VBar[0]) == 0 || meta.MaskRows != len(in.VBar[0]) || meta.VBarCols != len(in.VBar[0]) {
		return nil, false
	}
	if meta.VHeadCols <= 0 || meta.VBarCols <= 0 {
		return nil, false
	}
	for k := 0; k < m; k++ {
		if len(in.C[k]) != v.r || len(in.VHead[k]) != meta.VHeadCols || len(in.VBar[k]) != meta.VBarCols {
			return nil, false
		}
	}
	if len(in.Tail) != meta.MaskRows {
		return nil, false
	}
	if in.Opening.R != v.r || in.Opening.MaskCount != 0 || in.Opening.EntryCount() != len(in.Tail) {
		return nil, false
	}
	if in.Opening.PEncoding != decs.ResidueEncodingOmitColumns {
		return nil, false
	}
	plan, ok := buildReducedEvaluationReconstructionPlan(in.C, in.Opening.R, v.ringQ.Modulus[0])
	if !ok || len(plan.omitCols) != m {
		return nil, false
	}
	if len(in.Opening.POmitCols) > 0 && !equalIntSlicesExact(in.Opening.POmitCols, plan.omitCols) {
		return nil, false
	}
	if len(meta.POmitCols) > 0 && !equalIntSlicesExact(meta.POmitCols, plan.omitCols) {
		return nil, false
	}
	if in.Opening.PColsEncoded != v.r-len(plan.omitCols) {
		return nil, false
	}
	allMOmit := consecutiveInts(in.Opening.Eta)
	if in.Opening.Eta != v.params.Eta {
		return nil, false
	}
	if in.Opening.MEncoding != decs.ResidueEncodingOmitColumns {
		return nil, false
	}
	if in.Opening.MColsEncoded != 0 {
		return nil, false
	}
	if len(in.Opening.MOmitCols) > 0 && !equalIntSlicesExact(in.Opening.MOmitCols, allMOmit) {
		return nil, false
	}
	if len(meta.MOmitCols) > 0 && !equalIntSlicesExact(meta.MOmitCols, allMOmit) {
		return nil, false
	}
	return plan, true
}

func consecutiveInts(n int) []int {
	if n <= 0 {
		return nil
	}
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func ensureCanonicalMOmission(open *decs.DECSOpening) bool {
	if open == nil {
		return false
	}
	if open.MEncoding != decs.ResidueEncodingOmitColumns {
		return false
	}
	if open.MColsEncoded != 0 {
		return false
	}
	allMOmit := consecutiveInts(open.Eta)
	if len(open.MOmitCols) == 0 {
		open.MOmitCols = allMOmit
		return true
	}
	return equalIntSlicesExact(open.MOmitCols, allMOmit)
}

func (v *VerifierState) verifyReducedEvaluationCore(in ReducedEvaluationInput, plan *reducedEvaluationReconstructionPlan) bool {
	if v.preparedDomain == nil {
		return false
	}
	m := len(in.C)
	ell := in.Metadata.MaskRows
	ncols := v.ncols
	N := v.nLeaves
	maskEnd := ncols + ell
	if maskEnd > N {
		return false
	}
	tailSeen := make(map[int]struct{}, len(in.Tail))
	for _, idx := range in.Tail {
		if idx < maskEnd || idx >= N {
			return false
		}
		if _, dup := tailSeen[idx]; dup {
			return false
		}
		tailSeen[idx] = struct{}{}
	}

	mod := v.ringQ.Modulus[0]
	interpPlan, err := getInterpolationPlan(v.preparedDomain.CopyRange(0, maskEnd), ncols, ell, mod)
	if err != nil {
		return false
	}
	tailXs := make([]uint64, len(in.Tail))
	for i, idx := range in.Tail {
		tailXs[i] = v.preparedDomain.At(idx) % mod
	}
	weights, err := evalWeightsWithPlan(interpPlan, tailXs)
	if err != nil {
		return false
	}
	qAtTail := evalReducedEvaluationTargetsAtTail(in.VHead, in.VBar, weights, mod)
	if len(qAtTail) != m {
		return false
	}
	if !prepareReducedOpening(in.Opening, in.C, in.Tail, v.preparedDomain, qAtTail, plan, v.gamma, v.responsePolynomials, mod) {
		return false
	}
	if !equalSets(in.Opening.AllIndices(), in.Tail) {
		return false
	}

	if len(v.responsePolynomials) == 0 || !v.verifyDECSFormal(in.Opening, in.Tail) {
		return false
	}

	for t, idx := range in.Opening.AllIndices() {
		if len(in.Opening.Pvals[t]) != v.r {
			return false
		}
		tailPos := indexOfInt(in.Tail, idx)
		if tailPos < 0 {
			return false
		}
		for k := 0; k < m; k++ {
			lhs := qAtTail[k][tailPos]
			rhs := uint64(0)
			for j := 0; j < v.r; j++ {
				rhs = modarith.MulAdd(rhs, in.C[k][j], in.Opening.Pvals[t][j], mod)
			}
			if lhs != rhs {
				return false
			}
		}
	}

	return true
}

func buildReducedEvaluationReconstructionPlan(C [][]uint64, r int, mod uint64) (*reducedEvaluationReconstructionPlan, bool) {
	if len(C) == 0 || r <= 0 {
		return nil, false
	}
	omitCols, fullRank := pivotColumnsFullRank(C, r, mod)
	if !fullRank || len(omitCols) == 0 || len(omitCols) != len(C) {
		return nil, false
	}
	keepCols := complementCols(r, omitCols)
	a := make([][]uint64, len(C))
	for i := range C {
		if len(C[i]) < r {
			return nil, false
		}
		a[i] = make([]uint64, len(omitCols))
		for j, col := range omitCols {
			a[i][j] = C[i][col] % mod
		}
	}
	aInv, ok := invertMatrixMod(a, mod)
	if !ok {
		return nil, false
	}
	return &reducedEvaluationReconstructionPlan{
		omitCols: omitCols,
		keepCols: keepCols,
		aInv:     aInv,
	}, true
}

func evalReducedEvaluationTargetsAtTail(vHead, vBar [][]uint64, weights [][]uint64, mod uint64) [][]uint64 {
	m := len(vHead)
	if m == 0 || len(vBar) != m {
		return nil
	}
	ncols := len(vHead[0])
	ell := len(vBar[0])
	domainLen := ncols + ell
	for k := 0; k < m; k++ {
		if len(vHead[k]) != ncols || len(vBar[k]) != ell {
			return nil
		}
	}
	out := make([][]uint64, m)
	for k := 0; k < m; k++ {
		row := make([]uint64, len(weights))
		for t, w := range weights {
			if len(w) != domainLen {
				return nil
			}
			sum := uint64(0)
			for i := 0; i < ncols; i++ {
				sum = modarith.MulAdd(sum, w[i], vHead[k][i], mod)
			}
			for i := 0; i < ell; i++ {
				sum = modarith.MulAdd(sum, w[ncols+i], vBar[k][i], mod)
			}
			row[t] = sum
		}
		out[k] = row
	}
	return out
}

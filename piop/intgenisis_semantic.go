package piop

import (
	"fmt"
	"reflect"

	"arc-spruce.invalid/artifact/credential"
	"arc-spruce.invalid/artifact/internal/protocolid"
	"arc-spruce.invalid/artifact/prf"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const intGenISISPRFKeyLen = credential.IntGenISISPRFPoseidonKeyLen
const intGenISISMaxDirectSignatureRangeBound = 64
const intGenISISTernaryBound = 1
const intGenISISDefaultBound = credential.IntGenISISLiveBound
const intGenISISUShortnessMode = "exact-shifted-guarded-mixed-radix-interval"

type intGenISISRowMaterial struct {
	Poly *ring.Poly
	Head []uint64
}

func intGenISISRowMaterialPolys(rows []intGenISISRowMaterial) []*ring.Poly {
	out := make([]*ring.Poly, len(rows))
	for i := range rows {
		out[i] = rows[i].Poly
	}
	return out
}

type intGenISISUShortnessDescriptor struct {
	EncodingID   credential.SigShortnessEncoding `json:"encoding_id"`
	DigitRadices []uint64                        `json:"digit_radices"`
	DigitWeights []uint64                        `json:"digit_weights"`
	DigitMin     int                             `json:"digit_min"`
	DigitMax     []int                           `json:"digit_max"`
	GuardID      string                          `json:"guard_id"`
	GuardDegree  int                             `json:"guard_degree"`
	Offset       int64                           `json:"offset"`
	ExactBound   int64                           `json:"exact_bound"`
	Mode         string                          `json:"mode"`
}

type intGenISISUShortnessShape struct {
	EncodingID credential.SigShortnessEncoding
	Radices    []uint64
	Weights    []uint64
	GuardID    string
}

func intGenISISSemanticLayout(ringN int, bound int64) (credential.SemanticMessageLayout, error) {
	profile, ok := credential.LookupIntGenISISProfileByRingDegree(ringN)
	if !ok {
		return credential.SemanticMessageLayout{}, fmt.Errorf("IntGenISIS semantic layout does not support ring_degree=%d", ringN)
	}
	if bound > 0 && bound != credential.IntGenISISLiveBound {
		return credential.SemanticMessageLayout{}, fmt.Errorf("IntGenISIS live bound=%d want %d", bound, credential.IntGenISISLiveBound)
	}
	return credential.DefaultSemanticMessageLayout(profile, intGenISISPRFKeyLen)
}

func bindIntGenISISPublicExtrasWithOpts(pub publicInputs, ringN int, opts proofConfig) (publicInputs, error) {
	if _, err := intGenISISSemanticLayout(ringN, pub.BoundB); err != nil {
		return pub, err
	}
	if pub.HashInputBound != credential.IntGenISISHashInputBound {
		return pub, fmt.Errorf("IntGenISIS hash-input bound=%d want %d", pub.HashInputBound, credential.IntGenISISHashInputBound)
	}
	if opts.Phase == protocolid.PhaseShowing && len(pub.Tag) == 0 {
		return pub, fmt.Errorf("IntGenISIS showing missing public tag")
	}
	if opts.Phase == protocolid.PhaseIssuance && len(pub.Tag) != 0 {
		return pub, fmt.Errorf("IntGenISIS issuance cannot carry a showing tag")
	}
	profile, err := profileForOpts(opts)
	if err != nil {
		return pub, err
	}
	expected, err := profileTranscriptBindingForOpts(profile, opts)
	if err != nil {
		return pub, err
	}
	if pub.ProfileBinding.ProfileID != "" && !reflect.DeepEqual(pub.ProfileBinding, expected) {
		return pub, fmt.Errorf("IntGenISIS public profile binding does not match selected profile")
	}
	pub.ProfileBinding = expected
	return pub, nil
}

func profileTranscriptBindingForOpts(profile credential.Profile, opts proofConfig) (credential.ProfileTranscriptBinding, error) {
	tuning := profile.Showing
	if opts.Phase == protocolid.PhaseIssuance {
		tuning = profile.Issuance
	}
	manifestDigest, err := credential.ProfileManifestDigest(profile)
	if err != nil {
		return credential.ProfileTranscriptBinding{}, fmt.Errorf("digest profile manifest: %w", err)
	}
	public := credential.PublicParams{
		ProfileID:          profile.ID,
		PrimitiveProfileID: profile.PrimitiveProfileID,
		PRFProfile:         profile.PRFProfile,
		TranscriptMode:     tuning.TranscriptMode,
		ManifestDigest:     manifestDigest,
		RelationID:         profile.RelationID,
		LayoutID:           profile.LayoutID,
		RateLimitPolicy:    profile.RateLimitPolicy,
		Modulus:            credential.IntGenISISSharedModulusQ,
	}
	return public.TranscriptBinding()
}

func intGenISISX0LenFromPublic(pub publicInputs) (int, error) {
	if pub.X0Len > 0 {
		return pub.X0Len, nil
	}
	if len(pub.B) > 3 {
		return len(pub.B) - 3, nil
	}
	return 0, fmt.Errorf("missing IntGenISIS x0 length")
}

func intGenISISSignatureBoundFromPublic(pub publicInputs) (int64, error) {
	if pub.SignatureBound <= 0 {
		return 0, fmt.Errorf("missing IntGenISIS signature bound")
	}
	return pub.SignatureBound, nil
}

func intGenISISUseDirectSignatureRange(sigBound int64) bool {
	return sigBound > 0 && sigBound <= intGenISISMaxDirectSignatureRangeBound
}

func intGenISISDirectSignatureRangeDegree(sigBound int64) int {
	if !intGenISISUseDirectSignatureRange(sigBound) {
		return 0
	}
	return int(2*sigBound + 1)
}

func intGenISISUShortnessShapeFromOpts(opts proofConfig) (intGenISISUShortnessShape, error) {
	return intGenISISUShortnessShapeForEncoding(opts.SigShortnessEncoding)
}

func intGenISISUShortnessShapeForEncoding(encoding credential.SigShortnessEncoding) (intGenISISUShortnessShape, error) {
	closed, err := closedShiftedMixedRadixDescriptor(string(encoding))
	if err != nil {
		return intGenISISUShortnessShape{}, fmt.Errorf("unsupported IntGenISIS shortness encoding %q: %w", encoding, err)
	}
	radices := append([]uint64(nil), closed.Radices...)
	weights := make([]uint64, len(radices))
	weight := uint64(1)
	for i, radix := range radices {
		weights[i] = weight
		weight *= radix
	}
	return intGenISISUShortnessShape{EncodingID: encoding, Radices: radices, Weights: weights, GuardID: closed.Guard.GuardID}, nil
}

func intGenISISUShortnessDescriptorForBoundAndOpts(sigBound int64, opts proofConfig) (intGenISISUShortnessDescriptor, error) {
	if sigBound <= 0 {
		return intGenISISUShortnessDescriptor{}, fmt.Errorf("invalid IntGenISIS signature bound %d", sigBound)
	}
	shape, err := intGenISISUShortnessShapeFromOpts(opts)
	if err != nil {
		return intGenISISUShortnessDescriptor{}, err
	}
	if sigBound != int64(credential.IntGenISISNTRUBeta) {
		return intGenISISUShortnessDescriptor{}, fmt.Errorf("IntGenISIS signature bound=%d want exact retained bound %d", sigBound, credential.IntGenISISNTRUBeta)
	}
	digitMax := make([]int, len(shape.Radices))
	for i, radix := range shape.Radices {
		digitMax[i] = int(radix - 1)
	}
	desc := intGenISISUShortnessDescriptor{
		EncodingID: shape.EncodingID, DigitRadices: append([]uint64(nil), shape.Radices...),
		DigitWeights: append([]uint64(nil), shape.Weights...), DigitMin: 0, DigitMax: digitMax,
		GuardID: shape.GuardID,
		Offset:  sigBound, ExactBound: sigBound, Mode: intGenISISUShortnessMode,
	}
	closedSpec, err := newShiftedMixedRadixLinfSpec(credential.IntGenISISSharedModulusQ, string(shape.EncodingID), 1, uint64(sigBound))
	if err != nil {
		return intGenISISUShortnessDescriptor{}, err
	}
	desc.GuardDegree = closedSpec.Guard.Degree
	if err := validateIntGenISISUShortnessDescriptor(desc); err != nil {
		return intGenISISUShortnessDescriptor{}, err
	}
	return desc, nil
}

func validateIntGenISISUShortnessDescriptor(desc intGenISISUShortnessDescriptor) error {
	shape, err := intGenISISUShortnessShapeForEncoding(desc.EncodingID)
	if err != nil {
		return err
	}
	digitMax := make([]int, len(shape.Radices))
	for i, radix := range shape.Radices {
		digitMax[i] = int(radix - 1)
	}
	closedSpec, err := newShiftedMixedRadixLinfSpec(credential.IntGenISISSharedModulusQ, string(desc.EncodingID), 1, credential.IntGenISISNTRUBeta)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(desc.DigitRadices, shape.Radices) || !reflect.DeepEqual(desc.DigitWeights, shape.Weights) ||
		desc.DigitMin != 0 || !reflect.DeepEqual(desc.DigitMax, digitMax) || desc.GuardID != shape.GuardID ||
		desc.GuardDegree != closedSpec.Guard.Degree || desc.Offset != int64(credential.IntGenISISNTRUBeta) ||
		desc.ExactBound != int64(credential.IntGenISISNTRUBeta) || desc.Mode != intGenISISUShortnessMode {
		return fmt.Errorf("IntGenISIS shortness descriptor does not match closed encoding %q", desc.EncodingID)
	}
	return nil
}

func intGenISISUShortnessSpecForOpts(q uint64, sigBound int64, opts proofConfig) (linfSpec, error) {
	desc, err := intGenISISUShortnessDescriptorForBoundAndOpts(sigBound, opts)
	if err != nil {
		return linfSpec{}, err
	}
	if err := validateIntGenISISUShortnessDescriptor(desc); err != nil {
		return linfSpec{}, err
	}
	spec, err := newShiftedMixedRadixLinfSpec(q, string(desc.EncodingID), 1, uint64(sigBound))
	if err != nil {
		return linfSpec{}, fmt.Errorf("build IntGenISIS %q shortness spec: %w", desc.EncodingID, err)
	}
	if len(spec.Weights) != len(desc.DigitRadices) || len(spec.PDi) != len(desc.DigitRadices) {
		return linfSpec{}, fmt.Errorf("unexpected IntGenISIS shortness spec dimensions weights=%d memberships=%d", len(spec.Weights), len(spec.PDi))
	}
	if spec.EncodingID != string(desc.EncodingID) || !reflect.DeepEqual(spec.Weights, desc.DigitWeights) {
		return linfSpec{}, fmt.Errorf("unexpected IntGenISIS shortness identity or weights")
	}
	if int64(spec.ExactBound) != desc.ExactBound || spec.Offset != desc.Offset {
		return linfSpec{}, fmt.Errorf("unexpected IntGenISIS shortness interval offset=%d bound=%d", spec.Offset, spec.ExactBound)
	}
	if spec.Guard == nil || spec.Guard.GuardID != desc.GuardID || spec.Guard.Degree != desc.GuardDegree {
		return linfSpec{}, fmt.Errorf("unexpected IntGenISIS shortness guard")
	}
	return spec, nil
}

func validateIntGenISISSemanticPolys(ringQ *ring.Ring, bound int64, M, mAttr, k []*ring.Poly) error {
	if ringQ == nil {
		return fmt.Errorf("nil ring")
	}
	layout, err := intGenISISSemanticLayout(int(ringQ.N), bound)
	if err != nil {
		return err
	}
	msg := credential.SemanticMessage{
		M:     intGenISISPolyRowsToInt64(ringQ, M),
		MAttr: intGenISISPolyRowsToInt64(ringQ, mAttr),
		K:     intGenISISPolyRowsToInt64(ringQ, k),
	}
	return credential.ValidateSemanticMessage(layout, msg)
}

func validateIntGenISISBoundedPolys(ringQ *ring.Ring, bound int64, name string, rows []*ring.Poly) error {
	if ringQ == nil {
		return fmt.Errorf("nil ring")
	}
	if bound <= 0 {
		return fmt.Errorf("invalid %s bound %d", name, bound)
	}
	q := ringQ.Modulus[0]
	for i, row := range rows {
		if row == nil || len(row.Coeffs) == 0 || len(row.Coeffs[0]) != int(ringQ.N) {
			return fmt.Errorf("%s row %d has invalid width", name, i)
		}
		for j, c := range row.Coeffs[0] {
			v := centeredLift(c%q, q)
			if v < -bound || v > bound {
				return fmt.Errorf("%s[%d][%d]=%d outside [-%d,%d]", name, i, j, v, bound, bound)
			}
		}
	}
	return nil
}

func validateIntGenISISLiveBoundPolys(ringQ *ring.Ring, bound int64, name string, rows []*ring.Poly) error {
	if bound != credential.IntGenISISLiveBound {
		return fmt.Errorf("IntGenISIS live bound=%d want %d", bound, credential.IntGenISISLiveBound)
	}
	return validateIntGenISISBoundedPolys(ringQ, bound, name, rows)
}

func intGenISISPolyRowsToInt64(ringQ *ring.Ring, rows []*ring.Poly) [][]int64 {
	out := make([][]int64, len(rows))
	if ringQ == nil {
		return out
	}
	q := ringQ.Modulus[0]
	for i, row := range rows {
		out[i] = make([]int64, int(ringQ.N))
		if row == nil || len(row.Coeffs) == 0 {
			continue
		}
		for j := 0; j < int(ringQ.N) && j < len(row.Coeffs[0]); j++ {
			out[i][j] = centeredLift(row.Coeffs[0][j]%q, q)
		}
	}
	return out
}

func extractIntGenISISPRFKeyElemsFromSemanticM(ringQ *ring.Ring, bound int64, M []*ring.Poly) ([]prf.Elem, error) {
	layout, err := intGenISISSemanticLayout(int(ringQ.N), bound)
	if err != nil {
		return nil, err
	}
	key, err := credential.PRFKeyFromSemanticMessage(layout, intGenISISPolyRowsToInt64(ringQ, M))
	if err != nil {
		return nil, err
	}
	out := make([]prf.Elem, len(key))
	for i, v := range key {
		out[i] = prf.Elem(liftToField(ringQ.Modulus[0], v))
	}
	return out, nil
}

// intGenISISPRFCarrierSourceSlots derives the 48 base-9 PRF digits from the
// trusted semantic key-trit layout. Each logical digit must be represented by
// two ternary coefficients occupying the low/high source lanes of one retained
// width-two M carrier at the same column. The returned slots select the raw
// carrier codes in [0,8]; callers must not decode the trits or add an offset.
func intGenISISPRFCarrierSourceSlots(
	semantic credential.SemanticMessageLayout,
	mCarrierStart, mCarrierCount, ncols, ringDegree int,
) ([]coeffSlot, error) {
	if mCarrierStart < 0 || mCarrierCount <= 0 {
		return nil, fmt.Errorf("invalid M carrier range start=%d count=%d", mCarrierStart, mCarrierCount)
	}
	if ncols != prfInputTracePackWidth || ringDegree != 1024 || ringDegree%ncols != 0 {
		return nil, fmt.Errorf("retained PRF carrier geometry requires N=1024 and ncols=%d (got N=%d ncols=%d)", prfInputTracePackWidth, ringDegree, ncols)
	}
	if semantic.RingDegree != ringDegree || semantic.MessageRows != 1 || len(semantic.Attribute) != credential.IntGenISISPayloadLen ||
		semantic.Bound != credential.IntGenISISLiveBound || semantic.MSEDomain != credential.IntGenISISDomainTernary ||
		semantic.KeyDomain != credential.IntGenISISDomainTernary || semantic.KeyModel != credential.IntGenISISKeyModelAllTernaryCarrierAligned {
		return nil, fmt.Errorf("semantic PRF carrier layout is not the retained all-ternary N=%d layout", ringDegree)
	}
	if semantic.PackedKeyLen != credential.IntGenISISPRFPoseidonKeyLen ||
		semantic.KeyTritsPerLane != credential.IntGenISISPRFTritsPerPoseidonLane || semantic.KeyTritBase != credential.IntGenISISPRFTritBase ||
		semantic.CarrierDigitLen != credential.IntGenISISPRFCarrierDigitLen || semantic.CarrierDigitsPerLane != credential.IntGenISISPRFCarrierDigitsPerLane ||
		semantic.CarrierBase != credential.IntGenISISPRFCarrierBase {
		return nil, fmt.Errorf("semantic PRF trit/carrier parameters do not match the retained layout")
	}
	if len(semantic.Key) != credential.IntGenISISPRFKeyTritLen ||
		credential.IntGenISISPRFKeyTritLen != 2*credential.IntGenISISPRFCarrierDigitLen ||
		credential.IntGenISISPRFCarrierDigitLen != credential.IntGenISISPRFPoseidonKeyLen*credential.IntGenISISPRFCarrierDigitsPerLane {
		return nil, fmt.Errorf("semantic PRF trit/carrier shape=%d/%d is inconsistent with key width=%d digits/lane=%d",
			len(semantic.Key), credential.IntGenISISPRFCarrierDigitLen,
			credential.IntGenISISPRFPoseidonKeyLen, credential.IntGenISISPRFCarrierDigitsPerLane)
	}
	wantCarriers := (ringDegree / ncols) / 2
	if mCarrierCount != wantCarriers {
		return nil, fmt.Errorf("message carrier count=%d want %d", mCarrierCount, wantCarriers)
	}

	slots := make([]coeffSlot, credential.IntGenISISPRFCarrierDigitLen)
	seen := make(map[coeffSlot]struct{}, len(slots))
	for digit := range slots {
		lo := semantic.Key[2*digit]
		hi := semantic.Key[2*digit+1]
		if lo.Poly != 0 || hi.Poly != 0 {
			return nil, fmt.Errorf("PRF carrier digit %d uses noncanonical message rows lo=%+v hi=%+v", digit, lo, hi)
		}
		if lo.Coeff < 0 || lo.Coeff >= ringDegree || hi.Coeff < 0 || hi.Coeff >= ringDegree {
			return nil, fmt.Errorf("PRF carrier digit %d coefficient pair=%d/%d outside N=%d", digit, lo.Coeff, hi.Coeff, ringDegree)
		}
		loBlock, hiBlock := lo.Coeff/ncols, hi.Coeff/ncols
		loColumn, hiColumn := lo.Coeff%ncols, hi.Coeff%ncols
		if loBlock%2 != 0 || hiBlock != loBlock+1 || loColumn != hiColumn {
			return nil, fmt.Errorf("PRF carrier digit %d trits do not form one low/high carrier pair: lo=%+v hi=%+v", digit, lo, hi)
		}
		carrierOffset := loBlock / 2
		if carrierOffset < 0 || carrierOffset >= mCarrierCount {
			return nil, fmt.Errorf("PRF carrier digit %d offset=%d outside carrier count=%d", digit, carrierOffset, mCarrierCount)
		}
		slot := coeffSlot{Row: mCarrierStart + carrierOffset, Coeff: loColumn}

		// The retained carrier-aligned map occupies all columns of carrier 14,
		// followed by columns 0..15 of carrier 15. Enforce this exact ordering
		// in addition to deriving it from the semantic slot pairs.
		wantOffset, wantColumn := mCarrierCount-2, digit
		if digit >= ncols {
			wantOffset = mCarrierCount - 1
			wantColumn = digit - ncols
		}
		if carrierOffset != wantOffset || loColumn != wantColumn {
			return nil, fmt.Errorf("PRF carrier digit %d maps to carrier/column=%d/%d want %d/%d", digit, carrierOffset, loColumn, wantOffset, wantColumn)
		}
		if _, duplicate := seen[slot]; duplicate {
			return nil, fmt.Errorf("duplicate PRF carrier source slot %+v", slot)
		}
		seen[slot] = struct{}{}
		slots[digit] = slot
	}
	return slots, nil
}

func intGenISISHatRowMaterialsFromCoeffViews(ringQ *ring.Ring, omega []uint64, coeffRows []intGenISISRowMaterial, rowsPerPoly int, interp *omegaInterpolationPlan, makeRowFromHead func([]uint64) *ring.Poly, name string, requestedWorkers ...int) ([]intGenISISRowMaterial, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega for %s hats", name)
	}
	if rowsPerPoly <= 0 {
		return nil, fmt.Errorf("invalid rows-per-poly=%d for %s hats", rowsPerPoly, name)
	}
	if len(coeffRows) == 0 || len(coeffRows)%rowsPerPoly != 0 {
		return nil, fmt.Errorf("%s coefficient view rows=%d not divisible by rows-per-poly=%d", name, len(coeffRows), rowsPerPoly)
	}
	if makeRowFromHead == nil {
		if interp == nil {
			var err error
			interp, err = newOmegaInterpolationPlan(omega, ringQ.Modulus[0])
			if err != nil {
				return nil, err
			}
		}
		makeRowFromHead = func(head []uint64) *ring.Poly {
			return interp.coeffPolyFromHead(ringQ, head)
		}
	}
	out := make([]intGenISISRowMaterial, 0, len(coeffRows))
	components := len(coeffRows) / rowsPerPoly
	for comp := 0; comp < components; comp++ {
		start := comp * rowsPerPoly
		sourceHeads := make([][]uint64, rowsPerPoly)
		for i := 0; i < rowsPerPoly; i++ {
			row := coeffRows[start+i]
			if len(row.Head) == len(omega) {
				sourceHeads[i] = row.Head
				continue
			}
			if row.Poly == nil {
				return nil, fmt.Errorf("%s[%d] source row %d missing material", name, comp, i)
			}
			head, herr := rowHeadOnOmega(ringQ, omega, row.Poly, len(omega))
			if herr != nil {
				return nil, fmt.Errorf("source head %s[%d][%d]: %w", name, comp, i, herr)
			}
			sourceHeads[i] = head
		}
		heads, err := buildReplayHeadsFromSourceHeads(ringQ, sourceHeads, omega, rowsPerPoly, fmt.Sprintf("%s[%d]", name, comp), requestedWorkers...)
		if err != nil {
			return nil, err
		}
		for block := 0; block < rowsPerPoly; block++ {
			head := heads[block]
			out = append(out, intGenISISRowMaterial{Poly: makeRowFromHead(head), Head: head})
		}
	}
	return out, nil
}

func intGenISISMembershipDegree(bound int64) int {
	if bound <= 0 {
		bound = intGenISISDefaultBound
	}
	return int(2*bound + 1)
}

func rejectIntGenISISMSECompressionForBound(bound int64, level int) error {
	if level <= 0 {
		return nil
	}
	if bound != intGenISISTernaryBound {
		return fmt.Errorf("IntGenISIS M/s/e compression level %d requires ternary bound 1; B=%d bounded-range compression is disabled", level, bound)
	}
	return nil
}

package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type intGenISISShowingReplayConfig struct {
	Ring            *ring.Ring
	Layout          intGenISISShowingRowLayout
	Omega           []uint64
	DomainPoints    []uint64
	ACoeff          [][][][]uint64
	AAtOmega        [][][]uint64
	BCoeff          [][][]uint64
	BAtOmega        [][][]uint64
	CMCoeff         [][][][]uint64
	CMAtOmega       [][]uint64
	ASCoeff         [][][][]uint64
	ASAtOmega       [][][]uint64
	BoundRows       []int
	BoundPolys      [][]uint64
	Shortness       linfSpec
	BridgeBasis     *transformBridgeBasisCache
	YLinear         *intGenISISYLinearMapCache
	MSECompression  intGenISISMSECompressionSpec
	HashCompression intGenISISMSECompressionSpec
	PRFInputTrace   *prfInputTraceRelation
}

type intGenISISShowingPublicMaps struct {
	aCoeff, cmCoeff, asCoeff [][][][]uint64
	aAtOmega, bAtOmega       [][][]uint64
	bCoeff                   [][][]uint64
	cmAtOmega                [][]uint64
	asAtOmega                [][][]uint64
}

type intGenISISShowingBoundPlan struct {
	rows            []int
	polynomials     [][]uint64
	shortness       linfSpec
	mseCompression  intGenISISMSECompressionSpec
	hashCompression intGenISISMSECompressionSpec
}

func validateIntGenISISShowingReplayInputs(
	ringQ *ring.Ring,
	pub publicInputs,
	layout rowLayout,
	omegaWitness, domainPoints []uint64,
) (*intGenISISShowingRowLayout, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if !pub.IntGenISIS {
		return nil, fmt.Errorf("IntGenISIS showing replay requires IntGenISIS public inputs")
	}
	if pub.HashInputBound != credential.IntGenISISHashInputBound {
		return nil, fmt.Errorf("hash_input_bound=%d want %d", pub.HashInputBound, credential.IntGenISISHashInputBound)
	}
	if len(pub.Com) > 0 {
		return nil, fmt.Errorf("IntGenISIS showing public inputs must not include an issuance commitment")
	}
	l := layout.IntGenISISShowing
	if l == nil {
		return nil, fmt.Errorf("missing IntGenISIS showing layout")
	}
	if l.LayoutKind != intGenISISShowingLayout {
		return nil, fmt.Errorf("unsupported IntGenISIS showing layout %q", l.LayoutKind)
	}
	if l.ReplayProjection != intGenISISReplayProjection {
		return nil, fmt.Errorf("IntGenISIS showing replay requires projection %q, got %q", intGenISISReplayProjection, l.ReplayProjection)
	}
	if !l.HashSourceCarrier {
		return nil, fmt.Errorf("IntGenISIS showing replay requires retained hash source carriers")
	}
	if err := validateIntGenISISShowingPackedLayout(l, layout.SigCount); err != nil {
		return nil, err
	}
	if len(pub.A) != 1 || len(pub.A[0]) != l.UCount {
		return nil, fmt.Errorf("a dimensions=%dx? want 1x%d", len(pub.A), l.UCount)
	}
	if len(pub.B) != 3+l.X0Count {
		return nil, fmt.Errorf("b length=%d want %d", len(pub.B), 3+l.X0Count)
	}
	if len(pub.CM) != l.ECount || len(pub.CM) == 0 || len(pub.CM[0]) != l.MCount {
		return nil, fmt.Errorf("c_m dimensions mismatch")
	}
	if len(pub.AS) != l.ECount || len(pub.AS) == 0 || len(pub.AS[0]) != l.SCount {
		return nil, fmt.Errorf("a_s dimensions mismatch")
	}
	if len(omegaWitness) == 0 || len(domainPoints) == 0 {
		return nil, fmt.Errorf("missing replay domains")
	}
	return l, nil
}

func prepareIntGenISISShowingPublicMaps(
	ringQ *ring.Ring,
	pub publicInputs,
	l *intGenISISShowingRowLayout,
	omegaWitness []uint64,
) (intGenISISShowingPublicMaps, error) {
	toThetaBlocks := func(polynomial *ring.Poly, name string) ([][]uint64, error) {
		if polynomial == nil {
			return nil, fmt.Errorf("nil %s", name)
		}
		out := make([][]uint64, l.ViewRowsPerPoly)
		for block := 0; block < l.ViewRowsPerPoly; block++ {
			coeff, err := intGenISISThetaBlockCoeff(ringQ, polynomial, omegaWitness, block, l.ViewRowsPerPoly, name)
			if err != nil {
				return nil, err
			}
			out[block] = coeff
		}
		return out, nil
	}
	aCoeff := make([][][][]uint64, len(pub.A))
	aAtOmega := make([][][]uint64, l.UCount)
	for i := range pub.A {
		aCoeff[i] = make([][][]uint64, len(pub.A[i]))
		for j := range pub.A[i] {
			coeff, err := toThetaBlocks(pub.A[i][j], fmt.Sprintf("A[%d][%d]", i, j))
			if err != nil {
				return intGenISISShowingPublicMaps{}, err
			}
			aCoeff[i][j] = coeff
			if i == 0 {
				aAtOmega[j] = make([][]uint64, l.ViewRowsPerPoly)
				for block := 0; block < l.ViewRowsPerPoly; block++ {
					aAtOmega[j][block] = evalCoeffOnOmega(coeff[block], omegaWitness, ringQ.Modulus[0])
				}
			}
		}
	}
	bCoeff := make([][][]uint64, len(pub.B))
	bAtOmega := make([][][]uint64, len(pub.B))
	for i := range pub.B {
		coeff, err := toThetaBlocks(pub.B[i], fmt.Sprintf("B[%d]", i))
		if err != nil {
			return intGenISISShowingPublicMaps{}, err
		}
		bCoeff[i] = coeff
		bAtOmega[i] = make([][]uint64, l.ViewRowsPerPoly)
		for block := 0; block < l.ViewRowsPerPoly; block++ {
			bAtOmega[i][block] = evalCoeffOnOmega(coeff[block], omegaWitness, ringQ.Modulus[0])
		}
	}
	cmCoeff := make([][][][]uint64, len(pub.CM))
	cmAtOmega := make([][]uint64, l.ViewRowsPerPoly)
	for i := range pub.CM {
		cmCoeff[i] = make([][][]uint64, len(pub.CM[i]))
		for j := range pub.CM[i] {
			coeff, err := toThetaBlocks(pub.CM[i][j], fmt.Sprintf("C_M[%d][%d]", i, j))
			if err != nil {
				return intGenISISShowingPublicMaps{}, err
			}
			cmCoeff[i][j] = coeff
			if i == 0 && j == 0 {
				for block := 0; block < l.ViewRowsPerPoly; block++ {
					cmAtOmega[block] = evalCoeffOnOmega(coeff[block], omegaWitness, ringQ.Modulus[0])
				}
			}
		}
	}
	asCoeff := make([][][][]uint64, len(pub.AS))
	asAtOmega := make([][][]uint64, l.SCount)
	for i := range pub.AS {
		asCoeff[i] = make([][][]uint64, len(pub.AS[i]))
		for j := range pub.AS[i] {
			coeff, err := toThetaBlocks(pub.AS[i][j], fmt.Sprintf("A_s[%d][%d]", i, j))
			if err != nil {
				return intGenISISShowingPublicMaps{}, err
			}
			asCoeff[i][j] = coeff
			if i == 0 {
				asAtOmega[j] = make([][]uint64, l.ViewRowsPerPoly)
				for block := 0; block < l.ViewRowsPerPoly; block++ {
					asAtOmega[j][block] = evalCoeffOnOmega(coeff[block], omegaWitness, ringQ.Modulus[0])
				}
			}
		}
	}
	return intGenISISShowingPublicMaps{
		aCoeff: aCoeff, aAtOmega: aAtOmega,
		bCoeff: bCoeff, bAtOmega: bAtOmega,
		cmCoeff: cmCoeff, cmAtOmega: cmAtOmega,
		asCoeff: asCoeff, asAtOmega: asAtOmega,
	}, nil
}

func prepareIntGenISISShowingBoundPlan(
	ringQ *ring.Ring,
	pub publicInputs,
	l *intGenISISShowingRowLayout,
) (intGenISISShowingBoundPlan, error) {
	sigBound, err := intGenISISSignatureBoundFromPublic(pub)
	if err != nil {
		return intGenISISShowingBoundPlan{}, err
	}
	shortSpec, err := intGenISISUShortnessLayoutSpec(ringQ, l, sigBound)
	if err != nil {
		return intGenISISShowingBoundPlan{}, err
	}
	var boundRows []int
	var boundPolys [][]uint64
	compressionSpec := intGenISISMSECompressionSpec{}
	if l.MSECompressionLevel > 0 {
		compressionSpec, err = newIntGenISISMSECompressionSpecForBound(ringQ.Modulus[0], l.MSECompressionLevel, pub.BoundB)
		if err != nil {
			return intGenISISShowingBoundPlan{}, err
		}
	}
	hashCompressionSpec, err := newIntGenISISMSECompressionSpecForBound(ringQ.Modulus[0], 1, pub.HashInputBound)
	if err != nil {
		return intGenISISShowingBoundPlan{}, err
	}
	if intGenISISUseDirectSignatureRange(sigBound) {
		if intGenISISProjectionUsesDigitOnlyU(l) {
			return intGenISISShowingBoundPlan{}, fmt.Errorf("IntGenISIS digit-only U does not support direct signature range constraints")
		}
		shortRows := intGenISISViewRowIndices(l.UViewStart, l.UCount*l.ViewRowsPerPoly)
		boundRows = append(boundRows, shortRows...)
		directMembership, err := newRangeMembershipSpec(ringQ.Modulus[0], int(sigBound))
		if err != nil {
			return intGenISISShowingBoundPlan{}, err
		}
		shortSpec := directMembership.Coeffs
		for range shortRows {
			boundPolys = append(boundPolys, shortSpec)
		}
	}
	if l.MSECompressionLevel > 0 {
		carrierRows := make([]int, 0, l.MCarrierCount+l.SCarrierCount+l.ECarrierCount)
		carrierRows = append(carrierRows, intGenISISViewRowIndices(l.MCarrierStart, l.MCarrierCount)...)
		carrierRows = append(carrierRows, intGenISISViewRowIndices(l.SCarrierStart, l.SCarrierCount)...)
		carrierRows = append(carrierRows, intGenISISViewRowIndices(l.ECarrierStart, l.ECarrierCount)...)
		boundRows = append(boundRows, carrierRows...)
		for range carrierRows {
			boundPolys = append(boundPolys, compressionSpec.MembershipPoly)
		}
	} else {
		ternaryRows := make([]int, 0, (l.MCount+l.SCount+l.ECount)*l.ViewRowsPerPoly)
		ternaryRows = append(ternaryRows, intGenISISViewRowIndices(l.MViewStart, l.MCount*l.ViewRowsPerPoly)...)
		ternaryRows = append(ternaryRows, intGenISISViewRowIndices(l.SViewStart, l.SCount*l.ViewRowsPerPoly)...)
		ternaryRows = append(ternaryRows, intGenISISViewRowIndices(l.EViewStart, l.ECount*l.ViewRowsPerPoly)...)
		boundRows = append(boundRows, ternaryRows...)
		messageMembership, err := newRangeMembershipSpec(ringQ.Modulus[0], int(pub.BoundB))
		if err != nil {
			return intGenISISShowingBoundPlan{}, err
		}
		msgSpec := messageMembership.Coeffs
		for range ternaryRows {
			boundPolys = append(boundPolys, msgSpec)
		}
	}
	hashRows := make([]int, 0, (l.MuSigCount+l.X0Count+l.X1Count)*l.ViewRowsPerPoly)
	hashRows = append(hashRows, intGenISISViewRowIndices(l.MuSigCarrierStart, l.MuSigCarrierCount)...)
	hashRows = append(hashRows, intGenISISViewRowIndices(l.X0CarrierStart, l.X0CarrierCount)...)
	hashRows = append(hashRows, intGenISISViewRowIndices(l.X1CarrierStart, l.X1CarrierCount)...)
	boundRows = append(boundRows, hashRows...)
	for range hashRows {
		boundPolys = append(boundPolys, hashCompressionSpec.MembershipPoly)
	}
	return intGenISISShowingBoundPlan{
		rows: boundRows, polynomials: boundPolys, shortness: shortSpec,
		mseCompression: compressionSpec, hashCompression: hashCompressionSpec,
	}, nil
}

func newIntGenISISShowingReplayConfig(ringQ *ring.Ring, pub publicInputs, layout rowLayout, omegaWitness, domainPoints []uint64, requestedWorkers ...int) (*intGenISISShowingReplayConfig, error) {
	l, err := validateIntGenISISShowingReplayInputs(ringQ, pub, layout, omegaWitness, domainPoints)
	if err != nil {
		return nil, err
	}
	publicMaps, err := prepareIntGenISISShowingPublicMaps(ringQ, pub, l, omegaWitness)
	if err != nil {
		return nil, err
	}
	boundPlan, err := prepareIntGenISISShowingBoundPlan(ringQ, pub, l)
	if err != nil {
		return nil, err
	}
	bridgeBasis, err := newTransformBridgeBasisCache(ringQ, omegaWitness, l.ViewRowsPerPoly*len(omegaWitness), l.ViewRowsPerPoly)
	if err != nil {
		return nil, fmt.Errorf("IntGenISIS coeff-to-hat bridge basis: %w", err)
	}
	yLinear, err := newIntGenISISYLinearMapCache(ringQ, pub, l, omegaWitness, requestedWorkers...)
	if err != nil {
		return nil, err
	}
	prfInputTraceRelation, err := newPRFInputTraceRelationForShowing(ringQ, pub, l, omegaWitness, nil, layout.SigCount)
	if err != nil {
		return nil, err
	}
	return &intGenISISShowingReplayConfig{
		Ring:            ringQ,
		Layout:          *l,
		Omega:           append([]uint64(nil), omegaWitness...),
		DomainPoints:    append([]uint64(nil), domainPoints...),
		ACoeff:          publicMaps.aCoeff,
		AAtOmega:        publicMaps.aAtOmega,
		BCoeff:          publicMaps.bCoeff,
		BAtOmega:        publicMaps.bAtOmega,
		CMCoeff:         publicMaps.cmCoeff,
		CMAtOmega:       publicMaps.cmAtOmega,
		ASCoeff:         publicMaps.asCoeff,
		ASAtOmega:       publicMaps.asAtOmega,
		BoundRows:       boundPlan.rows,
		BoundPolys:      boundPlan.polynomials,
		Shortness:       boundPlan.shortness,
		BridgeBasis:     bridgeBasis,
		YLinear:         yLinear,
		MSECompression:  boundPlan.mseCompression,
		HashCompression: boundPlan.hashCompression,
		PRFInputTrace:   prfInputTraceRelation,
	}, nil
}

// semanticConstraintShape derives the exact constraint-family sizes from the
// immutable relation plan. Its additions mirror relation construction:
// view consistency, bound rows, and shortness for Fpar; then optional Y projection,
// PRF input-trace constraints, projected-signature constraints, and
// coefficient-to-hat bridges for Fagg. Keeping this structural prevents
// metadata construction from executing the relation on a dummy row.
func (cfg *intGenISISShowingReplayConfig) semanticConstraintShape() (fpar, fagg int, err error) {
	if cfg == nil || cfg.Ring == nil {
		return 0, 0, fmt.Errorf("nil IntGenISIS showing replay config")
	}
	l := &cfg.Layout
	if l.ViewRowsPerPoly <= 0 || cfg.Shortness.L < 0 || l.UShortnessGroupCount < 0 {
		return 0, 0, fmt.Errorf("invalid IntGenISIS showing replay shape")
	}
	fpar = 0
	if intGenISISProjectionUsesProjectedUYHat(l) {
		fpar += l.ViewRowsPerPoly
	} else {
		fpar += 2 * l.ViewRowsPerPoly
	}
	fpar += len(cfg.BoundRows)
	shortnessPerGroup := intGenISISShortnessConstraintsPerGroup(cfg.Shortness, intGenISISProjectionUsesDigitOnlyU(l))
	fpar += l.UShortnessGroupCount * shortnessPerGroup

	fagg = 0
	if !intGenISISProjectionDerivesYView(l) {
		if cfg.YLinear == nil {
			return 0, 0, fmt.Errorf("missing IntGenISIS Y-linear replay shape")
		}
		fagg += l.ViewRowsPerPoly * len(cfg.YLinear.Lagrange)
	}
	if cfg.PRFInputTrace != nil {
		fagg += len(cfg.PRFInputTrace.BooleanBitSlots) + len(cfg.PRFInputTrace.Constraints)
	}
	if intGenISISProjectionUsesProjectedUYHat(l) {
		if cfg.BridgeBasis == nil {
			return 0, 0, fmt.Errorf("missing IntGenISIS projected-signature replay shape")
		}
		fagg += l.ViewRowsPerPoly * len(cfg.BridgeBasis.LagrangeBasis)
	}
	if cfg.BridgeBasis == nil {
		return 0, 0, fmt.Errorf("missing IntGenISIS bridge replay shape")
	}
	for _, bridge := range cfg.bridgeSpecs() {
		if bridge.components < 0 {
			return 0, 0, fmt.Errorf("invalid IntGenISIS bridge component count")
		}
		fagg += bridge.components * l.ViewRowsPerPoly * len(cfg.BridgeBasis.LagrangeBasis)
	}
	return fpar, fagg, nil
}

func intGenISISShortnessConstraintsPerGroup(spec linfSpec, digitOnly bool) int {
	count := spec.L
	if spec.Guard != nil {
		count++
	}
	if !digitOnly {
		count++
	}
	return count
}

type intGenISISShowingBridgeSpec struct {
	name       string
	source     int
	components int
	hat        int
	compressed bool
}

func (cfg *intGenISISShowingReplayConfig) bridgeSpecs() []intGenISISShowingBridgeSpec {
	l := cfg.Layout
	out := make([]intGenISISShowingBridgeSpec, 0, 5)
	if !intGenISISProjectionUsesProjectedUYHat(&l) {
		out = append(out,
			intGenISISShowingBridgeSpec{"u", l.UViewStart, l.UCount, l.UHatStart, false},
			intGenISISShowingBridgeSpec{"Y", l.YViewStart, 1, l.YHatStart, false},
		)
	}
	linearHatBridges := []intGenISISShowingBridgeSpec{
		{"x1", func() int {
			if l.HashSourceCarrier {
				return l.X1CarrierStart
			}
			return l.X1ViewStart
		}(), l.X1Count, l.X1HatStart, l.HashSourceCarrier},
	}
	return append(out, linearHatBridges...)
}

func (cfg *intGenISISShowingReplayConfig) evalProjectedTransformLaneF(x uint64, getRow func(int) (uint64, error), sourceStart, comp, block, lane int) (uint64, error) {
	if cfg == nil || cfg.BridgeBasis == nil {
		return 0, fmt.Errorf("missing IntGenISIS projected transform basis")
	}
	q := cfg.Ring.Modulus[0]
	l := cfg.Layout
	ncols := len(cfg.BridgeBasis.LagrangeBasis)
	t := block*ncols + lane
	if t < 0 || t >= len(cfg.BridgeBasis.TransformH) || t >= len(cfg.BridgeBasis.BlockFactors) {
		return 0, fmt.Errorf("projected transform lane t=%d out of range", t)
	}
	left := uint64(0)
	for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
		source, err := getRow(sourceStart + comp*l.ViewRowsPerPoly + srcBlock)
		if err != nil {
			return 0, err
		}
		h := evalPoly(cfg.BridgeBasis.TransformH[t], x, q) % q
		scale := cfg.BridgeBasis.BlockFactors[t][srcBlock] % q
		left = modAdd(left, modMul(scale, modMul(h, source, q), q), q)
	}
	return left, nil
}

func (cfg *intGenISISShowingReplayConfig) evalProjectedUDigitTransformLaneF(x uint64, getRow func(int) (uint64, error), comp, block, lane int) (uint64, error) {
	if cfg == nil || cfg.BridgeBasis == nil {
		return 0, fmt.Errorf("missing IntGenISIS projected U digit transform basis")
	}
	q := cfg.Ring.Modulus[0]
	l := cfg.Layout
	ncols := len(cfg.BridgeBasis.LagrangeBasis)
	t := block*ncols + lane
	if t < 0 || t >= len(cfg.BridgeBasis.TransformH) || t >= len(cfg.BridgeBasis.BlockFactors) {
		return 0, fmt.Errorf("projected U digit transform lane t=%d out of range", t)
	}
	h := evalPoly(cfg.BridgeBasis.TransformH[t], x, q) % q
	left := uint64(0)
	for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
		group := comp*l.ViewRowsPerPoly + srcBlock
		source, err := initializeShiftedLinfReconstructionF(q, cfg.Shortness)
		if err != nil {
			return 0, err
		}
		for digit := 0; digit < l.UShortnessRowsPerGroup; digit++ {
			row, err := getRow(l.UShortnessStart + group*l.UShortnessRowsPerGroup + digit)
			if err != nil {
				return 0, err
			}
			source = modAdd(source, modMul(cfg.Shortness.Weights[digit]%q, row, q), q)
		}
		scale := cfg.BridgeBasis.BlockFactors[t][srcBlock] % q
		left = modAdd(left, modMul(scale, modMul(h, source, q), q), q)
	}
	return left, nil
}

// evalProjectedHashCarrierTransformLaneF evaluates the public-linear NTT
// image of one decoded strict hash-source component.  It is used only by
// the mu/x0 aggregate-fusion mode: x1 continues through its materialized hat
// because it is multiplied by the witness-dependent Z hat.
func (cfg *intGenISISShowingReplayConfig) evalProjectedHashCarrierTransformLaneF(x uint64, getRow func(int) (uint64, error), sourceStart, comp, block, lane int) (uint64, error) {
	if cfg == nil || cfg.BridgeBasis == nil {
		return 0, fmt.Errorf("missing IntGenISIS projected hash-source transform basis")
	}
	l := cfg.Layout
	if !l.HashSourceCarrier || l.HashCarrierPackWidth <= 1 || len(cfg.HashCompression.DecodePolys) < l.HashCarrierPackWidth {
		return 0, fmt.Errorf("missing strict hash carrier decoder")
	}
	q := cfg.Ring.Modulus[0]
	ncols := len(cfg.BridgeBasis.LagrangeBasis)
	t := block*ncols + lane
	if t < 0 || t >= len(cfg.BridgeBasis.TransformH) || t >= len(cfg.BridgeBasis.BlockFactors) {
		return 0, fmt.Errorf("projected hash-source transform lane t=%d out of range", t)
	}
	h := evalPoly(cfg.BridgeBasis.TransformH[t], x, q) % q
	left := uint64(0)
	for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
		local := comp*l.ViewRowsPerPoly + srcBlock
		carrier, err := getRow(sourceStart + local/l.HashCarrierPackWidth)
		if err != nil {
			return 0, err
		}
		decodeLane := local % l.HashCarrierPackWidth
		source := evalPoly(cfg.HashCompression.DecodePolys[decodeLane], carrier, q) % q
		scale := cfg.BridgeBasis.BlockFactors[t][srcBlock] % q
		left = modAdd(left, modMul(scale, modMul(h, source, q), q), q)
	}
	return left, nil
}

func (cfg *intGenISISShowingReplayConfig) evalYLinearSourceF(term intGenISISYLinearTermCache, comp, srcBlock int, getRow func(int) (uint64, error)) (uint64, error) {
	if cfg == nil || cfg.Ring == nil {
		return 0, fmt.Errorf("nil IntGenISIS showing replay config")
	}
	q := cfg.Ring.Modulus[0]
	l := cfg.Layout
	if term.Compressed {
		pack := l.MSECompressionPackWidth
		local := comp*l.ViewRowsPerPoly + srcBlock
		carrier, err := getRow(term.Source + local/pack)
		if err != nil {
			return 0, err
		}
		lane := local % pack
		if lane < 0 || lane >= len(cfg.MSECompression.DecodePolys) {
			return 0, fmt.Errorf("compressed %s decode lane=%d outside lanes=%d", term.Name, lane, len(cfg.MSECompression.DecodePolys))
		}
		return evalPoly(cfg.MSECompression.DecodePolys[lane], carrier, q) % q, nil
	}
	return getRow(term.Source + comp*l.ViewRowsPerPoly + srcBlock)
}

func (cfg *intGenISISShowingReplayConfig) evalProjectedSourceTransformLaneF(x uint64, getRow func(int) (uint64, error), term intGenISISYLinearTermCache, comp, block, lane int) (uint64, error) {
	if cfg == nil || cfg.BridgeBasis == nil {
		return 0, fmt.Errorf("missing IntGenISIS projected source transform basis")
	}
	q := cfg.Ring.Modulus[0]
	l := cfg.Layout
	ncols := len(cfg.BridgeBasis.LagrangeBasis)
	t := block*ncols + lane
	if t < 0 || t >= len(cfg.BridgeBasis.TransformH) || t >= len(cfg.BridgeBasis.BlockFactors) {
		return 0, fmt.Errorf("projected source transform lane t=%d out of range", t)
	}
	h := evalPoly(cfg.BridgeBasis.TransformH[t], x, q) % q
	left := uint64(0)
	for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
		source, err := cfg.evalYLinearSourceF(term, comp, srcBlock, getRow)
		if err != nil {
			return 0, err
		}
		scale := cfg.BridgeBasis.BlockFactors[t][srcBlock] % q
		left = modAdd(left, modMul(scale, modMul(h, source, q), q), q)
	}
	return left, nil
}

func (cfg *intGenISISShowingReplayConfig) evalProjectedYHatLaneF(x uint64, getRow func(int) (uint64, error), block, lane int) (uint64, error) {
	if cfg == nil || cfg.YLinear == nil || len(cfg.YLinear.Terms) != 3 {
		return 0, fmt.Errorf("missing IntGenISIS projected Y replay cache")
	}
	q := cfg.Ring.Modulus[0]
	l := cfg.Layout
	mLane, err := cfg.evalProjectedSourceTransformLaneF(x, getRow, cfg.YLinear.Terms[0], 0, block, lane)
	if err != nil {
		return 0, err
	}
	cmVal := evalPoly(cfg.CMCoeff[0][0][block], cfg.Omega[lane]%q, q) % q
	left := modMul(cmVal, mLane, q)
	for i := 0; i < l.SCount; i++ {
		sLane, err := cfg.evalProjectedSourceTransformLaneF(x, getRow, cfg.YLinear.Terms[1], i, block, lane)
		if err != nil {
			return 0, err
		}
		asVal := evalPoly(cfg.ASCoeff[0][i][block], cfg.Omega[lane]%q, q) % q
		left = modAdd(left, modMul(asVal, sLane, q), q)
	}
	eLane, err := cfg.evalProjectedSourceTransformLaneF(x, getRow, cfg.YLinear.Terms[2], 0, block, lane)
	if err != nil {
		return 0, err
	}
	return modAdd(left, eLane, q), nil
}

func (cfg *intGenISISShowingReplayConfig) evalX1HatF(getRow func(int) (uint64, error), block int) (uint64, error) {
	if cfg == nil {
		return 0, fmt.Errorf("nil IntGenISIS showing replay config")
	}
	row, err := intGenISISX1HatRow(&cfg.Layout, block)
	if err != nil {
		return 0, err
	}
	return getRow(row)
}

func (cfg *intGenISISShowingReplayConfig) evalProjectedSignatureF(x uint64, getRow func(int) (uint64, error)) ([]uint64, error) {
	if cfg == nil || cfg.BridgeBasis == nil {
		return nil, fmt.Errorf("missing IntGenISIS projected signature metadata")
	}
	q := cfg.Ring.Modulus[0]
	l := cfg.Layout
	ncols := len(cfg.BridgeBasis.LagrangeBasis)
	evalTheta := func(coeff []uint64) uint64 {
		if len(coeff) == 0 {
			return 0
		}
		return evalPoly(coeff, x, q) % q
	}
	out := make([]uint64, 0, l.ViewRowsPerPoly*ncols)
	for block := 0; block < l.ViewRowsPerPoly; block++ {
		z, err := getRow(l.ZHatStart + block)
		if err != nil {
			return nil, err
		}
		rhs := evalTheta(cfg.BCoeff[0][block])
		rhs = modAdd(rhs, z, q)
		for lane := 0; lane < ncols; lane++ {
			res := uint64(0)
			for i := 0; i < l.UCount; i++ {
				var uLane uint64
				var err error
				if intGenISISProjectionUsesDigitOnlyU(&l) {
					uLane, err = cfg.evalProjectedUDigitTransformLaneF(x, getRow, i, block, lane)
				} else {
					uLane, err = cfg.evalProjectedTransformLaneF(x, getRow, l.UViewStart, i, block, lane)
				}
				if err != nil {
					return nil, err
				}
				// The packed-coeff transform is enforced in the aggregate
				// family, so A is evaluated as the public lane scalar.
				aLane := evalPoly(cfg.ACoeff[0][i][block], cfg.Omega[lane]%q, q) % q
				res = modAdd(res, modMul(aLane, uLane, q), q)
			}
			lag := evalPoly(cfg.BridgeBasis.LagrangeBasis[lane], x, q) % q
			res = modSub(res, modMul(lag, rhs, q), q)
			muSig, err := cfg.evalProjectedHashCarrierTransformLaneF(x, getRow, l.MuSigCarrierStart, 0, block, lane)
			if err != nil {
				return nil, err
			}
			res = modSub(res, modMul(cfg.BAtOmega[1][block][lane], muSig, q), q)
			for i := 0; i < l.X0Count; i++ {
				x0, err := cfg.evalProjectedHashCarrierTransformLaneF(x, getRow, l.X0CarrierStart, i, block, lane)
				if err != nil {
					return nil, err
				}
				res = modSub(res, modMul(cfg.BAtOmega[2+i][block][lane], x0, q), q)
			}
			var yLane uint64
			if intGenISISProjectionDerivesYView(&l) {
				yLane, err = cfg.evalProjectedYHatLaneF(x, getRow, block, lane)
				if err != nil {
					return nil, err
				}
			} else {
				yLane, err = cfg.evalProjectedTransformLaneF(x, getRow, l.YViewStart, 0, block, lane)
				if err != nil {
					return nil, err
				}
			}
			res = modSub(res, yLane, q)
			out = append(out, res)
		}
	}
	return out, nil
}

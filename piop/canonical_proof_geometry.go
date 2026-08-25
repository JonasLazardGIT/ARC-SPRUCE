package piop

import (
	"errors"
	"fmt"
	"reflect"

	"arc-spruce.invalid/artifact/credential"
	decs "arc-spruce.invalid/artifact/decs"
	"arc-spruce.invalid/artifact/internal/protocolid"
)

func deriveCanonicalProofGeometry(ctx canonicalProofContext) (*canonicalProofGeometry, error) {
	if ctx.Kind != canonicalProofIssuance && ctx.Kind != canonicalProofShowing {
		return nil, fmt.Errorf("PIOP: canonical proof: unsupported kind %d", ctx.Kind)
	}
	opts := ctx.Options.options
	if err := validateProfileConfig(opts); err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	binding, err := opts.protocolBinding()
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	profile, err := validateProtocolBinding(binding)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	wantPhase := protocolid.PhaseShowing
	if ctx.Kind == canonicalProofIssuance {
		wantPhase = protocolid.PhaseIssuance
	}
	if binding.Phase != wantPhase {
		return nil, fmt.Errorf("PIOP: canonical proof: phase=%q want=%q", binding.Phase, wantPhase)
	}
	if !opts.FixedTranscriptSize {
		return nil, errors.New("PIOP: canonical proof: fixed transcript size is required")
	}
	opts.PhaseRecorder = nil
	opts.ExecutionPolicy = ExecutionPolicy{}
	opts.Entropy = nil
	ctx.Options = ProfileConfig{options: opts}
	if opts.RingDegree != 1024 || ctx.Public.RingDegree != 1024 || opts.NCols != 32 || opts.Rho != 1 || opts.EllPrime != 1 {
		return nil, fmt.Errorf("PIOP: canonical proof: context is not an N=1024, s=32, rho=ell_prime=1 target")
	}
	if opts.LVCSNCols < opts.NCols || opts.Ell <= 0 || opts.Eta <= 0 || opts.NLeaves <= opts.LVCSNCols+opts.Ell {
		return nil, errors.New("PIOP: canonical proof: invalid trusted geometry")
	}
	if _, err := resolveFSOutputBits(opts); err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	if err := validateAggregateROQueryBudget(opts); err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	if err := validateProtocolWidths(opts); err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	hashBits, tapeBits := decsHashBitsForOptions(opts), decsTapeBitsForOptions(opts)
	if hashBits%8 != 0 || tapeBits%8 != 0 || opts.SaltBits%8 != 0 {
		return nil, errors.New("PIOP: canonical proof: byte-aligned root, tape, and salt widths are required")
	}
	hashBytes, tapeBytes, saltBytes := hashBits/8, tapeBits/8, fsSaltBytesForOpts(opts)
	if !decs.IsSupportedHashBytes(hashBytes) || !decs.IsSupportedTapeBytes(tapeBytes) || saltBytes < decs.MinSaltBytes || saltBytes > decs.MaxSaltBytes {
		return nil, errors.New("PIOP: canonical proof: configured cryptographic widths are unsupported")
	}

	pub := ctx.Public
	pub.IntGenISIS = true
	// Layout/policy descriptors are omitted from the wire and reconstructed
	// from trusted context. Bind them before validating the complete target
	// profile so fresh verifier contexts do not depend on prover-side map
	// mutations.
	pub, err = bindIntGenISISPublicExtrasWithOpts(pub, pub.RingDegree, opts)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: bind public inputs: %w", err)
	}
	if err := validateCanonicalTargetPublicBindings(pub, opts, ctx.Kind); err != nil {
		return nil, err
	}
	_ = profile
	ringQ, err := credential.LoadRingWithDegree(pub.RingDegree)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: load ring: %w", err)
	}
	if len(ringQ.Modulus) != 1 || ringQ.Modulus[0] >= 1<<canonicalFqBitWidth {
		return nil, fmt.Errorf("PIOP: canonical proof: modulus does not fit canonical 20-bit field encoding")
	}
	q := ringQ.Modulus[0]
	var layout rowLayout
	if ctx.Kind == canonicalProofIssuance {
		layout, err = expectedIntGenISISPreSignLayout(ringQ, pub, opts)
	} else {
		layout, err = expectedIntGenISISShowingLayout(ringQ, pub, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: derive relation layout: %w", err)
	}
	degree, err := intGenISISDegreeMetadataForLayout(ringQ, pub, layout, opts)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: compile degree: %w", err)
	}
	dQ := degree.RelationDQ
	if dQ <= 0 || layout.SigCount <= 0 {
		return nil, fmt.Errorf("PIOP: canonical proof: compiled geometry is empty (dQ,rows)=(%d,%d)", dQ, layout.SigCount)
	}
	shape, err := deriveSmallFieldMaskShape(dQ, opts.LVCSNCols, opts.Theta)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: mask geometry: %w", err)
	}
	logicalRows := layout.SigCount
	witnessLayers := ceilDiv(logicalRows, opts.LVCSNCols)
	if logicalRows <= 0 || witnessLayers <= 0 {
		return nil, errors.New("PIOP: canonical proof: empty relation layout")
	}
	replayRows := witnessLayers * (opts.NCols + opts.Theta)
	maskRows := shape.RowsPerMask
	totalRows := replayRows + maskRows
	queryCount := (witnessLayers + 1) * opts.Theta
	if queryCount <= 0 || queryCount >= totalRows {
		return nil, errors.New("PIOP: canonical proof: invalid query/opening geometry")
	}
	vRowWidths, vWireElements, err := deriveCanonicalVTargetRowWidths(
		logicalRows, witnessLayers, opts.LVCSNCols, opts.Theta, shape.Nu,
	)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: VTargets wire geometry: %w", err)
	}
	if len(vRowWidths) != queryCount {
		return nil, errors.New("PIOP: canonical proof: VTargets/query geometry disagreement")
	}
	rowDegree := opts.LVCSNCols + opts.Ell - 1
	preparedDomain, omegaWitness, err := prepareRetainedDomain(binding, q, opts.NLeaves, opts.NCols, opts.LVCSNCols, opts.Ell)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: explicit domain: %w", err)
	}
	domainPoints := preparedDomain.CopyPoints()
	qConstantWeights, err := canonicalQConstantWeights(omegaWitness, dQ, q)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: Q reconstruction plan: %w", err)
	}
	// The verifier's sum check evaluates Q on the first NCols domain points.
	// Pin that set to the relation's trusted Omega before using the same points
	// to reconstruct the omitted coefficient.
	if len(domainPoints) < len(omegaWitness) || !reflect.DeepEqual(domainPoints[:len(omegaWitness)], omegaWitness) {
		return nil, errors.New("PIOP: canonical proof: witness support is not the verifier's Q-sum domain")
	}
	field, err := deriveSmallFieldParamsNoRows(ringQ, omegaWitness, opts.Theta)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: field profile: %w", err)
	}
	publicStatement, err := canonicalPublicStatementWithLayoutBytes(pub, layout)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: public statement: %w", err)
	}
	depth, err := canonicalMerkleDepth(opts.NLeaves)
	if err != nil {
		return nil, err
	}
	worstNodes, err := decs.MerkleFrontierWorstCaseNodes(opts.NLeaves, opts.Ell)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: derive Merkle frontier bound: %w", err)
	}
	geometry := &canonicalProofGeometry{
		ctx:              ctx,
		opts:             opts,
		pub:              pub,
		ringQ:            ringQ,
		q:                q,
		layout:           layout,
		omegaWitness:     omegaWitness,
		qConstantWeights: qConstantWeights,
		domainPoints:     domainPoints,
		K:                field.K,
		omegaExtra:       field.OmegaS1,
		muInv:            field.MuInv,
		logicalRows:      logicalRows,
		witnessLayers:    witnessLayers,
		replayRows:       replayRows,
		maskRows:         maskRows,
		totalRows:        totalRows,
		queryCount:       queryCount,
		rowDegree:        rowDegree,
		dQ:               dQ,
		rRows:            opts.Eta,
		rCols:            rowDegree + 1,
		qRows:            opts.Theta,
		qCols:            dQ + 1,
		qWireCols:        dQ,
		vRows:            queryCount,
		vCols:            opts.LVCSNCols,
		vRowWidths:       vRowWidths,
		vWireElements:    vWireElements,
		barRows:          queryCount,
		barCols:          opts.Ell,
		openingEntries:   opts.Ell,
		openingPCols:     totalRows - queryCount,
		hashBytes:        hashBytes,
		tapeBytes:        tapeBytes,
		saltBytes:        saltBytes,
		merkleDepth:      depth,
		worstAuthNodes:   worstNodes,
		publicStatement:  publicStatement,
	}
	for _, dims := range [][2]int{{geometry.rRows, geometry.rCols}, {geometry.qRows, geometry.qCols}, {geometry.vRows, geometry.vCols}, {geometry.barRows, geometry.barCols}, {geometry.openingEntries, geometry.openingPCols}, {geometry.worstAuthNodes, geometry.hashBytes}} {
		if _, err := checkedCanonicalElementCount(dims[0], dims[1]); err != nil {
			return nil, err
		}
	}
	if geometry.qWireCols <= 0 || geometry.vWireElements <= 0 {
		return nil, errors.New("PIOP: canonical proof: empty compressed matrix geometry")
	}
	geometry.fparCount, geometry.faggCount, err = canonicalConstraintFamilyCounts(geometry)
	if err != nil {
		return nil, fmt.Errorf("PIOP: canonical proof: compile constraint-family geometry: %w", err)
	}
	if geometry.fparCount <= 0 || geometry.faggCount <= 0 {
		return nil, errors.New("PIOP: canonical proof: empty constraint-family geometry")
	}
	return geometry, nil
}

// deriveCanonicalVTargetRowWidths returns the only widths omitted by the
// strict wire: the unused suffix of the final witness layer and the unused
// suffix of the Eq. (2) mask matrix. The order follows the trusted coefficient
// plan exactly: theta queries per witness layer, followed by theta mask queries.
func deriveCanonicalVTargetRowWidths(logicalRows, witnessLayers, ncols, theta, maskNu int) ([]int, int, error) {
	if logicalRows <= 0 || witnessLayers <= 0 || ncols <= 0 || theta <= 1 || maskNu <= 0 || maskNu > ncols {
		return nil, 0, errors.New("invalid trusted ragged VTargets geometry")
	}
	finalWitnessWidth := logicalRows - (witnessLayers-1)*ncols
	if finalWitnessWidth <= 0 || finalWitnessWidth > ncols || logicalRows > witnessLayers*ncols {
		return nil, 0, errors.New("logical rows do not match the trusted witness-layer count")
	}
	rows := (witnessLayers + 1) * theta
	if rows <= 0 || rows > canonicalProofMaxElements {
		return nil, 0, errors.New("excessive trusted VTargets row count")
	}
	widths := make([]int, rows)
	for i := range widths {
		widths[i] = ncols
	}
	for i := (witnessLayers - 1) * theta; i < witnessLayers*theta; i++ {
		widths[i] = finalWitnessWidth
	}
	for i := witnessLayers * theta; i < rows; i++ {
		widths[i] = maskNu
	}
	elements := 0
	for _, width := range widths {
		if width <= 0 || width > ncols || elements > canonicalProofMaxElements-width {
			return nil, 0, errors.New("invalid trusted VTargets row width")
		}
		elements += width
	}
	return widths, elements, nil
}

func canonicalQConstantWeights(omega []uint64, degree int, q uint64) ([]uint64, error) {
	if degree <= 0 || len(omega) == 0 || q <= 2 || uint64(len(omega))%q == 0 {
		return nil, errors.New("PIOP: canonical proof: invalid Q reconstruction geometry")
	}
	for _, point := range omega {
		if point >= q {
			return nil, errors.New("PIOP: canonical proof: noncanonical witness-support point")
		}
	}
	powerSums := maskSamplerS(omega, degree, q)
	if len(powerSums) != degree+1 || powerSums[0] == 0 {
		return nil, errors.New("PIOP: canonical proof: invalid Q power-sum plan")
	}
	inv := modInv(powerSums[0], q)
	if inv == 0 {
		return nil, errors.New("PIOP: canonical proof: noninvertible Q constant weight")
	}
	weights := make([]uint64, degree)
	for coefficient := range weights {
		weights[coefficient] = modSub(0, modMul(powerSums[coefficient+1], inv, q), q)
	}
	return weights, nil
}

func canonicalQConstantFromWeights(tail, weights []uint64, q uint64) (uint64, error) {
	if len(tail) == 0 || len(tail) != len(weights) || q <= 2 {
		return 0, errors.New("PIOP: canonical proof: invalid prepared Q reconstruction geometry")
	}
	var constant uint64
	for coefficient, value := range tail {
		if value >= q {
			return 0, fmt.Errorf("PIOP: canonical proof: noncanonical Q tail coefficient %d", coefficient+1)
		}
		if weights[coefficient] >= q {
			return 0, fmt.Errorf("PIOP: canonical proof: noncanonical Q constant weight %d", coefficient+1)
		}
		constant = modAdd(constant, modMul(value, weights[coefficient], q), q)
	}
	return constant, nil
}

// unmarshalCanonicalQPayload reads every nonconstant Q coefficient. The sole
// omitted constant is fixed by the support-sum identity and is reconstructed
// before round 3 samples e.
func unmarshalCanonicalQPayload(reader *canonicalProofReader, g *canonicalProofGeometry) ([][]uint64, error) {
	if g == nil || g.qWireCols != g.qCols-1 {
		return nil, errors.New("PIOP: canonical proof: invalid trusted QPayload wire geometry")
	}
	return takeCanonicalFqMatrixRadixQ(reader, g.qRows, g.qWireCols, g.q, "QPayload")
}

func marshalCanonicalVTargets(matrix [][]uint64, g *canonicalProofGeometry) ([]byte, error) {
	if g == nil || len(matrix) != g.vRows || len(g.vRowWidths) != g.vRows {
		return nil, errors.New("PIOP: canonical proof: invalid VTargets for compressed wire")
	}
	flat := make([]uint64, 0, g.vWireElements)
	for i, row := range matrix {
		if len(row) != g.vCols {
			return nil, fmt.Errorf("PIOP: canonical proof: VTargets row %d width=%d want=%d", i, len(row), g.vCols)
		}
		width := g.vRowWidths[i]
		for j := width; j < len(row); j++ {
			if row[j] != 0 {
				return nil, fmt.Errorf("PIOP: canonical proof: VTargets[%d][%d] is nonzero trusted padding", i, j)
			}
		}
		flat = append(flat, row[:width]...)
	}
	if len(flat) != g.vWireElements {
		return nil, errors.New("PIOP: canonical proof: VTargets compressed element-count mismatch")
	}
	return packCanonicalFqMatrixRadixQ([][]uint64{flat}, g.q)
}

func unmarshalCanonicalVTargets(reader *canonicalProofReader, g *canonicalProofGeometry) ([][]uint64, error) {
	if g == nil || len(g.vRowWidths) != g.vRows || g.vWireElements <= 0 {
		return nil, errors.New("PIOP: canonical proof: invalid trusted VTargets wire geometry")
	}
	packed, err := takeCanonicalFqMatrixRadixQ(reader, 1, g.vWireElements, g.q, "VTargets")
	if err != nil {
		return nil, err
	}
	full := make([][]uint64, g.vRows)
	offset := 0
	for i, width := range g.vRowWidths {
		if width <= 0 || width > g.vCols || offset > len(packed[0])-width {
			return nil, errors.New("PIOP: canonical proof: invalid trusted VTargets row width")
		}
		full[i] = make([]uint64, g.vCols)
		copy(full[i], packed[0][offset:offset+width])
		offset += width
	}
	if offset != len(packed[0]) {
		return nil, errors.New("PIOP: canonical proof: VTargets trailing field elements")
	}
	return full, nil
}

func validateCanonicalTargetPublicBindings(pub publicInputs, opts proofConfig, kind canonicalProofKind) error {
	binding, err := opts.protocolBinding()
	if err != nil {
		return fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	profile, err := validateProtocolBinding(binding)
	if err != nil {
		return fmt.Errorf("PIOP: canonical proof: %w", err)
	}
	tuning := profile.Showing
	if kind == canonicalProofIssuance {
		tuning = profile.Issuance
	}
	if opts.NCols != tuning.NCols || opts.LVCSNCols != tuning.LVCSNCols || opts.NLeaves != tuning.NLeaves ||
		opts.Eta != tuning.Eta || opts.Theta != tuning.Theta || opts.Rho != tuning.Rho || opts.Ell != tuning.Ell ||
		opts.EllPrime != tuning.EllPrime || opts.Kappa != tuning.Kappa || opts.DECSCollisionBits != tuning.DECSCollisionBits ||
		opts.DECSHashBits != tuning.DECSHashBits || opts.DECSTapeBits != tuning.DECSTapeBits ||
		opts.FSCollisionBits != tuning.FSCollisionBits || opts.FSOutputBits != tuning.FSOutputBits || opts.SaltBits != tuning.SaltBits ||
		opts.AggregateROQueryCapLog2Set != tuning.AggregateROQueryCapLog2Set ||
		(opts.AggregateROQueryCapLog2Set && opts.AggregateROQueryCapLog2 != tuning.AggregateROQueryCapLog2) ||
		opts.FixedTranscriptSize != tuning.FixedTranscriptSize ||
		opts.RelationID != tuning.RelationID || opts.LayoutID != tuning.LayoutID {
		return fmt.Errorf("PIOP: canonical proof: verifier options do not match the manifest-bound %s tuning", map[canonicalProofKind]string{canonicalProofIssuance: "issuance", canonicalProofShowing: "showing"}[kind])
	}
	if _, err := intGenISISSemanticLayout(pub.RingDegree, pub.BoundB); err != nil {
		return fmt.Errorf("PIOP: canonical proof: derive semantic layout: %w", err)
	}
	expected, err := profileTranscriptBindingForOpts(profile, opts)
	if err != nil {
		return fmt.Errorf("PIOP: canonical proof: resolve profile transcript binding: %w", err)
	}
	if !reflect.DeepEqual(pub.ProfileBinding, expected) {
		return fmt.Errorf("PIOP: canonical proof: public profile binding does not match target manifest")
	}
	return nil
}

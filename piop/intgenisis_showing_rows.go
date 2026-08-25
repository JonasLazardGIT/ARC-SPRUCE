package piop

import (
	"fmt"
	"time"

	decs "arc-spruce.invalid/artifact/decs"
	lvcs "arc-spruce.invalid/artifact/lvcs"
	"arc-spruce.invalid/artifact/prf"
	"github.com/tuneinsight/lattigo/v4/ring"
)

// showingRowsBuild owns the mutable state of the showing-row construction.
// Its methods follow the canonical row order used by the transcript.
type showingRowsBuild struct {
	ringQ        *ring.Ring
	pub          publicInputs
	cn           *coeffNativeShowingWitness
	prfKeyLength int
	opts         proofConfig

	x0Len           int
	ncols           int
	q               uint64
	omegaWitness    []uint64
	rowInterp       *omegaInterpolationPlan
	shortSpec       linfSpec
	mseCompression  intGenISISMSECompressionDescriptor
	viewRowsPerPoly int

	rows      []*ring.Poly
	rowInputs []lvcs.RowInput
	layout    rowLayout
	decs      decs.Params

	muSigStart int
	x0Start    int
	x1Start    int

	uShortnessStart    int
	boundViewStart     int
	boundViewCount     int
	mViewStart         int
	sViewStart         int
	eViewStart         int
	mCarrierStart      int
	mCarrierCount      int
	mCompressedSources int
	sCarrierStart      int
	sCarrierCount      int
	eCarrierStart      int
	eCarrierCount      int
	muSigCarrierStart  int
	muSigCarrierCount  int
	x0CarrierStart     int
	x0CarrierCount     int
	x1CarrierStart     int
	x1CarrierCount     int

	x1HatStart int
	x1HatCount int
	zHatStart  int
	zHatCount  int

	prfTraceStart    int
	prfTraceRows     int
	prfTraceLogical  int
	prfTracePadding  int
	prfTraceTagCount int
	startIdx         int

	maskRowOffset int
	maskRowCount  int
	witnessCount  int

	mViewRows     []intGenISISRowMaterial
	sViewRows     []intGenISISRowMaterial
	eViewRows     []intGenISISRowMaterial
	muSigViewRows []intGenISISRowMaterial
	x0ViewRows    []intGenISISRowMaterial
	x1ViewRows    []intGenISISRowMaterial
}

func buildCredentialRowsShowingIntGenISIS(
	ringQ *ring.Ring,
	pub publicInputs,
	wit witnessInputs,
	prfKeyLength int,
	opts proofConfig,
	preparedOmega []uint64,
) (
	rows []*ring.Poly,
	rowInputs []lvcs.RowInput,
	layout rowLayout,
	decsParams decs.Params,
	maskRowOffset, maskRowCount, witnessCount, startIdx, ncols int,
	err error,
) {
	build, err := newShowingRowsBuild(ringQ, pub, wit, prfKeyLength, opts, preparedOmega)
	if err != nil {
		return nil, nil, rowLayout{}, decs.Params{}, 0, 0, 0, 0, 0, err
	}
	if err := build.buildCredentialMaterial(); err != nil {
		return nil, nil, rowLayout{}, decs.Params{}, 0, 0, 0, 0, 0, err
	}
	if err := build.buildHatRows(); err != nil {
		return nil, nil, rowLayout{}, decs.Params{}, 0, 0, 0, 0, 0, err
	}
	if err := build.buildPRFTraceRows(); err != nil {
		return nil, nil, rowLayout{}, decs.Params{}, 0, 0, 0, 0, 0, err
	}
	build.assembleLayoutAndMasks()
	return build.rows, build.rowInputs, build.layout, build.decs,
		build.maskRowOffset, build.maskRowCount, build.witnessCount,
		build.startIdx, build.ncols, nil
}

func newShowingRowsBuild(
	ringQ *ring.Ring,
	pub publicInputs,
	wit witnessInputs,
	prfKeyLength int,
	opts proofConfig,
	preparedOmega []uint64,
) (*showingRowsBuild, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	validateStart := phaseTimingStart(opts.PhaseRecorder)
	if !pub.IntGenISIS {
		return nil, fmt.Errorf("IntGenISIS showing rows require IntGenISIS public inputs")
	}
	cn := wit.CoeffNativeShowing
	if err := cn.ValidateIntGenISIS(int(ringQ.N), pub); err != nil {
		return nil, err
	}
	x0Len, err := intGenISISX0LenFromPublic(pub)
	if err != nil {
		return nil, err
	}
	if err := validateShowingWitnessBounds(ringQ, pub, cn); err != nil {
		return nil, err
	}
	sigBound, err := intGenISISSignatureBoundFromPublic(pub)
	if err != nil {
		return nil, err
	}
	if err := validateIntGenISISBoundedPolys(ringQ, sigBound, "u", cn.Sig); err != nil {
		return nil, err
	}
	if err := rejectIntGenISISUnsupportedDegreeCappedModes(opts); err != nil {
		return nil, err
	}

	ncols := opts.NCols
	if ncols <= 0 {
		return nil, fmt.Errorf("retained showing has invalid ncols=%d", ncols)
	}
	if ncols > int(ringQ.N) {
		return nil, fmt.Errorf("ncols=%d exceeds ringN=%d", ncols, ringQ.N)
	}
	if ncols != prfInputTracePackWidth {
		return nil, fmt.Errorf("retained showing requires ncols=%d, got %d", prfInputTracePackWidth, ncols)
	}
	omegaWitness, err := showingWitnessOmega(ringQ, opts, preparedOmega, ncols)
	if err != nil {
		return nil, err
	}
	q := ringQ.Modulus[0]
	rowInterp, err := newOmegaInterpolationPlan(omegaWitness[:ncols], q)
	if err != nil {
		return nil, fmt.Errorf("row omega interpolation plan: %w", err)
	}
	shortSpec, err := intGenISISUShortnessSpecForOpts(q, sigBound, opts)
	if err != nil {
		return nil, err
	}
	mseCompression, err := intGenISISMSECompressionDescriptorForBound(opts.IntGenISISMSECompression, pub.BoundB)
	if err != nil {
		return nil, err
	}
	if opts.PhaseRecorder != nil {
		opts.PhaseRecorder.RecordDuration("showing.rows.validate", time.Since(validateStart))
	}

	build := &showingRowsBuild{
		ringQ: ringQ, pub: pub, cn: cn, prfKeyLength: prfKeyLength, opts: opts,
		x0Len: x0Len, ncols: ncols,
		q: q, omegaWitness: omegaWitness, rowInterp: rowInterp, shortSpec: shortSpec,
		mseCompression:  mseCompression,
		viewRowsPerPoly: int(ringQ.N) / ncols,
		rowInputs:       make([]lvcs.RowInput, 0),
	}
	build.initializeStarts()
	return build, nil
}

func validateShowingWitnessBounds(ringQ *ring.Ring, pub publicInputs, cn *coeffNativeShowingWitness) error {
	if err := validateIntGenISISSemanticPolys(ringQ, pub.BoundB, []*ring.Poly{cn.M}, []*ring.Poly{cn.MAttr}, []*ring.Poly{cn.K}); err != nil {
		return fmt.Errorf("semantic message: %w", err)
	}
	if err := validateIntGenISISLiveBoundPolys(ringQ, pub.BoundB, "s", cn.S); err != nil {
		return err
	}
	if err := validateIntGenISISLiveBoundPolys(ringQ, pub.BoundB, "e", cn.E); err != nil {
		return err
	}
	for _, source := range []struct {
		name string
		rows []*ring.Poly
	}{
		{"mu_sig", cn.MuSig},
		{"x0", cn.X0},
		{"x1", []*ring.Poly{cn.X1}},
	} {
		if err := validateIntGenISISBoundedPolys(ringQ, pub.HashInputBound, source.name, source.rows); err != nil {
			return err
		}
	}
	return nil
}

func showingWitnessOmega(
	ringQ *ring.Ring,
	opts proofConfig,
	preparedOmega []uint64,
	ncols int,
) ([]uint64, error) {
	if len(preparedOmega) > 0 {
		if len(preparedOmega) < ncols {
			return nil, fmt.Errorf("prepared witness omega len=%d want at least %d", len(preparedOmega), ncols)
		}
		return append([]uint64(nil), preparedOmega[:ncols]...), nil
	}
	identity, err := opts.protocolBinding()
	if err != nil {
		return nil, err
	}
	omega, err := deriveWitnessOmega(identity, ringQ.Modulus[0], ncols)
	if err != nil {
		return nil, fmt.Errorf("derive witness omega: %w", err)
	}
	return omega, nil
}

func (build *showingRowsBuild) initializeStarts() {
	build.muSigStart = -1
	build.x0Start = -1
	build.x1Start = -1
	build.mViewStart = -1
	build.sViewStart = -1
	build.eViewStart = -1
	build.mCarrierStart = -1
	build.sCarrierStart = -1
	build.eCarrierStart = -1
	build.muSigCarrierStart = -1
	build.x0CarrierStart = -1
	build.x1CarrierStart = -1
	build.x1HatStart = -1
	build.zHatStart = -1
	build.prfTraceStart = -1
}

func (build *showingRowsBuild) recordPhase(label string, start time.Time) {
	if build.opts.PhaseRecorder != nil {
		build.opts.PhaseRecorder.RecordDuration(label, time.Since(start))
	}
}

func (build *showingRowsBuild) makeRowFromHead(head []uint64) *ring.Poly {
	return build.rowInterp.coeffPolyFromHead(build.ringQ, head)
}

func (build *showingRowsBuild) makeRowInput(poly *ring.Poly) (lvcs.RowInput, error) {
	head, err := rowHeadOnOmega(build.ringQ, build.omegaWitness, poly, build.ncols)
	if err != nil {
		return lvcs.RowInput{}, err
	}
	copyPoly := build.ringQ.NewPoly()
	ring.Copy(poly, copyPoly)
	return lvcs.RowInput{Head: head, Poly: copyPoly}, nil
}

func (build *showingRowsBuild) appendMaterials(label string, materials []intGenISISRowMaterial) error {
	inputsStart := phaseTimingStart(build.opts.PhaseRecorder)
	for _, material := range materials {
		idx := len(build.rows)
		if material.Poly == nil {
			return fmt.Errorf("%s row %d has nil polynomial", label, idx)
		}
		build.rows = append(build.rows, material.Poly)
		if len(material.Head) == build.ncols {
			head := append([]uint64(nil), material.Head...)
			for i := range head {
				head[i] %= build.q
			}
			copyPoly := build.ringQ.NewPoly()
			ring.Copy(material.Poly, copyPoly)
			build.rowInputs = append(build.rowInputs, lvcs.RowInput{Head: head, Poly: copyPoly})
			continue
		}
		input, err := build.makeRowInput(material.Poly)
		if err != nil {
			return fmt.Errorf("%s row %d input: %w", label, idx, err)
		}
		build.rowInputs = append(build.rowInputs, input)
	}
	build.recordPhase("showing.rows.row_inputs", inputsStart)
	return nil
}

func (build *showingRowsBuild) buildCredentialMaterial() error {
	if err := build.buildShortnessRows(); err != nil {
		return err
	}
	if err := build.prepareBoundedViews(); err != nil {
		return err
	}
	if err := build.appendMSEViews(); err != nil {
		return err
	}
	if err := build.appendHashSourceViews(); err != nil {
		return err
	}
	build.boundViewCount = len(build.rows) - build.boundViewStart
	return nil
}

func (build *showingRowsBuild) buildShortnessRows() error {
	coeffViewsStart := phaseTimingStart(build.opts.PhaseRecorder)
	build.recordPhase("showing.rows.coeff_views", coeffViewsStart)
	build.uShortnessStart = len(build.rows)
	shortnessStart := phaseTimingStart(build.opts.PhaseRecorder)
	shortnessRows, err := intGenISISUShortnessDigitRowMaterials(
		build.ringQ, build.omegaWitness, build.cn.Sig, build.ncols, build.shortSpec, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("u shortness digit rows: %w", err)
	}
	if err := build.appendMaterials("u shortness digit", shortnessRows); err != nil {
		return err
	}
	build.recordPhase("showing.rows.shortness_digits", shortnessStart)
	build.boundViewStart = len(build.rows)
	return nil
}

func (build *showingRowsBuild) prepareBoundedViews() error {
	coeffViewsStart := phaseTimingStart(build.opts.PhaseRecorder)
	var err error
	build.mViewRows, err = intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, []*ring.Poly{build.cn.M}, build.ncols, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("m coefficient views: %w", err)
	}
	build.sViewRows, err = intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, build.cn.S, build.ncols, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("s coefficient views: %w", err)
	}
	build.eViewRows, err = intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, build.cn.E, build.ncols, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("e coefficient views: %w", err)
	}
	build.muSigViewRows, err = intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, build.cn.MuSig, build.ncols, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("mu_sig coefficient views: %w", err)
	}
	build.x0ViewRows, err = intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, build.cn.X0, build.ncols, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("x0 coefficient views: %w", err)
	}
	build.x1ViewRows, err = intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, []*ring.Poly{build.cn.X1}, build.ncols, build.rowInterp,
	)
	if err != nil {
		return fmt.Errorf("x1 coefficient views: %w", err)
	}
	build.recordPhase("showing.rows.coeff_views", coeffViewsStart)
	return nil
}

func (build *showingRowsBuild) appendMSEViews() error {
	if build.mseCompression.Level == 0 {
		build.mViewStart = len(build.rows)
		if err := build.appendMaterials("M coefficient view", build.mViewRows); err != nil {
			return err
		}
		build.sViewStart = len(build.rows)
		if err := build.appendMaterials("s coefficient view", build.sViewRows); err != nil {
			return err
		}
		build.eViewStart = len(build.rows)
		return build.appendMaterials("e coefficient view", build.eViewRows)
	}

	carriersStart := phaseTimingStart(build.opts.PhaseRecorder)
	build.mCarrierStart = len(build.rows)
	mCarrierRows, err := intGenISISBuildTernaryCarrierRowMaterials(
		build.ringQ, build.omegaWitness, build.mViewRows, build.mseCompression.PackWidth,
		build.rowInterp, build.makeRowFromHead, "M",
	)
	if err != nil {
		return err
	}
	if err := build.appendMaterials("M compressed carrier", mCarrierRows); err != nil {
		return err
	}
	build.mCarrierCount = len(mCarrierRows)
	build.mCompressedSources = len(build.mViewRows)

	build.sCarrierStart = len(build.rows)
	sCarrierRows, err := intGenISISBuildTernaryCarrierRowMaterials(
		build.ringQ, build.omegaWitness, build.sViewRows, build.mseCompression.PackWidth,
		build.rowInterp, build.makeRowFromHead, "s",
	)
	if err != nil {
		return err
	}
	if err := build.appendMaterials("s compressed carrier", sCarrierRows); err != nil {
		return err
	}
	build.sCarrierCount = len(sCarrierRows)

	build.eCarrierStart = len(build.rows)
	eCarrierRows, err := intGenISISBuildTernaryCarrierRowMaterials(
		build.ringQ, build.omegaWitness, build.eViewRows, build.mseCompression.PackWidth,
		build.rowInterp, build.makeRowFromHead, "e",
	)
	if err != nil {
		return err
	}
	if err := build.appendMaterials("e compressed carrier", eCarrierRows); err != nil {
		return err
	}
	build.eCarrierCount = len(eCarrierRows)
	build.recordPhase("showing.rows.carriers", carriersStart)
	return nil
}

func (build *showingRowsBuild) appendHashSourceViews() error {
	if len(build.muSigViewRows)%ternaryCarrierPackWidth != 0 ||
		len(build.x0ViewRows)%ternaryCarrierPackWidth != 0 ||
		len(build.x1ViewRows)%ternaryCarrierPackWidth != 0 {
		return fmt.Errorf("retained hash source row groups must be divisible by %d", ternaryCarrierPackWidth)
	}
	allSources := make([]intGenISISRowMaterial, 0, len(build.muSigViewRows)+len(build.x0ViewRows)+len(build.x1ViewRows))
	allSources = append(allSources, build.muSigViewRows...)
	allSources = append(allSources, build.x0ViewRows...)
	allSources = append(allSources, build.x1ViewRows...)
	carrierRows, carrierLayout, err := packTernarySourceRows(
		build.ringQ, build.omegaWitness, allSources, build.rowInterp, build.makeRowFromHead,
	)
	if err != nil {
		return err
	}
	if carrierLayout.CarrierRows*carrierLayout.PackWidth != len(allSources) {
		return fmt.Errorf("retained hash carrier geometry mismatch")
	}
	build.muSigCarrierStart = len(build.rows)
	build.muSigCarrierCount = len(build.muSigViewRows) / ternaryCarrierPackWidth
	build.x0CarrierStart = build.muSigCarrierStart + build.muSigCarrierCount
	build.x0CarrierCount = len(build.x0ViewRows) / ternaryCarrierPackWidth
	build.x1CarrierStart = build.x0CarrierStart + build.x0CarrierCount
	build.x1CarrierCount = len(build.x1ViewRows) / ternaryCarrierPackWidth
	if err := build.appendMaterials("mu_sig/x0/x1 retained carriers", carrierRows); err != nil {
		return err
	}
	build.muSigStart = build.muSigCarrierStart
	build.x0Start = build.x0CarrierStart
	build.x1Start = build.x1CarrierStart
	return nil
}

func (build *showingRowsBuild) buildHatRows() error {
	var err error
	build.x1HatStart, build.x1HatCount, err = build.appendHats("x1", build.x1ViewRows)
	if err != nil {
		return fmt.Errorf("x1 hats: %w", err)
	}
	build.zHatStart, build.zHatCount, err = build.appendDirectHats("Z", []*ring.Poly{build.cn.Z})
	if err != nil {
		return fmt.Errorf("z hats: %w", err)
	}
	return nil
}

func (build *showingRowsBuild) appendHats(label string, coeffRows []intGenISISRowMaterial) (int, int, error) {
	start := len(build.rows)
	hatStart := phaseTimingStart(build.opts.PhaseRecorder)
	hatRows, err := intGenISISHatRowMaterialsFromCoeffViews(
		build.ringQ, build.omegaWitness, coeffRows, build.viewRowsPerPoly,
		build.rowInterp, build.makeRowFromHead, label,
		build.opts.ExecutionPolicy.semanticWorkerCount(),
	)
	if err != nil {
		return 0, 0, err
	}
	if err := build.appendMaterials(label+" hat", hatRows); err != nil {
		return 0, 0, err
	}
	build.recordPhase("showing.rows.hats", hatStart)
	build.recordPhase("showing.rows.hats."+label, hatStart)
	return start, len(hatRows), nil
}

func (build *showingRowsBuild) appendDirectHats(label string, polys []*ring.Poly) (int, int, error) {
	coeffViewsStart := phaseTimingStart(build.opts.PhaseRecorder)
	coeffRows, err := intGenISISCoeffViewRowMaterials(
		build.ringQ, build.omegaWitness, polys, build.ncols, build.rowInterp,
	)
	if err != nil {
		return 0, 0, err
	}
	build.recordPhase("showing.rows.coeff_views", coeffViewsStart)
	return build.appendHats(label, coeffRows)
}

func (build *showingRowsBuild) buildPRFTraceRows() error {
	prfTraceStart := phaseTimingStart(build.opts.PhaseRecorder)
	key, err := extractIntGenISISPRFKeyElemsFromSemanticM(
		build.ringQ, build.pub.BoundB, []*ring.Poly{build.cn.M},
	)
	if err != nil {
		return fmt.Errorf("extract IntGenISIS PRF key from M: %w", err)
	}
	if len(key) != build.prfKeyLength {
		return fmt.Errorf("semantic key length=%d want %d", len(key), build.prfKeyLength)
	}
	params, err := loadPRFParamsForOpts(build.opts)
	if err != nil {
		return fmt.Errorf("load prf params: %w", err)
	}
	trace, err := prf.TraceInputWitnessNonce(key, prf.Elem(build.cn.Nonce), params)
	if err != nil {
		return fmt.Errorf("trace PRF input witness retained: %w", err)
	}
	hiddenBits := [4]prf.Elem{}
	for i, bit := range build.cn.NonceBits {
		hiddenBits[i] = prf.Elem(bit)
	}
	build.prfTraceStart = len(build.rows)
	build.startIdx = build.prfTraceStart
	packed, err := packCanonicalPRFInputTraceRows(
		build.ringQ, build.prfTraceStart, trace, hiddenBits, build.makeRowFromHead,
	)
	if err != nil {
		return fmt.Errorf("pack PRF input-trace retained rows: %w", err)
	}
	if err := build.appendMaterials("PRF input-trace retained", packed.Rows); err != nil {
		return err
	}
	build.prfTraceRows = packed.Layout.PackedRows
	build.prfTraceLogical = packed.Layout.LogicalScalars
	build.prfTracePadding = packed.Layout.PaddingScalars
	build.prfTraceTagCount = len(build.pub.Tag)
	build.recordPhase("showing.rows.prf_input_trace", prfTraceStart)
	return nil
}

func (build *showingRowsBuild) assembleLayoutAndMasks() {
	build.layout = rowLayout{
		RingDegree:         int(build.ringQ.N),
		SigCount:           len(build.rows),
		X0Len:              build.x0Len,
		HasExplicitBaseIdx: true,
		IntGenISISShowing: &intGenISISShowingRowLayout{
			LayoutKind:                  intGenISISShowingLayout,
			ReplayProjection:            intGenISISReplayProjection,
			LinearHatSourceMode:         intGenISISLinearHatSourceMuX0AggregateFused,
			UStart:                      -1,
			UCount:                      len(build.cn.Sig),
			MStart:                      -1,
			MCount:                      1,
			MAttrStart:                  -1,
			MAttrCount:                  1,
			KStart:                      -1,
			KCount:                      1,
			SStart:                      -1,
			SCount:                      len(build.cn.S),
			EStart:                      -1,
			ECount:                      len(build.cn.E),
			MuSigStart:                  build.muSigStart,
			MuSigCount:                  len(build.cn.MuSig),
			X0Start:                     build.x0Start,
			X0Count:                     len(build.cn.X0),
			X1Start:                     build.x1Start,
			X1Count:                     1,
			ZStart:                      -1,
			ZCount:                      1,
			BoundViewStart:              build.boundViewStart,
			BoundViewCount:              build.boundViewCount,
			MSECompressionLevel:         build.mseCompression.Level,
			MSECompressionPackWidth:     build.mseCompression.PackWidth,
			MSECompressionAlphabet:      build.mseCompression.Alphabet,
			MSECompressionDecodeDegree:  build.mseCompression.DecodeDegree,
			MCarrierStart:               build.mCarrierStart,
			MCarrierCount:               build.mCarrierCount,
			MCompressedSourceRows:       build.mCompressedSources,
			SCarrierStart:               build.sCarrierStart,
			SCarrierCount:               build.sCarrierCount,
			ECarrierStart:               build.eCarrierStart,
			ECarrierCount:               build.eCarrierCount,
			MSECarrierCount:             build.mCarrierCount + build.sCarrierCount + build.eCarrierCount,
			HashSourceCarrier:           true,
			HashCarrierPackWidth:        ternaryCarrierPackWidth,
			HashCarrierDecodeDegree:     ternaryCarrierAlphabet - 1,
			HashCarrierMembershipDegree: ternaryCarrierAlphabet,
			MuSigCarrierStart:           build.muSigCarrierStart,
			MuSigCarrierCount:           build.muSigCarrierCount,
			X0CarrierStart:              build.x0CarrierStart,
			X0CarrierCount:              build.x0CarrierCount,
			X1CarrierStart:              build.x1CarrierStart,
			X1CarrierCount:              build.x1CarrierCount,
			UViewStart:                  -1,
			UShortnessStart:             build.uShortnessStart,
			UShortnessGroupCount:        len(build.cn.Sig) * build.viewRowsPerPoly,
			UShortnessRowsPerGroup:      build.shortSpec.L,
			UShortnessEncoding:          build.shortSpec.EncodingID,
			UShortnessSourceViewStart:   -1,
			UShortnessSourceViewRows:    0,
			UShortnessExactBound:        int64(build.shortSpec.ExactBound),
			UShortnessProofMode:         intGenISISUShortnessMode,
			MViewStart:                  build.mViewStart,
			MAttrViewStart:              -1,
			KViewStart:                  -1,
			SViewStart:                  build.sViewStart,
			EViewStart:                  build.eViewStart,
			YViewStart:                  -1,
			YViewCount:                  0,
			MuSigViewStart:              -1,
			X0ViewStart:                 -1,
			X1ViewStart:                 -1,
			ZViewStart:                  -1,
			UHatStart:                   -1,
			UHatCount:                   0,
			MHatStart:                   -1,
			MHatCount:                   0,
			SHatStart:                   -1,
			SHatCount:                   0,
			EHatStart:                   -1,
			EHatCount:                   0,
			YHatStart:                   -1,
			YHatCount:                   0,
			MuSigHatStart:               -1,
			MuSigHatCount:               0,
			X0HatStart:                  -1,
			X0HatCount:                  0,
			WHatStart:                   -1,
			WHatCount:                   0,
			X1HatStart:                  build.x1HatStart,
			X1HatCount:                  build.x1HatCount,
			ZHatStart:                   build.zHatStart,
			ZHatCount:                   build.zHatCount,
			PRFInputTraceStart:          build.prfTraceStart,
			PRFInputTraceRows:           build.prfTraceRows,
			PRFInputTraceLogical:        build.prfTraceLogical,
			PRFInputTracePadding:        build.prfTracePadding,
			PRFInputTraceTagCount:       build.prfTraceTagCount,
			HatRowsPerPoly:              build.viewRowsPerPoly,
			ViewRowsPerPoly:             build.viewRowsPerPoly,
			CoreRowCount:                0,
		},
	}
	build.decs = applyDECSCollisionWidth(
		decs.Params{Degree: int(build.ringQ.N) - 1, Eta: build.opts.Eta, TapeBytes: 16},
		build.opts,
	)
	build.maskRowOffset = len(build.rows)
	build.maskRowCount = build.opts.Rho
	if build.maskRowCount <= 0 {
		build.maskRowCount = 1
	}
	build.witnessCount = len(build.rows)
	zeroHead := make([]uint64, build.ncols)
	for i := 0; i < build.maskRowCount; i++ {
		build.rows = append(build.rows, build.ringQ.NewPoly())
		build.rowInputs = append(build.rowInputs, lvcs.RowInput{Head: append([]uint64(nil), zeroHead...)})
	}
}

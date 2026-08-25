package piop

import (
	"fmt"
	"reflect"

	"arc-spruce.invalid/artifact/credential"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// validateIntGenISISVerifierOptions rejects underspecified verifier
// configuration. A retained verifier is configured by trusted public parameters and
// a profile; no proof field is allowed to fill in a missing option.
func validateIntGenISISVerifierOptions(pub publicInputs, opts proofConfig) error {
	if err := validateProfileConfig(opts); err != nil {
		return err
	}
	if pub.RingDegree <= 0 {
		return fmt.Errorf("PIOP: missing trusted IntGenISIS public ring degree")
	}
	if opts.RingDegree != pub.RingDegree {
		return fmt.Errorf("PIOP: verifier ring_degree=%d want trusted public ring_degree=%d", opts.RingDegree, pub.RingDegree)
	}
	if opts.NCols <= 0 || opts.LVCSNCols <= 0 || opts.NLeaves <= 0 {
		return fmt.Errorf("PIOP: verifier requires explicit ncols, lvcs_ncols, and nleaves")
	}
	if opts.LVCSNCols < opts.NCols {
		return fmt.Errorf("PIOP: verifier lvcs_ncols=%d below witness ncols=%d", opts.LVCSNCols, opts.NCols)
	}
	if opts.Theta <= 1 || opts.Rho != 1 || opts.EllPrime != 1 || opts.Ell <= 0 || opts.Eta <= 0 {
		return fmt.Errorf("PIOP: invalid retained SmallWood geometry theta=%d rho=%d ell_prime=%d ell=%d eta=%d", opts.Theta, opts.Rho, opts.EllPrime, opts.Ell, opts.Eta)
	}
	if opts.NCols > pub.RingDegree || pub.RingDegree%opts.NCols != 0 {
		return fmt.Errorf("PIOP: witness ncols=%d does not divide ring degree=%d", opts.NCols, pub.RingDegree)
	}
	return nil
}

func expectedIntGenISISPreSignLayout(ringQ *ring.Ring, pub publicInputs, opts proofConfig) (rowLayout, error) {
	if ringQ == nil {
		return rowLayout{}, fmt.Errorf("PIOP: nil ring")
	}
	return expectedIntGenISISPreSignSourceOnlyLayout(ringQ, pub, opts)
}

func expectedIntGenISISShowingLayout(ringQ *ring.Ring, pub publicInputs, opts proofConfig) (rowLayout, error) {
	if ringQ == nil {
		return rowLayout{}, fmt.Errorf("PIOP: nil ring")
	}
	if len(pub.A) != 1 || len(pub.A[0]) == 0 || len(pub.CM) == 0 || len(pub.AS) != len(pub.CM) {
		return rowLayout{}, fmt.Errorf("PIOP: malformed trusted showing matrices")
	}
	uCount := len(pub.A[0])
	mCount := len(pub.CM[0])
	sCount := len(pub.AS[0])
	eCount := len(pub.CM)
	if mCount != 1 || sCount <= 0 || eCount <= 0 {
		return rowLayout{}, fmt.Errorf("PIOP: unsupported trusted showing dimensions m=%d s=%d e=%d", mCount, sCount, eCount)
	}
	for i := range pub.CM {
		if len(pub.CM[i]) != mCount || len(pub.AS[i]) != sCount {
			return rowLayout{}, fmt.Errorf("PIOP: ragged trusted showing matrix row %d", i)
		}
	}
	x0Count, err := intGenISISX0LenFromPublic(pub)
	if err != nil {
		return rowLayout{}, err
	}
	if len(pub.B) != 3+x0Count {
		return rowLayout{}, fmt.Errorf("PIOP: trusted B length=%d want=%d", len(pub.B), 3+x0Count)
	}
	sigBound, err := intGenISISSignatureBoundFromPublic(pub)
	if err != nil {
		return rowLayout{}, err
	}
	shortSpec, err := intGenISISUShortnessSpecForOpts(ringQ.Modulus[0], sigBound, opts)
	if err != nil {
		return rowLayout{}, err
	}
	compression, err := intGenISISMSECompressionDescriptorForBound(opts.IntGenISISMSECompression, pub.BoundB)
	if err != nil {
		return rowLayout{}, err
	}
	rpp := int(ringQ.N) / opts.NCols
	if opts.NCols != prfInputTracePackWidth {
		return rowLayout{}, fmt.Errorf("PIOP: retained showing requires ncols=%d", prfInputTracePackWidth)
	}
	layoutKind := intGenISISShowingLayout
	layoutProjection := intGenISISReplayProjection

	cursor := 0
	uViewStart := -1
	uShortnessSourceRows := 0
	uShortnessStart := cursor
	cursor += uCount * rpp * shortSpec.L
	boundViewStart := cursor

	mViewStart, sViewStart, eViewStart := -1, -1, -1
	mCarrierStart, sCarrierStart, eCarrierStart := -1, -1, -1
	mCarrierCount, sCarrierCount, eCarrierCount := 0, 0, 0
	mCompressedSourceRows := 0
	if compression.Level > 0 {
		mCompressedSourceRows = rpp
		mCarrierStart = cursor
		mCarrierCount = intGenISISCompressedCarrierCount(rpp, compression.PackWidth)
		cursor += mCarrierCount
		sCarrierStart = cursor
		sCarrierCount = intGenISISCompressedCarrierCount(sCount*rpp, compression.PackWidth)
		cursor += sCarrierCount
		eCarrierStart = cursor
		eCarrierCount = intGenISISCompressedCarrierCount(eCount*rpp, compression.PackWidth)
		cursor += eCarrierCount
	} else {
		mViewStart = cursor
		cursor += rpp
		sViewStart = cursor
		cursor += sCount * rpp
		eViewStart = cursor
		cursor += eCount * rpp
	}
	muSigViewStart, x0ViewStart, x1ViewStart := -1, -1, -1
	muSigCarrierCount, x0CarrierCount, x1CarrierCount := 0, 0, 0
	if rpp%ternaryCarrierPackWidth != 0 || x0Count*rpp%ternaryCarrierPackWidth != 0 {
		return rowLayout{}, fmt.Errorf("PIOP: retained hash source rows are not pair-packable")
	}
	muSigCarrierStart := cursor
	muSigCarrierCount = rpp / ternaryCarrierPackWidth
	cursor += muSigCarrierCount
	x0CarrierStart := cursor
	x0CarrierCount = x0Count * rpp / ternaryCarrierPackWidth
	cursor += x0CarrierCount
	x1CarrierStart := cursor
	x1CarrierCount = rpp / ternaryCarrierPackWidth
	cursor += x1CarrierCount
	boundViewCount := cursor - boundViewStart

	yViewStart, yViewCount := -1, 0
	uHatStart, uHatCount, yHatStart, yHatCount := -1, 0, -1, 0
	muSigHatStart, muSigHatCount := -1, 0
	x0HatStart, x0HatCount := -1, 0
	x1HatStart := cursor
	x1HatCount := rpp
	cursor += x1HatCount
	zHatStart := cursor
	zHatCount := rpp
	cursor += zHatCount

	prfInputTraceLogical, prfInputTracePadding, prfInputTraceTagCount := 0, 0, 0
	prfInputTraceStart := cursor
	payload, perr := canonicalPRFInputTraceLayout(cursor, len(pub.Tag))
	if perr != nil {
		return rowLayout{}, perr
	}
	prfInputTraceRows := payload.PackedRows
	prfInputTraceLogical = payload.LogicalScalars
	prfInputTracePadding = payload.PaddingScalars
	prfInputTraceTagCount = len(pub.Tag)
	cursor += payload.PackedRows
	l := &intGenISISShowingRowLayout{
		LayoutKind:                  layoutKind,
		ReplayProjection:            layoutProjection,
		LinearHatSourceMode:         intGenISISLinearHatSourceMuX0AggregateFused,
		UStart:                      -1,
		UCount:                      uCount,
		MStart:                      -1,
		MCount:                      1,
		MAttrStart:                  -1,
		MAttrCount:                  1,
		KStart:                      -1,
		KCount:                      1,
		SStart:                      -1,
		SCount:                      sCount,
		EStart:                      -1,
		ECount:                      eCount,
		MuSigStart:                  muSigCarrierStart,
		MuSigCount:                  1,
		X0Start:                     x0CarrierStart,
		X0Count:                     x0Count,
		X1Start:                     x1CarrierStart,
		X1Count:                     1,
		ZStart:                      -1,
		ZCount:                      1,
		BoundViewStart:              boundViewStart,
		BoundViewCount:              boundViewCount,
		MSECompressionLevel:         compression.Level,
		MSECompressionPackWidth:     compression.PackWidth,
		MSECompressionAlphabet:      compression.Alphabet,
		MSECompressionDecodeDegree:  compression.DecodeDegree,
		MCarrierStart:               mCarrierStart,
		MCarrierCount:               mCarrierCount,
		MCompressedSourceRows:       mCompressedSourceRows,
		SCarrierStart:               sCarrierStart,
		SCarrierCount:               sCarrierCount,
		ECarrierStart:               eCarrierStart,
		ECarrierCount:               eCarrierCount,
		MSECarrierCount:             mCarrierCount + sCarrierCount + eCarrierCount,
		HashSourceCarrier:           true,
		HashCarrierPackWidth:        ternaryCarrierPackWidth,
		HashCarrierDecodeDegree:     ternaryCarrierAlphabet - 1,
		HashCarrierMembershipDegree: ternaryCarrierAlphabet,
		MuSigCarrierStart:           muSigCarrierStart,
		MuSigCarrierCount:           muSigCarrierCount,
		X0CarrierStart:              x0CarrierStart,
		X0CarrierCount:              x0CarrierCount,
		X1CarrierStart:              x1CarrierStart,
		X1CarrierCount:              x1CarrierCount,
		UViewStart:                  uViewStart,
		UShortnessStart:             uShortnessStart,
		UShortnessGroupCount:        uCount * rpp,
		UShortnessRowsPerGroup:      shortSpec.L,
		UShortnessEncoding:          shortSpec.EncodingID,
		UShortnessSourceViewStart:   uViewStart,
		UShortnessSourceViewRows:    uShortnessSourceRows,
		UShortnessExactBound:        int64(shortSpec.ExactBound),
		UShortnessProofMode:         intGenISISUShortnessMode,
		MViewStart:                  mViewStart,
		MAttrViewStart:              -1,
		KViewStart:                  -1,
		SViewStart:                  sViewStart,
		EViewStart:                  eViewStart,
		YViewStart:                  yViewStart,
		YViewCount:                  yViewCount,
		MuSigViewStart:              muSigViewStart,
		X0ViewStart:                 x0ViewStart,
		X1ViewStart:                 x1ViewStart,
		ZViewStart:                  -1,
		UHatStart:                   uHatStart,
		UHatCount:                   uHatCount,
		MHatStart:                   -1,
		SHatStart:                   -1,
		EHatStart:                   -1,
		YHatStart:                   yHatStart,
		YHatCount:                   yHatCount,
		MuSigHatStart:               muSigHatStart,
		MuSigHatCount:               muSigHatCount,
		X0HatStart:                  x0HatStart,
		X0HatCount:                  x0HatCount,
		WHatStart:                   -1,
		X1HatStart:                  x1HatStart,
		X1HatCount:                  x1HatCount,
		ZHatStart:                   zHatStart,
		ZHatCount:                   zHatCount,
		PRFInputTraceStart:          prfInputTraceStart,
		PRFInputTraceRows:           prfInputTraceRows,
		PRFInputTraceLogical:        prfInputTraceLogical,
		PRFInputTracePadding:        prfInputTracePadding,
		PRFInputTraceTagCount:       prfInputTraceTagCount,
		HatRowsPerPoly:              rpp,
		ViewRowsPerPoly:             rpp,
		CoreRowCount:                0,
	}
	return rowLayout{
		RingDegree:         int(ringQ.N),
		SigCount:           cursor,
		X0Len:              x0Count,
		HasExplicitBaseIdx: true,
		IntGenISISShowing:  l,
	}, nil
}

func validateIntGenISISProofEnvelope(proof *Proof, expectedLayout rowLayout, pub publicInputs, opts proofConfig) error {
	if proof == nil {
		return fmt.Errorf("PIOP: nil proof")
	}
	wantBinding, err := opts.protocolBinding()
	if err != nil {
		return err
	}
	gotBinding, err := proof.protocolBinding()
	if err != nil {
		return err
	}
	if gotBinding != wantBinding {
		return fmt.Errorf("PIOP: proof protocol identity does not match verifier options")
	}
	if proof.RingDegree != pub.RingDegree || proof.rowLayout.RingDegree != pub.RingDegree {
		return fmt.Errorf("PIOP: proof ring geometry does not match trusted ring degree %d", pub.RingDegree)
	}
	if proof.HashRelation != pub.HashRelation || proof.HashRelation != credential.HashRelationBBTran {
		return fmt.Errorf("PIOP: proof hash relation %q does not match trusted BB-tran relation", proof.HashRelation)
	}
	if proof.FixedTranscriptSize != opts.FixedTranscriptSize {
		return fmt.Errorf("PIOP: proof fixed-transcript flag does not match verifier options")
	}
	if proof.Lambda != opts.Lambda || proof.Kappa != opts.Kappa || proof.Theta != opts.Theta {
		return fmt.Errorf("PIOP: proof Fiat-Shamir parameters do not match verifier options")
	}
	wantFSOutputBits, err := resolveFSOutputBits(opts)
	if err != nil {
		return fmt.Errorf("PIOP: verifier Fiat-Shamir policy: %w", err)
	}
	if err := validateProtocolWidths(opts); err != nil {
		return fmt.Errorf("PIOP: verifier Fiat-Shamir policy: %w", err)
	}
	if err := validateAggregateROQueryBudget(opts); err != nil {
		return fmt.Errorf("PIOP: verifier Fiat-Shamir policy: %w", err)
	}
	if proof.FSOutputBits != wantFSOutputBits {
		return fmt.Errorf("PIOP: proof Fiat-Shamir output bits=%d want manifest-bound %d", proof.FSOutputBits, wantFSOutputBits)
	}
	if err := validateProofFSDigestWidths(proof); err != nil {
		return fmt.Errorf("PIOP: %w", err)
	}
	if len(proof.Salt) != fsSaltBytesForOpts(opts) {
		return fmt.Errorf("PIOP: proof salt width=%d want=%d", len(proof.Salt), fsSaltBytesForOpts(opts))
	}
	if proof.NColsUsed != opts.NCols || proof.PCSNColsUsed != opts.LVCSNCols || proof.LVCSNColsUsed != opts.LVCSNCols ||
		proof.NLeavesUsed != opts.NLeaves || proof.domainMode != domainModeExplicit {
		return fmt.Errorf("PIOP: proof PCS/domain tuple does not match verifier options")
	}
	if len(proof.Tail) != opts.Ell {
		return fmt.Errorf("PIOP: proof tail count=%d want ell=%d", len(proof.Tail), opts.Ell)
	}
	expectedRowDegree := opts.LVCSNCols + opts.Ell - 1
	if proof.RowDegreeBound != expectedRowDegree {
		return fmt.Errorf("PIOP: proof row_degree_bound=%d want verifier-derived %d", proof.RowDegreeBound, expectedRowDegree)
	}
	if !reflect.DeepEqual(proof.rowLayout, expectedLayout) {
		return fmt.Errorf("PIOP: proof row layout does not match the verifier-derived retained relation layout")
	}
	if proof.PCSOpening == nil {
		return fmt.Errorf("PIOP: proof is missing its authoritative retained PCS opening")
	}
	if err := validateOpeningRole(proof.PCSOpening, "main"); err != nil {
		return err
	}
	if proof.PCSOpening.Eta != opts.Eta || proof.PCSOpening.TapeBytes != decsTapeBitsForOptions(opts)/8 {
		return fmt.Errorf("PIOP: proof opening parameters do not match verifier options")
	}
	if len(proof.RootHash) != decsHashBitsForOptions(opts)/8 {
		return fmt.Errorf("PIOP: proof root width=%d want=%d", len(proof.RootHash), decsHashBitsForOptions(opts)/8)
	}
	if err := validateExpectedPCSGeometry(proof, expectedLayout.SigCount, opts); err != nil {
		return err
	}
	return nil
}

func validateExpectedPCSGeometry(proof *Proof, logicalRows int, opts proofConfig) error {
	blocks := ceilDiv(logicalRows, opts.LVCSNCols)
	replayRows := blocks * (opts.NCols + opts.Theta)
	shape, err := deriveSmallFieldMaskShape(proof.MaskDegreeBound, opts.LVCSNCols, opts.Theta)
	if err != nil {
		return fmt.Errorf("PIOP: derive verifier retained mask geometry: %w", err)
	}
	maskRows := opts.Rho * shape.RowsPerMask
	g := proof.pcsGeometry
	if g.Kind != pcsGeometryKindSmallFieldMatrix || g.SmallFieldSource != pcsGeometrySmallFieldSourceLiteralRows ||
		g.WitnessPackingCols != opts.NCols || g.PCSNCols != opts.LVCSNCols || g.Theta != opts.Theta || g.Ell != opts.Ell ||
		g.BlockCount != blocks || g.LogicalWitnessPolys != logicalRows || g.WitnessRows != replayRows ||
		g.ReplayWitnessRows != replayRows || g.MaskRows != maskRows || g.ShortnessTailOffset != 0 || g.ShortnessTailRows != 0 {
		return fmt.Errorf("PIOP: proof PCS geometry does not match the verifier-derived retained geometry")
	}
	if proof.MaskRowOffset != replayRows || proof.MaskRowCount != maskRows ||
		g.OracleLayout.Witness.Offset != 0 || g.OracleLayout.Witness.Count != replayRows ||
		g.OracleLayout.Mask.Offset != replayRows || g.OracleLayout.Mask.Count != maskRows {
		return fmt.Errorf("PIOP: proof oracle layout does not match the verifier-derived retained geometry")
	}
	return nil
}

package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func intGenISISUShortnessLayoutSpec(ringQ *ring.Ring, l *intGenISISShowingRowLayout, sigBound int64) (linfSpec, error) {
	if l == nil {
		return linfSpec{}, fmt.Errorf("missing IntGenISIS showing layout")
	}
	spec, err := intGenISISUShortnessSpecForOpts(ringQ.Modulus[0], sigBound, proofConfig{SigShortnessEncoding: credential.SigShortnessEncoding(l.UShortnessEncoding)})
	if err != nil {
		return linfSpec{}, err
	}
	expectedGroups := l.UCount * l.ViewRowsPerPoly
	if expectedGroups <= 0 {
		return linfSpec{}, fmt.Errorf("invalid IntGenISIS u shortness group count %d", expectedGroups)
	}
	if l.UShortnessStart < 0 {
		return linfSpec{}, fmt.Errorf("missing IntGenISIS u shortness rows")
	}
	if l.UShortnessGroupCount != expectedGroups {
		return linfSpec{}, fmt.Errorf("IntGenISIS u shortness groups=%d want %d", l.UShortnessGroupCount, expectedGroups)
	}
	if l.UShortnessRowsPerGroup != spec.L {
		return linfSpec{}, fmt.Errorf("IntGenISIS u shortness rows/group=%d want %d", l.UShortnessRowsPerGroup, spec.L)
	}
	if l.UShortnessEncoding != spec.EncodingID {
		return linfSpec{}, fmt.Errorf("IntGenISIS u shortness encoding=%q want %q", l.UShortnessEncoding, spec.EncodingID)
	}
	digitOnlyU := intGenISISProjectionUsesDigitOnlyU(l)
	if digitOnlyU {
		if l.UViewStart >= 0 {
			return linfSpec{}, fmt.Errorf("IntGenISIS digit-only U layout has U coefficient-view start=%d", l.UViewStart)
		}
		if l.UShortnessSourceViewStart >= 0 || l.UShortnessSourceViewRows != 0 {
			return linfSpec{}, fmt.Errorf("IntGenISIS digit-only U shortness source views start=%d rows=%d want absent", l.UShortnessSourceViewStart, l.UShortnessSourceViewRows)
		}
	} else if l.UShortnessSourceViewStart != l.UViewStart || l.UShortnessSourceViewRows != expectedGroups {
		return linfSpec{}, fmt.Errorf("IntGenISIS u shortness source views start=%d rows=%d want start=%d rows=%d", l.UShortnessSourceViewStart, l.UShortnessSourceViewRows, l.UViewStart, expectedGroups)
	}
	if l.UShortnessExactBound != int64(spec.ExactBound) {
		return linfSpec{}, fmt.Errorf("IntGenISIS u shortness exact bound=%d want %d", l.UShortnessExactBound, spec.ExactBound)
	}
	if l.UShortnessProofMode != intGenISISUShortnessMode {
		return linfSpec{}, fmt.Errorf("IntGenISIS u shortness mode=%q want %q", l.UShortnessProofMode, intGenISISUShortnessMode)
	}
	if l.BoundViewStart < l.UShortnessStart+l.UShortnessGroupCount*l.UShortnessRowsPerGroup {
		return linfSpec{}, fmt.Errorf("IntGenISIS bound views overlap u shortness rows")
	}
	return spec, nil
}

func intGenISISThetaBlockCoeff(ringQ *ring.Ring, p *ring.Poly, omega []uint64, block, blocks int, name string) ([]uint64, error) {
	coeff, err := thetaCoeffFromNTTBlock(ringQ, p, omega, block, blocks)
	if err != nil {
		return nil, fmt.Errorf("theta block %s[%d]: %w", name, block, err)
	}
	return coeff, nil
}

func intGenISISLinearHatSourceMode(l *intGenISISShowingRowLayout) string {
	if l == nil {
		return ""
	}
	return l.LinearHatSourceMode
}

type showingLayoutValidationState struct {
	rpp, rowCount                     int
	digitOnlyU, projectedUY, derivedY bool
	compressed                        bool
}

func validateIntGenISISShowingLayoutHeader(l *intGenISISShowingRowLayout, rowCount int) (showingLayoutValidationState, error) {
	var state showingLayoutValidationState
	if l == nil {
		return state, fmt.Errorf("missing IntGenISIS showing layout")
	}
	if l.LayoutKind != intGenISISShowingLayout {
		return state, fmt.Errorf("unsupported IntGenISIS showing layout %q", l.LayoutKind)
	}
	if projection := intGenISISProjectionModeFromLayout(l); projection != intGenISISReplayProjection {
		return state, fmt.Errorf("IntGenISIS showing layout requires replay projection %q, got %q", intGenISISReplayProjection, projection)
	}
	if l.CoreRowCount != 0 {
		return state, fmt.Errorf("IntGenISIS packed showing requires core_row_count=0, got %d", l.CoreRowCount)
	}
	if l.UCount <= 0 || l.MCount != 1 || l.MAttrCount != 1 || l.KCount != 1 || l.MuSigCount != 1 || l.X0Count <= 0 || l.X1Count != 1 || l.ZCount != 1 {
		return state, fmt.Errorf("invalid IntGenISIS showing row counts")
	}
	if l.ViewRowsPerPoly <= 0 {
		return state, fmt.Errorf("invalid IntGenISIS view rows/poly=%d", l.ViewRowsPerPoly)
	}
	if l.HatRowsPerPoly != l.ViewRowsPerPoly {
		return state, fmt.Errorf("IntGenISIS hat rows/poly=%d want %d", l.HatRowsPerPoly, l.ViewRowsPerPoly)
	}
	rpp := l.ViewRowsPerPoly
	if !l.HashSourceCarrier || l.HashCarrierPackWidth != ternaryCarrierPackWidth ||
		l.HashCarrierDecodeDegree != ternaryCarrierAlphabet-1 || l.HashCarrierMembershipDegree != ternaryCarrierAlphabet {
		return state, fmt.Errorf("invalid retained hash carrier metadata")
	}
	if l.MuSigViewStart >= 0 || l.X0ViewStart >= 0 || l.X1ViewStart >= 0 {
		return state, fmt.Errorf("retained layout must not contain raw mu_sig/x0/x1 source rows")
	}
	if l.MuSigCount*rpp%ternaryCarrierPackWidth != 0 || l.X0Count*rpp%ternaryCarrierPackWidth != 0 || l.X1Count*rpp%ternaryCarrierPackWidth != 0 ||
		l.MuSigCarrierCount != l.MuSigCount*rpp/ternaryCarrierPackWidth ||
		l.X0CarrierCount != l.X0Count*rpp/ternaryCarrierPackWidth ||
		l.X1CarrierCount != l.X1Count*rpp/ternaryCarrierPackWidth {
		return state, fmt.Errorf("retained hash carrier counts mismatch")
	}
	if l.X0CarrierStart != l.MuSigCarrierStart+l.MuSigCarrierCount || l.X1CarrierStart != l.X0CarrierStart+l.X0CarrierCount {
		return state, fmt.Errorf("retained hash carriers are not canonical contiguous groups")
	}
	payload, err := canonicalPRFInputTraceLayout(l.PRFInputTraceStart, l.PRFInputTraceTagCount)
	if err != nil {
		return state, err
	}
	if l.PRFInputTraceRows != payload.PackedRows || l.PRFInputTraceLogical != payload.LogicalScalars || l.PRFInputTracePadding != payload.PaddingScalars {
		return state, fmt.Errorf("retained PRF input-trace geometry mismatch")
	}
	compressed := l.MSECompressionLevel > 0
	if compressed {
		desc, err := intGenISISMSECompressionDescriptorForBound(l.MSECompressionLevel, intGenISISTernaryBound)
		if err != nil {
			return state, err
		}
		if l.MSECompressionPackWidth != desc.PackWidth || l.MSECompressionAlphabet != desc.Alphabet || l.MSECompressionDecodeDegree != desc.DecodeDegree {
			return state, fmt.Errorf("IntGenISIS M/s/e compression metadata mismatch level=%d pack=%d alphabet=%d decode_degree=%d",
				l.MSECompressionLevel, l.MSECompressionPackWidth, l.MSECompressionAlphabet, l.MSECompressionDecodeDegree)
		}
		if l.MCompressedSourceRows != l.MCount*rpp {
			return state, fmt.Errorf("IntGenISIS compressed M source rows=%d want %d", l.MCompressedSourceRows, l.MCount*rpp)
		}
		if l.MCarrierCount != intGenISISCompressedCarrierCount(l.MCompressedSourceRows, desc.PackWidth) ||
			l.SCarrierCount != intGenISISCompressedCarrierCount(l.SCount*rpp, desc.PackWidth) ||
			l.ECarrierCount != intGenISISCompressedCarrierCount(l.ECount*rpp, desc.PackWidth) {
			return state, fmt.Errorf("IntGenISIS compressed carrier counts mismatch")
		}
		if l.MSECarrierCount != l.MCarrierCount+l.SCarrierCount+l.ECarrierCount {
			return state, fmt.Errorf("IntGenISIS mse carrier count=%d want %d", l.MSECarrierCount, l.MCarrierCount+l.SCarrierCount+l.ECarrierCount)
		}
	} else if l.MSECompressionPackWidth > 0 && l.MSECompressionPackWidth != 1 {
		return state, fmt.Errorf("IntGenISIS uncompressed M/s/e has pack width %d", l.MSECompressionPackWidth)
	}
	return showingLayoutValidationState{
		rpp: rpp, rowCount: rowCount,
		digitOnlyU:  intGenISISProjectionUsesDigitOnlyU(l),
		projectedUY: intGenISISProjectionUsesProjectedUYHat(l),
		derivedY:    intGenISISProjectionDerivesYView(l),
		compressed:  compressed,
	}, nil
}

func validateIntGenISISShowingPackedLayout(l *intGenISISShowingRowLayout, rowCount int) error {
	state, err := validateIntGenISISShowingLayoutHeader(l, rowCount)
	if err != nil {
		return err
	}
	rpp := state.rpp
	digitOnlyU, projectedUY, derivedYView := state.digitOnlyU, state.projectedUY, state.derivedY
	compressed := state.compressed
	check := func(name string, start, count int) error {
		if start < 0 || count <= 0 {
			return fmt.Errorf("missing IntGenISIS %s rows start=%d count=%d", name, start, count)
		}
		if start+count > state.rowCount {
			return fmt.Errorf("IntGenISIS %s rows [%d,%d) exceed rows=%d", name, start, start+count, state.rowCount)
		}
		return nil
	}
	required := []struct {
		name  string
		start int
		count int
	}{
		{"Z hat", l.ZHatStart, l.ZHatCount},
		{"x1 hat", l.X1HatStart, l.X1HatCount},
	}
	linearHatMode := intGenISISLinearHatSourceMode(l)
	required = append(required,
		struct {
			name  string
			start int
			count int
		}{"mu_sig retained carrier", l.MuSigCarrierStart, l.MuSigCarrierCount},
		struct {
			name  string
			start int
			count int
		}{"x0 retained carrier", l.X0CarrierStart, l.X0CarrierCount},
		struct {
			name  string
			start int
			count int
		}{"x1 retained carrier", l.X1CarrierStart, l.X1CarrierCount},
		struct {
			name  string
			start int
			count int
		}{"PRF input-trace retained", l.PRFInputTraceStart, l.PRFInputTraceRows},
	)
	if l.WHatStart >= 0 || l.WHatCount != 0 {
		return fmt.Errorf("IntGenISIS bounded BB-tran must not commit W hats, got start=%d count=%d", l.WHatStart, l.WHatCount)
	}
	if digitOnlyU {
		if l.UViewStart >= 0 {
			return fmt.Errorf("IntGenISIS digit-only U layout must not commit U coefficient-view rows, got start=%d", l.UViewStart)
		}
		if l.UShortnessSourceViewStart >= 0 || l.UShortnessSourceViewRows != 0 {
			return fmt.Errorf("IntGenISIS digit-only U layout must not use U shortness source rows start=%d rows=%d", l.UShortnessSourceViewStart, l.UShortnessSourceViewRows)
		}
	} else {
		required = append(required, struct {
			name  string
			start int
			count int
		}{"u coefficient-view", l.UViewStart, l.UCount * rpp})
	}
	if derivedYView {
		if l.YViewStart >= 0 || l.YViewCount != 0 {
			return fmt.Errorf("IntGenISIS retained projected showing must not commit Y coefficient-view rows start=%d count=%d", l.YViewStart, l.YViewCount)
		}
	} else {
		required = append(required, struct {
			name  string
			start int
			count int
		}{"Y coefficient-view", l.YViewStart, l.YViewCount})
	}
	if projectedUY {
		for _, part := range []struct {
			name  string
			start int
			count int
		}{
			{"u hat", l.UHatStart, l.UHatCount},
			{"Y hat", l.YHatStart, l.YHatCount},
		} {
			if part.start >= 0 || part.count != 0 {
				return fmt.Errorf("IntGenISIS projected showing must not commit %s rows start=%d count=%d", part.name, part.start, part.count)
			}
		}
	} else {
		required = append(required,
			struct {
				name  string
				start int
				count int
			}{"u hat", l.UHatStart, l.UHatCount},
			struct {
				name  string
				start int
				count int
			}{"Y hat", l.YHatStart, l.YHatCount},
		)
	}
	for _, part := range []struct {
		name  string
		start int
		count int
	}{
		{"M hat", l.MHatStart, l.MHatCount},
		{"s hat", l.SHatStart, l.SHatCount},
		{"e hat", l.EHatStart, l.EHatCount},
	} {
		if part.start >= 0 || part.count != 0 {
			return fmt.Errorf("IntGenISIS Y-linear showing must not use %s rows start=%d count=%d", part.name, part.start, part.count)
		}
	}
	if compressed {
		required = append(required,
			struct {
				name  string
				start int
				count int
			}{"M compressed carrier", l.MCarrierStart, l.MCarrierCount},
			struct {
				name  string
				start int
				count int
			}{"s compressed carrier", l.SCarrierStart, l.SCarrierCount},
			struct {
				name  string
				start int
				count int
			}{"e compressed carrier", l.ECarrierStart, l.ECarrierCount},
		)
	} else {
		required = append(required,
			struct {
				name  string
				start int
				count int
			}{"M coefficient-view", l.MViewStart, l.MCount * rpp},
			struct {
				name  string
				start int
				count int
			}{"s coefficient-view", l.SViewStart, l.SCount * rpp},
			struct {
				name  string
				start int
				count int
			}{"e coefficient-view", l.EViewStart, l.ECount * rpp},
		)
	}
	for _, part := range required {
		if err := check(part.name, part.start, part.count); err != nil {
			return err
		}
	}
	if linearHatMode != intGenISISLinearHatSourceMuX0AggregateFused {
		return fmt.Errorf("unsupported IntGenISIS linear hat source mode %q", linearHatMode)
	}
	if !projectedUY {
		return fmt.Errorf("IntGenISIS %q requires the strict projected showing relation", linearHatMode)
	}
	for _, part := range []struct {
		name  string
		start int
		count int
	}{
		{"mu_sig", l.MuSigHatStart, l.MuSigHatCount},
		{"x0", l.X0HatStart, l.X0HatCount},
	} {
		if part.start >= 0 || part.count != 0 {
			return fmt.Errorf("IntGenISIS %q must not materialize %s hats start=%d count=%d", linearHatMode, part.name, part.start, part.count)
		}
	}
	for _, part := range []struct {
		name  string
		start int
	}{
		{"m coefficient-view", l.MAttrViewStart},
		{"k coefficient-view", l.KViewStart},
		{"Z coefficient-view", l.ZViewStart},
	} {
		if part.start >= 0 {
			return fmt.Errorf("IntGenISIS compact showing does not use %s rows, got start=%d", part.name, part.start)
		}
	}
	if compressed {
		for _, part := range []struct {
			name  string
			start int
		}{
			{"M coefficient-view", l.MViewStart},
			{"s coefficient-view", l.SViewStart},
			{"e coefficient-view", l.EViewStart},
		} {
			if part.start >= 0 {
				return fmt.Errorf("IntGenISIS compressed showing does not use raw %s rows, got start=%d", part.name, part.start)
			}
		}
	}
	expectedHatCounts := map[string][2]int{
		"Z":  {l.ZHatCount, l.ZCount * rpp},
		"x1": {l.X1HatCount, l.X1Count * rpp},
	}
	if !projectedUY {
		expectedHatCounts["u"] = [2]int{l.UHatCount, l.UCount * rpp}
		expectedHatCounts["Y"] = [2]int{l.YHatCount, rpp}
	}
	for name, counts := range expectedHatCounts {
		if counts[0] != counts[1] {
			return fmt.Errorf("IntGenISIS %s hat rows=%d want %d", name, counts[0], counts[1])
		}
	}
	if !derivedYView && l.YViewCount != rpp {
		return fmt.Errorf("IntGenISIS Y coefficient-view rows=%d want %d", l.YViewCount, rpp)
	}
	return nil
}

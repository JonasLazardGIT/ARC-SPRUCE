package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func (cfg *intGenISISShowingReplayConfig) CoreEvaluator() constraintEvaluator {
	return func(evalIdx uint64, rows []uint64) ([]uint64, []uint64, error) {
		if cfg == nil || cfg.Ring == nil {
			return nil, nil, fmt.Errorf("nil IntGenISIS showing replay config")
		}
		ptIdx := int(evalIdx)
		if ptIdx < 0 || ptIdx >= len(cfg.DomainPoints) {
			return nil, nil, fmt.Errorf("IntGenISIS showing eval idx %d out of range (|E|=%d)", ptIdx, len(cfg.DomainPoints))
		}
		q := cfg.Ring.Modulus[0]
		x := cfg.DomainPoints[ptIdx] % q
		getRow := func(idx int) (uint64, error) {
			if idx < 0 || idx >= len(rows) {
				return 0, fmt.Errorf("row idx %d out of range (rows=%d)", idx, len(rows))
			}
			return rows[idx] % q, nil
		}
		evalTheta := func(coeff []uint64) uint64 {
			if len(coeff) == 0 {
				return 0
			}
			return evalPoly(coeff, x, q) % q
		}
		l := cfg.Layout
		if !intGenISISProjectionUsesProjectedUYHat(&l) ||
			!intGenISISProjectionDerivesYView(&l) ||
			!intGenISISProjectionUsesDigitOnlyU(&l) {
			return nil, nil, fmt.Errorf("unsupported IntGenISIS showing replay projection %q", l.ReplayProjection)
		}
		shortnessPerGroup := intGenISISShortnessConstraintsPerGroup(cfg.Shortness, true)
		fpar := make([]uint64, 0, l.ViewRowsPerPoly+len(cfg.BoundRows)+l.UShortnessGroupCount*shortnessPerGroup)
		for block := 0; block < l.ViewRowsPerPoly; block++ {
			z, err := getRow(l.ZHatStart + block)
			if err != nil {
				return nil, nil, err
			}

			x1, err := cfg.evalX1HatF(getRow, block)
			if err != nil {
				return nil, nil, err
			}
			inv := modSub(evalTheta(cfg.BCoeff[len(cfg.BCoeff)-1][block]), x1, q)
			inv = modMul(inv, z, q)
			inv = modSub(inv, 1%q, q)
			fpar = append(fpar, inv)

		}
		for i, idx := range cfg.BoundRows {
			row, err := getRow(idx)
			if err != nil {
				return nil, nil, err
			}
			if i >= len(cfg.BoundPolys) {
				return nil, nil, fmt.Errorf("missing IntGenISIS bound polynomial %d", i)
			}
			fpar = append(fpar, intGenISISEvalMembership(q, cfg.BoundPolys[i], row))
		}
		for group := 0; group < l.UShortnessGroupCount; group++ {
			if cfg.Shortness.L > 5 {
				return nil, nil, fmt.Errorf("unsupported shortness digit count %d", cfg.Shortness.L)
			}
			var digits [5]uint64
			for lane := 0; lane < cfg.Shortness.L; lane++ {
				digit, err := getRow(l.UShortnessStart + group*l.UShortnessRowsPerGroup + lane)
				if err != nil {
					return nil, nil, err
				}
				digits[lane] = digit
			}
			for lane := 0; lane < cfg.Shortness.L; lane++ {
				fpar = append(fpar, intGenISISEvalMembership(q, cfg.Shortness.PDi[lane], digits[lane]))
			}
			guard, err := evaluateLinfTailGuardF(cfg.Shortness, digits[:cfg.Shortness.L])
			if err != nil {
				return nil, nil, err
			}
			fpar = append(fpar, guard)
		}
		fagg := make([]uint64, 0)
		if cfg.PRFInputTrace != nil {
			_, prfVals, err := cfg.PRFInputTrace.Evaluator(cfg.DomainPoints)(evalIdx, rows)
			if err != nil {
				return nil, nil, err
			}
			fagg = append(fagg, prfVals...)
		}
		projectedVals, err := cfg.evalProjectedSignatureF(x, getRow)
		if err != nil {
			return nil, nil, err
		}
		fagg = append(fagg, projectedVals...)
		for _, bridge := range cfg.bridgeSpecs() {
			for comp := 0; comp < bridge.components; comp++ {
				for block := 0; block < l.ViewRowsPerPoly; block++ {
					hat, err := getRow(bridge.hat + comp*l.ViewRowsPerPoly + block)
					if err != nil {
						return nil, nil, err
					}
					for lane := 0; lane < len(cfg.BridgeBasis.LagrangeBasis); lane++ {
						t := block*len(cfg.BridgeBasis.LagrangeBasis) + lane
						left := uint64(0)
						for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
							var source uint64
							if bridge.compressed {
								pack := l.MSECompressionPackWidth
								decodePolys := cfg.MSECompression.DecodePolys
								if l.HashSourceCarrier && (bridge.name == "mu_sig" || bridge.name == "x0" || bridge.name == "x1") {
									pack = l.HashCarrierPackWidth
									decodePolys = cfg.HashCompression.DecodePolys
								}
								local := comp*l.ViewRowsPerPoly + srcBlock
								carrier, err := getRow(bridge.source + local/pack)
								if err != nil {
									return nil, nil, err
								}
								lane := local % pack
								if lane < 0 || lane >= len(decodePolys) {
									return nil, nil, fmt.Errorf("compressed %s decode lane=%d outside lanes=%d", bridge.name, lane, len(decodePolys))
								}
								source = evalPoly(decodePolys[lane], carrier, q) % q
							} else {
								var err error
								source, err = getRow(bridge.source + comp*l.ViewRowsPerPoly + srcBlock)
								if err != nil {
									return nil, nil, err
								}
							}
							h := evalPoly(cfg.BridgeBasis.TransformH[t], x, q) % q
							scale := cfg.BridgeBasis.BlockFactors[t][srcBlock] % q
							left = modAdd(left, modMul(scale, modMul(h, source, q), q), q)
						}
						right := modMul(evalPoly(cfg.BridgeBasis.LagrangeBasis[lane], x, q), hat, q)
						fagg = append(fagg, modSub(left, right, q))
					}
				}
			}
		}
		return fpar, fagg, nil
	}
}

type preparedShowingKEvaluator struct {
	cfg            *intGenISISShowingReplayConfig
	field          *kf.Field
	parallel       []kf.Elem
	aggregate      []kf.Elem
	runtimeScratch *intGenISISShowingKIntoScratch
	prfEval        kConstraintEvaluator
	prfInto        *prfInputTraceKIntoEvaluator
}

type showingKEvaluation struct {
	prepared      *preparedShowingKEvaluator
	e             kf.Elem
	rows          []kf.Elem
	layout        intGenISISShowingRowLayout
	basePoint     uint64
	embeddedPoint bool
	parallel      []kf.Elem
	parallelCount int
	aggregate     []kf.Elem
	temps         []kf.Elem
}

func (cfg *intGenISISShowingReplayConfig) coreKEvaluator(K *kf.Field, preparedFpar, preparedFagg []kf.Elem, runtimeScratch *intGenISISShowingKIntoScratch) (kConstraintEvaluator, error) {
	if cfg == nil || cfg.Ring == nil {
		return nil, fmt.Errorf("nil IntGenISIS showing replay config")
	}
	if K == nil {
		return nil, fmt.Errorf("nil K field")
	}
	l := cfg.Layout
	if !intGenISISProjectionUsesProjectedUYHat(&l) ||
		!intGenISISProjectionDerivesYView(&l) ||
		!intGenISISProjectionUsesDigitOnlyU(&l) {
		return nil, fmt.Errorf("unsupported IntGenISIS showing replay projection %q", l.ReplayProjection)
	}
	var prfEval kConstraintEvaluator
	var prfInto *prfInputTraceKIntoEvaluator
	if cfg.PRFInputTrace != nil {
		if runtimeScratch != nil {
			prfInto = runtimeScratch.prfEvaluator
			if prfInto == nil || runtimeScratch.prfScratch == nil {
				return nil, fmt.Errorf("missing prepared PRF input-trace K evaluator")
			}
		} else {
			var err error
			prfEval, err = cfg.PRFInputTrace.KEvaluator(K)
			if err != nil {
				return nil, err
			}
		}
	}
	prepared := &preparedShowingKEvaluator{
		cfg:            cfg,
		field:          K,
		parallel:       preparedFpar,
		aggregate:      preparedFagg,
		runtimeScratch: runtimeScratch,
		prfEval:        prfEval,
		prfInto:        prfInto,
	}
	return prepared.evaluate, nil
}

func newShowingKEvaluation(prepared *preparedShowingKEvaluator, e kf.Elem, rows []kf.Elem) *showingKEvaluation {
	cfg := prepared.cfg
	field := prepared.field
	layout := cfg.Layout
	basePoint, embeddedPoint := embeddedFqValue(field, e)
	shortnessPerGroup := intGenISISShortnessConstraintsPerGroup(cfg.Shortness, true)
	parallelCapacity := 1 + 2*layout.ViewRowsPerPoly + len(cfg.BoundRows) + layout.UShortnessGroupCount*shortnessPerGroup
	parallel := prepared.parallel
	if len(parallel) == 0 {
		parallel = makeKElementBuffer(parallelCapacity, field.Theta)
	}
	temps := makeKElementBuffer(3, field.Theta)
	if prepared.runtimeScratch != nil {
		temps = prepared.runtimeScratch.coreTemps
	}
	return &showingKEvaluation{
		prepared: prepared, e: e, rows: rows, layout: layout,
		basePoint: basePoint, embeddedPoint: embeddedPoint,
		parallel: parallel, aggregate: prepared.aggregate[:0], temps: temps,
	}
}

func (evaluation *showingKEvaluation) getRow(idx int) (kf.Elem, error) {
	if idx < 0 || idx >= len(evaluation.rows) {
		return kf.Elem{}, fmt.Errorf("row idx %d out of range (rows=%d)", idx, len(evaluation.rows))
	}
	return evaluation.rows[idx], nil
}

func (evaluation *showingKEvaluation) evalThetaInto(dst *kf.Elem, coeff []uint64) {
	field := evaluation.prepared.field
	if len(coeff) == 0 {
		field.ZeroInto(dst)
		return
	}
	if evaluation.embeddedPoint {
		field.EmbedFInto(dst, evalPoly(coeff, evaluation.basePoint, field.Q))
		return
	}
	field.EvalFPolyAtKInto(dst, coeff, evaluation.e)
}

func (evaluation *showingKEvaluation) appendInverseConstraints() error {
	cfg := evaluation.prepared.cfg
	field := evaluation.prepared.field
	for block := 0; block < evaluation.layout.ViewRowsPerPoly; block++ {
		z, err := evaluation.getRow(evaluation.layout.ZHatStart + block)
		if err != nil {
			return err
		}
		x1, err := cfg.evalX1HatK(field, evaluation.getRow, block)
		if err != nil {
			return err
		}
		inverse := &evaluation.parallel[evaluation.parallelCount]
		evaluation.parallelCount++
		evaluation.evalThetaInto(inverse, cfg.BCoeff[len(cfg.BCoeff)-1][block])
		field.SubInto(inverse, *inverse, x1)
		field.MulInto(inverse, *inverse, z)
		inverse.Limb[0] = modSub(inverse.Limb[0], 1%cfg.Ring.Modulus[0], field.Q)
	}
	return nil
}

func (evaluation *showingKEvaluation) appendBoundConstraints() error {
	cfg := evaluation.prepared.cfg
	field := evaluation.prepared.field
	for i, idx := range cfg.BoundRows {
		row, err := evaluation.getRow(idx)
		if err != nil {
			return err
		}
		if i >= len(cfg.BoundPolys) {
			return fmt.Errorf("missing IntGenISIS bound polynomial %d", i)
		}
		value := &evaluation.parallel[evaluation.parallelCount]
		evaluation.parallelCount++
		field.EvalFPolyAtKInto(value, cfg.BoundPolys[i], row)
	}
	return nil
}

func (evaluation *showingKEvaluation) appendShortnessConstraints() error {
	cfg := evaluation.prepared.cfg
	field := evaluation.prepared.field
	if cfg.Shortness.L > 5 || len(evaluation.temps) < 2 {
		return fmt.Errorf("unsupported shortness digit or scratch count")
	}
	for group := 0; group < evaluation.layout.UShortnessGroupCount; group++ {
		var digits [5]kf.Elem
		for lane := 0; lane < cfg.Shortness.L; lane++ {
			rowIndex := evaluation.layout.UShortnessStart + group*evaluation.layout.UShortnessRowsPerGroup + lane
			digit, err := evaluation.getRow(rowIndex)
			if err != nil {
				return err
			}
			digits[lane] = digit
			value := &evaluation.parallel[evaluation.parallelCount]
			evaluation.parallelCount++
			field.EvalFPolyAtKInto(value, cfg.Shortness.PDi[lane], digit)
		}
		value := &evaluation.parallel[evaluation.parallelCount]
		evaluation.parallelCount++
		if err := evaluateLinfTailGuardKInto(field, value, &evaluation.temps[0], &evaluation.temps[1], cfg.Shortness, digits[:cfg.Shortness.L]); err != nil {
			return err
		}
	}
	return nil
}

func (evaluation *showingKEvaluation) appendAggregate(value kf.Elem) {
	prepared := evaluation.prepared
	if len(prepared.aggregate) == 0 {
		evaluation.aggregate = append(evaluation.aggregate, value)
		return
	}
	if len(evaluation.aggregate) >= cap(evaluation.aggregate) {
		panic("IntGenISIS prepared aggregate constraint storage exhausted")
	}
	evaluation.aggregate = evaluation.aggregate[:len(evaluation.aggregate)+1]
	prepared.field.SetInto(&evaluation.aggregate[len(evaluation.aggregate)-1], value)
}

func (evaluation *showingKEvaluation) appendPRFConstraints() error {
	prepared := evaluation.prepared
	if prepared.prfInto != nil {
		if len(evaluation.aggregate)+prepared.prfInto.AggregateCount > cap(evaluation.aggregate) {
			return fmt.Errorf("IntGenISIS prepared PRF aggregate constraint storage exhausted")
		}
		start := len(evaluation.aggregate)
		evaluation.aggregate = evaluation.aggregate[:start+prepared.prfInto.AggregateCount]
		return prepared.prfInto.EvalInto(
			evaluation.e, evaluation.rows, evaluation.aggregate[start:], prepared.runtimeScratch.prfScratch,
		)
	}
	if prepared.prfEval == nil {
		return nil
	}
	_, values, err := prepared.prfEval(evaluation.e, evaluation.rows)
	if err != nil {
		return err
	}
	for i := range values {
		evaluation.appendAggregate(values[i])
	}
	return nil
}

func (evaluation *showingKEvaluation) appendProjectedSignatureConstraints() error {
	prepared := evaluation.prepared
	var scratch *intGenISISProjectedKScratch
	if prepared.runtimeScratch != nil {
		scratch = prepared.runtimeScratch.projected
	}
	values, err := prepared.cfg.evalProjectedSignatureKWithScratch(
		prepared.field, evaluation.e, evaluation.getRow, scratch,
	)
	if err != nil {
		return err
	}
	for i := range values {
		evaluation.appendAggregate(values[i])
	}
	return nil
}

func (prepared *preparedShowingKEvaluator) evaluate(e kf.Elem, rows []kf.Elem) ([]kf.Elem, []kf.Elem, error) {
	evaluation := newShowingKEvaluation(prepared, e, rows)
	if err := evaluation.appendInverseConstraints(); err != nil {
		return nil, nil, err
	}
	if err := evaluation.appendBoundConstraints(); err != nil {
		return nil, nil, err
	}
	if err := evaluation.appendShortnessConstraints(); err != nil {
		return nil, nil, err
	}
	if err := evaluation.appendPRFConstraints(); err != nil {
		return nil, nil, err
	}
	if err := evaluation.appendProjectedSignatureConstraints(); err != nil {
		return nil, nil, err
	}
	cfg := prepared.cfg
	K := prepared.field
	l := evaluation.layout
	basePoint := evaluation.basePoint
	embeddedPoint := evaluation.embeddedPoint
	runtimeScratch := prepared.runtimeScratch
	preparedFagg := prepared.aggregate
	fagg := evaluation.aggregate
	temps := evaluation.temps
	getRow := evaluation.getRow
	var bridgeSpecs []intGenISISShowingBridgeSpec
	if runtimeScratch != nil {
		bridgeSpecs = runtimeScratch.bridgeSpecs
	} else {
		bridgeSpecs = cfg.bridgeSpecs()
	}
	bridgeLanes := len(cfg.BridgeBasis.LagrangeBasis)
	bridgeTotal := l.ViewRowsPerPoly * bridgeLanes
	var bridgeTransformK, bridgeLagrangeK []kf.Elem
	var bridgeTransformF, bridgeLagrangeF []uint64
	if embeddedPoint {
		if runtimeScratch != nil {
			bridgeTransformF = runtimeScratch.bridgeTransformF
			bridgeLagrangeF = runtimeScratch.bridgeLagrangeF
		} else {
			bridgeTransformF = make([]uint64, bridgeTotal)
			bridgeLagrangeF = make([]uint64, bridgeLanes)
		}
		for i := range bridgeTransformF {
			bridgeTransformF[i] = evalPoly(cfg.BridgeBasis.TransformH[i], basePoint, K.Q) % K.Q
		}
		for i := range bridgeLagrangeF {
			bridgeLagrangeF[i] = evalPoly(cfg.BridgeBasis.LagrangeBasis[i], basePoint, K.Q) % K.Q
		}
	} else {
		if runtimeScratch != nil {
			bridgeTransformK = runtimeScratch.bridgeTransformK
			bridgeLagrangeK = runtimeScratch.bridgeLagrangeK
		} else {
			bridgeTransformK = makeKElementBuffer(bridgeTotal, K.Theta)
			bridgeLagrangeK = makeKElementBuffer(bridgeLanes, K.Theta)
		}
		for i := range bridgeTransformK {
			K.EvalFPolyAtKInto(&bridgeTransformK[i], cfg.BridgeBasis.TransformH[i], e)
		}
		for i := range bridgeLagrangeK {
			K.EvalFPolyAtKInto(&bridgeLagrangeK[i], cfg.BridgeBasis.LagrangeBasis[i], e)
		}
	}
	bridgeValueCount := 0
	for _, bridge := range bridgeSpecs {
		bridgeValueCount += bridge.components * l.ViewRowsPerPoly * bridgeLanes
	}
	var bridgeValues []kf.Elem
	if len(preparedFagg) > 0 {
		if len(fagg)+bridgeValueCount > cap(fagg) {
			return nil, nil, fmt.Errorf("prepared aggregate storage=%d smaller than required=%d", cap(fagg), len(fagg)+bridgeValueCount)
		}
		bridgeValues = preparedFagg[len(fagg) : len(fagg)+bridgeValueCount]
	} else {
		bridgeValues = makeKElementBuffer(bridgeValueCount, K.Theta)
	}
	bridgeValuePos := 0
	for _, bridge := range bridgeSpecs {
		// A source lane depends on this K point but not on the output
		// block/lane. Decode it once instead of once per bridge equation.
		var sources [][]kf.Elem
		if runtimeScratch != nil {
			sources = runtimeScratch.bridgeSources[:bridge.components]
		} else {
			sources = makeKElementMatrixBuffer(bridge.components, l.ViewRowsPerPoly, K.Theta)
		}
		for comp := 0; comp < bridge.components; comp++ {
			for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
				if bridge.compressed {
					pack := l.MSECompressionPackWidth
					decodePolys := cfg.MSECompression.DecodePolys
					if l.HashSourceCarrier && (bridge.name == "mu_sig" || bridge.name == "x0" || bridge.name == "x1") {
						pack = l.HashCarrierPackWidth
						decodePolys = cfg.HashCompression.DecodePolys
					}
					local := comp*l.ViewRowsPerPoly + srcBlock
					carrier, err := getRow(bridge.source + local/pack)
					if err != nil {
						return nil, nil, err
					}
					lane := local % pack
					if lane < 0 || lane >= len(decodePolys) {
						return nil, nil, fmt.Errorf("compressed %s decode lane=%d outside lanes=%d", bridge.name, lane, len(decodePolys))
					}
					K.EvalFPolyAtKInto(&sources[comp][srcBlock], decodePolys[lane], carrier)
				} else {
					source, err := getRow(bridge.source + comp*l.ViewRowsPerPoly + srcBlock)
					if err != nil {
						return nil, nil, err
					}
					K.SetInto(&sources[comp][srcBlock], source)
				}
			}
		}
		for comp := 0; comp < bridge.components; comp++ {
			for block := 0; block < l.ViewRowsPerPoly; block++ {
				hat, err := getRow(bridge.hat + comp*l.ViewRowsPerPoly + block)
				if err != nil {
					return nil, nil, err
				}
				for lane := 0; lane < bridgeLanes; lane++ {
					t := block*bridgeLanes + lane
					weighted := &temps[0]
					K.LinearCombinationBaseInto(weighted, sources[comp], cfg.BridgeBasis.BlockFactors[t])
					left := &bridgeValues[bridgeValuePos]
					bridgeValuePos++
					right := &temps[1]
					if embeddedPoint {
						K.ScaleBaseInto(left, *weighted, bridgeTransformF[t])
						K.ScaleBaseInto(right, hat, bridgeLagrangeF[lane])
					} else {
						K.MulInto(left, bridgeTransformK[t], *weighted)
						K.MulInto(right, bridgeLagrangeK[lane], hat)
					}
					K.SubInto(left, *left, *right)
				}
			}
		}
	}
	if len(preparedFagg) > 0 {
		fagg = preparedFagg[:len(fagg)+len(bridgeValues)]
	} else {
		fagg = append(fagg, bridgeValues...)
	}
	return evaluation.parallel[:evaluation.parallelCount], fagg, nil
}

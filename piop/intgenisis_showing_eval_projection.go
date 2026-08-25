package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

func (cfg *intGenISISShowingReplayConfig) evalYLinearSourceKInto(K *kf.Field, dst *kf.Elem, term intGenISISYLinearTermCache, comp, srcBlock int, getRow func(int) (kf.Elem, error)) error {
	if cfg == nil {
		return fmt.Errorf("nil IntGenISIS showing replay config")
	}
	l := cfg.Layout
	if term.Compressed {
		pack := l.MSECompressionPackWidth
		local := comp*l.ViewRowsPerPoly + srcBlock
		carrier, err := getRow(term.Source + local/pack)
		if err != nil {
			return err
		}
		lane := local % pack
		if lane < 0 || lane >= len(cfg.MSECompression.DecodePolys) {
			return fmt.Errorf("compressed %s decode lane=%d outside lanes=%d", term.Name, lane, len(cfg.MSECompression.DecodePolys))
		}
		K.EvalFPolyAtKInto(dst, cfg.MSECompression.DecodePolys[lane], carrier)
		return nil
	}
	row, err := getRow(term.Source + comp*l.ViewRowsPerPoly + srcBlock)
	if err != nil {
		return err
	}
	K.SetInto(dst, row)
	return nil
}

func (cfg *intGenISISShowingReplayConfig) evalX1HatK(K *kf.Field, getRow func(int) (kf.Elem, error), block int) (kf.Elem, error) {
	if cfg == nil {
		return K.Zero(), fmt.Errorf("nil IntGenISIS showing replay config")
	}
	row, err := intGenISISX1HatRow(&cfg.Layout, block)
	if err != nil {
		return K.Zero(), err
	}
	return getRow(row)
}

// intGenISISProjectedKScratch owns every temporary used by the projected
// signature evaluator. The semantic-Q worker creates one instance and reuses
// it for every embedded interpolation point. Fallback callers may create
// a one-shot instance; returned elements keep their backing storage alive.
type intGenISISProjectedKScratch struct {
	theta        int
	elements     []kf.Elem
	matrixRows   [][]kf.Elem
	baseValues   []uint64
	elementPos   int
	matrixRowPos int
	baseValuePos int
}

func newIntGenISISProjectedKScratch(cfg *intGenISISShowingReplayConfig, K *kf.Field) *intGenISISProjectedKScratch {
	if cfg == nil || cfg.BridgeBasis == nil || K == nil {
		return nil
	}
	l := cfg.Layout
	blocks := l.ViewRowsPerPoly
	lanes := len(cfg.BridgeBasis.LagrangeBasis)
	total := blocks * lanes
	elements := 7 + total + total + lanes // temps, output, and general-K bases.
	matrixRows := 0
	addMatrix := func(rows, cols int) {
		if rows <= 0 || cols <= 0 {
			return
		}
		matrixRows += rows
		elements += rows * cols
	}
	addMatrix(l.UCount, blocks)
	addMatrix(l.MuSigCount, blocks)
	addMatrix(l.X0Count, blocks)
	if intGenISISProjectionDerivesYView(&l) {
		if cfg.YLinear != nil && len(cfg.YLinear.Terms) == 3 {
			addMatrix(1, blocks)
			addMatrix(l.SCount, blocks)
			addMatrix(1, blocks)
		}
	} else {
		addMatrix(1, blocks)
	}
	return &intGenISISProjectedKScratch{
		theta:      K.Theta,
		elements:   makeKElementBuffer(elements, K.Theta),
		matrixRows: make([][]kf.Elem, matrixRows),
		baseValues: make([]uint64, total+lanes),
	}
}

func (scratch *intGenISISProjectedKScratch) reset() {
	scratch.elementPos = 0
	scratch.matrixRowPos = 0
	scratch.baseValuePos = 0
}

func (scratch *intGenISISProjectedKScratch) takeElements(count int) []kf.Elem {
	if scratch == nil || count < 0 || scratch.elementPos+count > len(scratch.elements) {
		panic("IntGenISIS projected K scratch element capacity exhausted")
	}
	out := scratch.elements[scratch.elementPos : scratch.elementPos+count]
	scratch.elementPos += count
	return out
}

func (scratch *intGenISISProjectedKScratch) takeMatrix(rows, cols int) [][]kf.Elem {
	if scratch == nil || rows < 0 || cols < 0 || scratch.matrixRowPos+rows > len(scratch.matrixRows) {
		panic("IntGenISIS projected K scratch matrix capacity exhausted")
	}
	flat := scratch.takeElements(rows * cols)
	out := scratch.matrixRows[scratch.matrixRowPos : scratch.matrixRowPos+rows]
	scratch.matrixRowPos += rows
	for row := range out {
		out[row] = flat[row*cols : (row+1)*cols]
	}
	return out
}

func (scratch *intGenISISProjectedKScratch) takeBaseValues(count int) []uint64 {
	if scratch == nil || count < 0 || scratch.baseValuePos+count > len(scratch.baseValues) {
		panic("IntGenISIS projected K scratch base-field capacity exhausted")
	}
	out := scratch.baseValues[scratch.baseValuePos : scratch.baseValuePos+count]
	scratch.baseValuePos += count
	return out
}

func (cfg *intGenISISShowingReplayConfig) evalProjectedSignatureKWithScratch(K *kf.Field, e kf.Elem, getRow func(int) (kf.Elem, error), scratch *intGenISISProjectedKScratch) ([]kf.Elem, error) {
	if cfg == nil || cfg.BridgeBasis == nil {
		return nil, fmt.Errorf("missing IntGenISIS projected signature metadata")
	}
	if scratch == nil {
		scratch = newIntGenISISProjectedKScratch(cfg, K)
	}
	if scratch == nil || scratch.theta != K.Theta {
		return nil, fmt.Errorf("missing or mismatched IntGenISIS projected signature scratch")
	}
	scratch.reset()
	l := cfg.Layout
	ncols := len(cfg.BridgeBasis.LagrangeBasis)
	total := l.ViewRowsPerPoly * ncols
	basePoint, embeddedPoint := embeddedFqValue(K, e)
	evalThetaInto := func(dst *kf.Elem, coeff []uint64) {
		if len(coeff) == 0 {
			K.ZeroInto(dst)
			return
		}
		if embeddedPoint {
			K.EmbedFInto(dst, evalPoly(coeff, basePoint, K.Q))
			return
		}
		K.EvalFPolyAtKInto(dst, coeff, e)
	}
	var transformAtE, lagrangeAtE []kf.Elem
	var transformAtF, lagrangeAtF []uint64
	if embeddedPoint {
		transformAtF = scratch.takeBaseValues(total)
		for t := 0; t < total; t++ {
			transformAtF[t] = evalPoly(cfg.BridgeBasis.TransformH[t], basePoint, K.Q)
		}
		lagrangeAtF = scratch.takeBaseValues(ncols)
		for lane := 0; lane < ncols; lane++ {
			lagrangeAtF[lane] = evalPoly(cfg.BridgeBasis.LagrangeBasis[lane], basePoint, K.Q)
		}
	} else {
		transformAtE = scratch.takeElements(total)
		for t := 0; t < total; t++ {
			K.EvalFPolyAtKInto(&transformAtE[t], cfg.BridgeBasis.TransformH[t], e)
		}
		lagrangeAtE = scratch.takeElements(ncols)
		for lane := 0; lane < ncols; lane++ {
			K.EvalFPolyAtKInto(&lagrangeAtE[lane], cfg.BridgeBasis.LagrangeBasis[lane], e)
		}
	}
	loadSources := func(start, components int) ([][]kf.Elem, error) {
		out := scratch.takeMatrix(components, l.ViewRowsPerPoly)
		for comp := 0; comp < components; comp++ {
			for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
				row, err := getRow(start + comp*l.ViewRowsPerPoly + srcBlock)
				if err != nil {
					return nil, err
				}
				out[comp][srcBlock] = row
			}
		}
		return out, nil
	}
	loadUSources := func() ([][]kf.Elem, error) {
		if !intGenISISProjectionUsesDigitOnlyU(&l) {
			return loadSources(l.UViewStart, l.UCount)
		}
		out := scratch.takeMatrix(l.UCount, l.ViewRowsPerPoly)
		for comp := 0; comp < l.UCount; comp++ {
			for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
				group := comp*l.ViewRowsPerPoly + srcBlock
				sum := &out[comp][srcBlock]
				if err := initializeShiftedLinfReconstructionK(K, sum, cfg.Shortness); err != nil {
					return nil, err
				}
				for digit := 0; digit < l.UShortnessRowsPerGroup; digit++ {
					row, err := getRow(l.UShortnessStart + group*l.UShortnessRowsPerGroup + digit)
					if err != nil {
						return nil, err
					}
					K.AddMulBaseInto(sum, row, cfg.Shortness.Weights[digit]%cfg.Ring.Modulus[0])
				}
			}
		}
		return out, nil
	}
	loadHashCarrierSources := func(sourceStart, components int) ([][]kf.Elem, error) {
		if !l.HashSourceCarrier || l.HashCarrierPackWidth <= 1 || len(cfg.HashCompression.DecodePolys) < l.HashCarrierPackWidth {
			return nil, fmt.Errorf("missing strict hash carrier decoder")
		}
		out := scratch.takeMatrix(components, l.ViewRowsPerPoly)
		for comp := 0; comp < components; comp++ {
			for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
				local := comp*l.ViewRowsPerPoly + srcBlock
				carrier, err := getRow(sourceStart + local/l.HashCarrierPackWidth)
				if err != nil {
					return nil, err
				}
				decodeLane := local % l.HashCarrierPackWidth
				K.EvalFPolyAtKInto(&out[comp][srcBlock], cfg.HashCompression.DecodePolys[decodeLane], carrier)
			}
		}
		return out, nil
	}
	loadYLinearSources := func(term intGenISISYLinearTermCache, components int) ([][]kf.Elem, error) {
		out := scratch.takeMatrix(components, l.ViewRowsPerPoly)
		for comp := 0; comp < components; comp++ {
			for srcBlock := 0; srcBlock < l.ViewRowsPerPoly; srcBlock++ {
				if err := cfg.evalYLinearSourceKInto(K, &out[comp][srcBlock], term, comp, srcBlock, getRow); err != nil {
					return nil, err
				}
			}
		}
		return out, nil
	}
	uSources, err := loadUSources()
	if err != nil {
		return nil, err
	}
	muSigSources, err := loadHashCarrierSources(l.MuSigCarrierStart, l.MuSigCount)
	if err != nil {
		return nil, err
	}
	x0Sources, err := loadHashCarrierSources(l.X0CarrierStart, l.X0Count)
	if err != nil {
		return nil, err
	}
	var ySources [3][][]kf.Elem
	derivedYView := intGenISISProjectionDerivesYView(&l)
	if derivedYView {
		if cfg.YLinear == nil || len(cfg.YLinear.Terms) != 3 {
			return nil, fmt.Errorf("missing IntGenISIS projected Y replay cache")
		}
		ySources[0], err = loadYLinearSources(cfg.YLinear.Terms[0], 1)
		if err != nil {
			return nil, err
		}
		ySources[1], err = loadYLinearSources(cfg.YLinear.Terms[1], l.SCount)
		if err != nil {
			return nil, err
		}
		ySources[2], err = loadYLinearSources(cfg.YLinear.Terms[2], 1)
		if err != nil {
			return nil, err
		}
	} else {
		y, yerr := loadSources(l.YViewStart, 1)
		if yerr != nil {
			return nil, yerr
		}
		ySources[0] = y
	}
	temps := scratch.takeElements(7)
	transformLaneInto := func(dst *kf.Elem, t int, sources []kf.Elem, sum *kf.Elem) {
		K.LinearCombinationBaseInto(sum, sources, cfg.BridgeBasis.BlockFactors[t])
		if embeddedPoint {
			K.ScaleBaseInto(dst, *sum, transformAtF[t])
			return
		}
		K.MulInto(dst, transformAtE[t], *sum)
	}
	out := scratch.takeElements(total)
	for block := 0; block < l.ViewRowsPerPoly; block++ {
		z, err := getRow(l.ZHatStart + block)
		if err != nil {
			return nil, err
		}
		rhs := &temps[4]
		evalThetaInto(rhs, cfg.BCoeff[0][block])
		K.AddInto(rhs, *rhs, z)
		for lane := 0; lane < ncols; lane++ {
			t := block*ncols + lane
			res := &out[t]
			K.ZeroInto(res)
			for i := 0; i < l.UCount; i++ {
				aLane := cfg.AAtOmega[i][block][lane]
				transformLaneInto(&temps[0], t, uSources[i], &temps[1])
				K.AddMulBaseInto(res, temps[0], aLane)
			}
			if embeddedPoint {
				K.AddMulBaseInto(res, *rhs, (K.Q-lagrangeAtF[lane])%K.Q)
			} else {
				K.SubMulInto(res, lagrangeAtE[lane], *rhs)
			}
			transformLaneInto(&temps[0], t, muSigSources[0], &temps[1])
			K.AddMulBaseInto(res, temps[0], (K.Q-cfg.BAtOmega[1][block][lane])%K.Q)
			for i := 0; i < l.X0Count; i++ {
				transformLaneInto(&temps[0], t, x0Sources[i], &temps[1])
				K.AddMulBaseInto(res, temps[0], (K.Q-cfg.BAtOmega[2+i][block][lane])%K.Q)
			}
			yLane := &temps[2]
			if derivedYView {
				K.ZeroInto(yLane)
				transformLaneInto(&temps[0], t, ySources[0][0], &temps[1])
				K.AddMulBaseInto(yLane, temps[0], cfg.CMAtOmega[block][lane])
				for i := 0; i < l.SCount; i++ {
					transformLaneInto(&temps[0], t, ySources[1][i], &temps[1])
					K.AddMulBaseInto(yLane, temps[0], cfg.ASAtOmega[i][block][lane])
				}
				transformLaneInto(&temps[0], t, ySources[2][0], &temps[1])
				K.AddInto(yLane, *yLane, temps[0])
			} else {
				transformLaneInto(yLane, t, ySources[0][0], &temps[1])
			}
			K.SubInto(res, *res, *yLane)
		}
	}
	return out, nil
}

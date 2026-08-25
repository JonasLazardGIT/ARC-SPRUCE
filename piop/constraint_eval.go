package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
)

// evalKInput carries the authenticated extension-field data needed to replay
// the retained Eq. (4) relation.
type evalKInput struct {
	K              *kf.Field
	KPoints        [][]uint64
	VTargets       [][]uint64
	QK             []*kPoly
	MaskValues     []kf.Elem
	GammaPrimeK    [][][]kScalar
	GammaAggK      [][]kScalar
	Eval           kConstraintEvaluator
	EvalParallel   kParallelConstraintEvaluator
	AggregateDot   kAggregateDotFactory
	AggregateCount int
	WitnessCount   int
}

type constraintEvaluator func(evalIdx uint64, rowVals []uint64) (fpar []uint64, fagg []uint64, err error)

type kConstraintEvaluator func(e kf.Elem, rowVals []kf.Elem) (fpar []kf.Elem, fagg []kf.Elem, err error)

// kParallelConstraintEvaluator evaluates only the pointwise constraint
// family. Strict relations with a large aggregate family may pair this with
// kAggregateDotFactory so Eq. (4) never has to materialize every aggregate
// residual at every interpolation point.
type kParallelConstraintEvaluator func(e kf.Elem, rowVals []kf.Elem) (fpar []kf.Elem, err error)

// kAggregateDotEvaluator evaluates sum_j gamma_j*fagg_j(e) for one fixed,
// verifier-derived gamma row. The factory is allowed to precompute a reordered
// linear circuit from gamma, but it must preserve the declared aggregate count
// and exact constraint ordering.
type kAggregateDotEvaluator func(e kf.Elem, rowVals []kf.Elem) (kf.Elem, error)
type kAggregateDotFactory func(gamma []kScalar) (kAggregateDotEvaluator, error)

type constraintReplay struct {
	Eval           constraintEvaluator
	EvalK          kConstraintEvaluator
	EvalKParallel  kParallelConstraintEvaluator
	AggregateDotK  kAggregateDotFactory
	AggregateCount int
	RowCount       int
	// PublicStatementBytes is the complete canonical public statement absorbed
	// by retained Fiat--Shamir. It is verifier-reconstructed, never trusted
	// from the proof wire.
	PublicStatementBytes []byte
}

// evaluateRetainedConstraintsOnKPoints replays Eq. (4) at K-points using rows
// reconstructed from the authenticated LVCS targets.
func evaluateRetainedConstraintsOnKPoints(in evalKInput) error {
	directAggregate := in.EvalParallel != nil || in.AggregateDot != nil || in.AggregateCount != 0
	if directAggregate {
		if in.EvalParallel == nil || in.AggregateDot == nil || in.AggregateCount <= 0 {
			return fmt.Errorf("incomplete direct K aggregate evaluator")
		}
	} else if in.Eval == nil {
		return fmt.Errorf("nil K evaluator")
	}
	if in.K == nil {
		return fmt.Errorf("nil K field")
	}
	if len(in.KPoints) == 0 {
		return fmt.Errorf("no K points")
	}
	if in.WitnessCount <= 0 {
		return fmt.Errorf("invalid witness count")
	}
	if len(in.QK) == 0 {
		return fmt.Errorf("missing QK")
	}
	if len(in.VTargets) == 0 || len(in.VTargets[0]) == 0 {
		return fmt.Errorf("missing VTargets for K replay")
	}
	if len(in.VTargets)%len(in.KPoints) != 0 {
		return fmt.Errorf("invalid VTargets row count %d for |K'|=%d", len(in.VTargets), len(in.KPoints))
	}
	rowsPerPoint := len(in.VTargets) / len(in.KPoints)
	if rowsPerPoint <= 0 {
		return fmt.Errorf("invalid rowsPerPoint=%d", rowsPerPoint)
	}
	rho := len(in.QK)
	if len(in.GammaPrimeK) != rho || len(in.GammaAggK) != rho {
		return fmt.Errorf("challenge rows=(%d,%d) want rho=%d", len(in.GammaPrimeK), len(in.GammaAggK), rho)
	}
	var aggregateDots []kAggregateDotEvaluator
	if directAggregate {
		aggregateDots = make([]kAggregateDotEvaluator, rho)
		for i := 0; i < rho; i++ {
			if len(in.GammaAggK[i]) != in.AggregateCount {
				return fmt.Errorf("direct aggregate gamma width=%d want %d", len(in.GammaAggK[i]), in.AggregateCount)
			}
			var err error
			aggregateDots[i], err = in.AggregateDot(in.GammaAggK[i])
			if err != nil {
				return fmt.Errorf("bind direct aggregate row %d: %w", i, err)
			}
		}
	}
	if len(in.MaskValues) != len(in.KPoints)*rho {
		return fmt.Errorf("authenticated mask value count=%d want kpoints*rho=%d", len(in.MaskValues), len(in.KPoints)*rho)
	}
	for kpIdx, limbs := range in.KPoints {
		e := in.K.Phi(limbs)
		rowVals, err := buildRowValsFromVTargets(in.K, in.VTargets, kpIdx, len(in.KPoints), in.WitnessCount)
		if err != nil {
			return err
		}
		var fpar, fagg []kf.Elem
		if directAggregate {
			fpar, err = in.EvalParallel(e, rowVals)
		} else {
			fpar, fagg, err = in.Eval(e, rowVals)
		}
		if err != nil {
			return err
		}
		// Challenge widths are prover-serialized transcript geometry. Check them
		// against the residual vectors produced by the verifier-owned relation at
		// the authenticated K-point; never infer them from physical PCS row count.
		for i := 0; i < rho; i++ {
			if len(in.GammaPrimeK[i]) != len(fpar) {
				return fmt.Errorf("GammaPrimeK[%d] constraint count %d want %d", i, len(in.GammaPrimeK[i]), len(fpar))
			}
			if !directAggregate && len(in.GammaAggK[i]) != len(fagg) {
				return fmt.Errorf("GammaAggK[%d] constraint count %d want %d", i, len(in.GammaAggK[i]), len(fagg))
			}
		}
		lhs := in.K.Zero()
		rhs := in.K.Zero()
		g := in.K.Zero()
		term := in.K.Zero()
		for i := 0; i < rho; i++ {
			if in.QK[i] == nil {
				return fmt.Errorf("missing Q K polynomial at row %d", i)
			}
			evalKPolyAtKInto(in.K, &lhs, in.QK[i], e)
			copy(rhs.Limb, in.MaskValues[kpIdx*rho+i].Limb)
			if i < len(in.GammaPrimeK) {
				rowGamma := in.GammaPrimeK[i]
				for j, val := range fpar {
					evalKScalarPolyAtKInto(in.K, &g, rowGamma[j], e)
					in.K.MulInto(&term, g, val)
					in.K.AddInto(&rhs, rhs, term)
				}
			}
			if directAggregate {
				dot, dotErr := aggregateDots[i](e, rowVals)
				if dotErr != nil {
					return dotErr
				}
				in.K.AddInto(&rhs, rhs, dot)
			} else if i < len(in.GammaAggK) {
				rowGamma := in.GammaAggK[i]
				for j, val := range fagg {
					setKCoords(in.K, &g, rowGamma[j])
					in.K.MulInto(&term, g, val)
					in.K.AddInto(&rhs, rhs, term)
				}
			}
			if !elemEqual(in.K, lhs, rhs) {
				return fmt.Errorf("eq4 K-point mismatch at kp=%d row=%d", kpIdx, i)
			}
		}
	}
	return nil
}

func buildLagrangeBasisCoeffs(omega []uint64, q uint64) ([][]uint64, error) {
	plan, err := semanticInterpolationPlanCached(omega, q)
	if err != nil {
		return nil, err
	}
	out := make([][]uint64, len(plan.basis))
	for i := range plan.basis {
		out[i] = append([]uint64(nil), plan.basis[i]...)
	}
	return out, nil
}

// buildRowValsFromVTargets reconstructs K-point row values from VTargets.
func buildRowValsFromVTargets(K *kf.Field, vTargets [][]uint64, kpIdx int, kPointCount int, witnessCount int) ([]kf.Elem, error) {
	if K == nil {
		return nil, fmt.Errorf("nil K field")
	}
	if len(vTargets) == 0 {
		return nil, fmt.Errorf("empty VTargets")
	}
	if kPointCount <= 0 {
		return nil, fmt.Errorf("invalid K-point count %d", kPointCount)
	}
	if len(vTargets)%kPointCount != 0 {
		return nil, fmt.Errorf("vTargets rows %d not divisible by K-point count %d", len(vTargets), kPointCount)
	}
	if kpIdx < 0 || kpIdx >= kPointCount {
		return nil, fmt.Errorf("kpIdx %d out of range (kpoints=%d)", kpIdx, kPointCount)
	}
	theta := K.Theta
	rowsPerPoint := len(vTargets) / kPointCount
	if rowsPerPoint < theta || rowsPerPoint%theta != 0 {
		return nil, fmt.Errorf("invalid rows-per-point %d for theta=%d", rowsPerPoint, theta)
	}
	ncols := len(vTargets[0])
	if ncols == 0 {
		return nil, fmt.Errorf("empty VTargets columns")
	}
	for i := 1; i < len(vTargets); i++ {
		if len(vTargets[i]) != ncols {
			return nil, fmt.Errorf("ragged VTargets row %d: got %d cols want %d", i, len(vTargets[i]), ncols)
		}
	}
	layerCount := rowsPerPoint / theta
	maxRows := layerCount * ncols
	if witnessCount > maxRows {
		return nil, fmt.Errorf("vTargets capacity %d < witness count %d (layers=%d ncols=%d)", maxRows, witnessCount, layerCount, ncols)
	}

	start := kpIdx * rowsPerPoint
	out := make([]kf.Elem, witnessCount)
	for rowIdx := 0; rowIdx < witnessCount; rowIdx++ {
		layer := rowIdx / ncols
		col := rowIdx % ncols
		limbs := make([]uint64, theta)
		for coord := 0; coord < theta; coord++ {
			limbs[coord] = vTargets[start+layer*theta+coord][col]
		}
		out[rowIdx] = K.Phi(limbs)
	}
	return out, nil
}

// buildPRFThetaPolys interpolates public lanes over Ω and returns their Θ data.

package piop

import (
	"fmt"
	"math"

	decs "arc-spruce.invalid/artifact/decs"
)

// validateAggregateROQueryBudget enforces the single whole-game Q. Bounded-query
// profiles use exactly one aggregate scalar, while WF128 uses no query-budget
// scalar at all.
func validateAggregateROQueryBudget(opts proofConfig) error {
	if protocolUsesWorkFactor(opts) {
		if opts.AggregateROQueryCapLog2Set {
			return fmt.Errorf("WF128 uses native work-factor accounting and must not declare an aggregate-Q residual budget")
		}
		return nil
	}
	if !opts.AggregateROQueryCapLog2Set || math.IsNaN(opts.AggregateROQueryCapLog2) || math.IsInf(opts.AggregateROQueryCapLog2, 0) || opts.AggregateROQueryCapLog2 < 0 {
		return fmt.Errorf("protocol requires a finite nonnegative aggregate RO query cap log2")
	}
	return nil
}

func decsHashBitsForOptions(opts proofConfig) int {
	return opts.DECSHashBits
}

func decsTapeBitsForOptions(opts proofConfig) int {
	return opts.DECSTapeBits
}

func fsCollisionBitsForOptions(opts proofConfig) int {
	return opts.FSCollisionBits
}

func applyDECSWidths(params decs.Params, opts proofConfig) decs.Params {
	params.TapeBytes = decsTapeBitsForOptions(opts) / 8
	params.HashBytes = decsHashBitsForOptions(opts) / 8
	return params
}

func applyDECSCollisionWidth(params decs.Params, opts proofConfig) decs.Params {
	return applyDECSWidths(params, opts)
}

func proofRootBytes(proof *Proof) []byte {
	if proof == nil {
		return nil
	}
	return proof.RootHash
}

func proofDECSHashBits(proof *Proof) int {
	bytes := minPositiveInt(
		len(proofRootBytes(proof)),
		openingHashBytes(proof.PCSOpening),
	)
	return 8 * bytes
}

func proofDECSTapeBits(proof *Proof) int {
	bytes := openingTapeBytes(proof.PCSOpening)
	return 8 * bytes
}

func openingHashBytes(open *decs.DECSOpening) int {
	if open == nil {
		return 0
	}
	min := 0
	for _, node := range open.Nodes {
		min = minPositiveInt(min, len(node))
	}
	return min
}

func openingTapeBytes(open *decs.DECSOpening) int {
	if open == nil {
		return 0
	}
	if !decs.IsSupportedTapeBytes(open.TapeBytes) || len(open.Tapes) != open.EntryCount() {
		return 0
	}
	for _, tape := range open.Tapes {
		if len(tape) != open.TapeBytes {
			return 0
		}
	}
	return open.TapeBytes
}

func minPositiveInt(vals ...int) int {
	min := 0
	for _, v := range vals {
		if v <= 0 {
			continue
		}
		if min == 0 || v < min {
			min = v
		}
	}
	return min
}

func probabilityFromLog2(logProb float64) float64 {
	if math.IsInf(logProb, -1) {
		return 0
	}
	if logProb >= 0 {
		return 1
	}
	return clampProbability(math.Exp2(logProb))
}

func collisionErrorLog(capBits [5]float64, collisionSpaceBits int) float64 {
	if collisionSpaceBits <= 0 {
		return 0
	}
	logTerms := make([]float64, 0, len(capBits))
	for _, bits := range capBits {
		if !math.IsInf(bits, -1) && bits >= 0 {
			logTerms = append(logTerms, 2*bits-float64(collisionSpaceBits))
		}
	}
	if len(logTerms) == 0 {
		return 0
	}
	logProb := log2SumExp(logTerms)
	if logProb >= 0 {
		return 1
	}
	return clampProbability(math.Exp2(logProb))
}

func log2SumExp(vals []float64) float64 {
	if len(vals) == 0 {
		return math.Inf(-1)
	}
	max := math.Inf(-1)
	for _, v := range vals {
		if v > max {
			max = v
		}
	}
	if math.IsInf(max, -1) {
		return max
	}
	sum := 0.0
	for _, v := range vals {
		sum += math.Exp2(v - max)
	}
	return max + math.Log2(sum)
}

func clampProbability(v float64) float64 {
	if v <= 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

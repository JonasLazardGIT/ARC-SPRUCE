package piop

import (
	"fmt"
	"math"
	"sort"
)

func sampleDistinctIndices(start, length, count int, rng *fsRNG) ([]int, error) {
	if start < 0 || length <= 0 || count < 0 || count > length || rng == nil {
		return nil, fmt.Errorf("invalid distinct-index sample request start=%d length=%d count=%d", start, length, count)
	}
	res := make([]int, 0, count)
	seen := make(map[int]struct{}, count)
	for len(res) < count {
		offset, err := rng.nextMod(uint64(length))
		if err != nil {
			return nil, err
		}
		candidate := int(offset) + start
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		res = append(res, candidate)
	}
	sort.Ints(res)
	return res, nil
}

func ceilDiv(a, b int) int {
	if b == 0 {
		return 0
	}
	return (a + b - 1) / b
}

func logComb2(n float64, k int) float64 {
	if k < 0 || n <= 0 {
		return math.Inf(-1)
	}
	if float64(k) > n {
		return math.Inf(-1)
	}
	if k == 0 || n == 0 {
		return 0
	}
	// symmetry: C(n,k) == C(n,n-k)
	if float64(k) > n/2 {
		k = int(n) - k
	}
	if k <= 32 {
		var sum float64
		nf := n
		for i := 0; i < k; i++ {
			sum += math.Log2(nf - float64(i))
			sum -= math.Log2(float64(i + 1))
		}
		return sum
	}
	nPlus, _ := math.Lgamma(n + 1)
	kPlus, _ := math.Lgamma(float64(k) + 1)
	nMinusKPlus, _ := math.Lgamma(n - float64(k) + 1)
	return (nPlus - kPlus - nMinusKPlus) / math.Ln2
}

func clampBitsToProbability(rawBits float64) (float64, float64) {
	bits := rawBits
	if math.IsInf(bits, -1) || bits < 0 {
		bits = 0
	}
	if math.IsInf(bits, 1) {
		return bits, 0
	}
	return bits, math.Pow(2, -bits)
}

func theoremTermLog2Cap(queryCapBits float64, eps float64, kappa int) (float64, float64) {
	if math.IsInf(queryCapBits, -1) || queryCapBits < 0 || eps <= 0 {
		return 0, math.Inf(1)
	}
	logTerm := queryCapBits + math.Log2(eps) - float64(kappa)
	if logTerm >= 0 {
		return 1, 0
	}
	term := math.Exp2(logTerm)
	if term <= 0 {
		return 0, math.Inf(1)
	}
	return term, -logTerm
}

func degreeEnforcementRawBits(q uint64, nLeaves, dDECS, eta int) float64 {
	return float64(eta)*math.Log2(float64(q)) - logComb2Stable(float64(nLeaves), dDECS+2)
}

func extensionConstraintRawBits(q uint64, theta, rho int) float64 {
	if theta > 1 {
		return float64(theta*rho) * math.Log2(float64(q))
	}
	return float64(rho) * math.Log2(float64(q))
}

func piopOpeningRawBits(fieldSize float64, witnessSupport, dQ, ellPrime int) float64 {
	if dQ < ellPrime {
		return math.Inf(1)
	}
	size := fieldSize - float64(witnessSupport)
	if size < 1 {
		size = 1
	}
	raw := logComb2Stable(size, ellPrime) - logComb2Stable(float64(dQ), ellPrime)
	if math.IsInf(raw, -1) {
		return math.Inf(1)
	}
	return raw
}

func decsOpeningRawBits(nLeaves, dDECS, ell int) float64 {
	return logComb2Stable(float64(nLeaves), ell) - logComb2Stable(float64(dDECS), ell)
}

func computeSoundnessBudget(
	o proofConfig,
	q uint64,
	fieldSize float64,
	collisionSpaceBits int,
	decsHashBits int,
	decsTapeBits int,
	dQ int,
	sWitness int,
	ncolsLVCS int,
	ell int,
	ellPrime int,
	eta int,
	nLeaves int,
	witnessRows int,
) (soundnessBudget, error) {
	return computeSoundnessBudgetWithMode(
		o, q, fieldSize, collisionSpaceBits, decsHashBits, decsTapeBits,
		dQ, sWitness, ncolsLVCS, ell, ellPrime, eta, nLeaves, witnessRows,
		protocolUsesWorkFactor(o),
	)
}

// computeSoundnessBudgetWithMode is the production accounting kernel. Runtime
// callers derive the work-factor branch from the bound profile through
// computeSoundnessBudget.
func computeSoundnessBudgetWithMode(
	o proofConfig,
	q uint64,
	fieldSize float64,
	collisionSpaceBits int,
	decsHashBits int,
	decsTapeBits int,
	dQ int,
	sWitness int,
	ncolsLVCS int,
	ell int,
	ellPrime int,
	eta int,
	nLeaves int,
	witnessRows int,
	workFactorMode bool,
) (soundnessBudget, error) {
	sb := soundnessBudget{DQ: dQ}
	if q <= 1 || fieldSize <= 0 || collisionSpaceBits <= 0 || decsHashBits <= 0 || decsTapeBits <= 0 ||
		dQ <= 0 || sWitness <= 0 || ncolsLVCS < sWitness || ell <= 0 || ellPrime <= 0 || eta <= 0 ||
		nLeaves <= ncolsLVCS+ell || witnessRows <= 0 || o.Rho <= 0 || o.Theta <= 1 {
		return soundnessBudget{}, fmt.Errorf("invalid retained soundness inputs")
	}
	collisionSpaceBits = fsCollisionBitsForOptions(o)
	effectiveLambdaBits := fsCollisionSpaceBits(o.Lambda, 0)
	if decsHashBits < effectiveLambdaBits {
		effectiveLambdaBits = decsHashBits
	}
	if effectiveLambdaBits < collisionSpaceBits {
		collisionSpaceBits = effectiveLambdaBits
	}
	ddecs := ncolsLVCS + ell - 1
	sb.DDECS = ddecs
	sb.WitnessSupportCols = sWitness
	sb.CommittedCols = ncolsLVCS
	sb.FSLambdaBits = o.Lambda
	sb.DECSHashBits = decsHashBits
	sb.DECSTapeBits = decsTapeBits
	sb.EffectiveLambdaBits = effectiveLambdaBits
	sb.CollisionSpaceBits = collisionSpaceBits
	fsBits, err := resolveFSOutputBits(o)
	if err != nil {
		return soundnessBudget{}, err
	}
	sb.FSOutputBits = fsBits
	// The retained protocol has no per-domain query budgets. Keep these
	// reporting slots explicitly non-applicable.
	for i := range sb.QueryCapBits {
		sb.QueryCapBits[i] = math.Inf(-1)
	}
	if !workFactorMode {
		sb.AggregateQueryBudget = true
		sb.AggregateQueryCapBits = o.AggregateROQueryCapLog2
	} else {
		sb.WorkFactorMode = true
	}

	rawBits1 := degreeEnforcementRawBits(q, nLeaves, ddecs, eta)
	sb.RawBits[0] = rawBits1
	sb.Bits[0], sb.Eps[0] = clampBitsToProbability(rawBits1)
	sb.Clamped[0] = rawBits1 < 0

	rhoEff := o.Rho
	rawBits2 := extensionConstraintRawBits(q, o.Theta, rhoEff)
	sb.RawBits[1] = rawBits2
	sb.Bits[1], sb.Eps[1] = clampBitsToProbability(rawBits2)
	sb.Clamped[1] = rawBits2 < 0

	// The PACS opening term uses Theorem 7 over S = K \ Ω in the small-field
	// variant, so the denominator is |S| = q^θ - s with s = |Ω| = NCols on this
	// branch, not the ring degree.
	rawBits3 := piopOpeningRawBits(fieldSize, sWitness, dQ, ellPrime)
	sb.RawBits[2] = rawBits3
	sb.Bits[2], sb.Eps[2] = clampBitsToProbability(rawBits3)
	sb.Clamped[2] = rawBits3 < 0

	rawBits4 := decsOpeningRawBits(nLeaves, ncolsLVCS+ell-1, ell)
	sb.RawBits[3] = rawBits4
	sb.Bits[3], sb.Eps[3] = clampBitsToProbability(rawBits4)
	sb.Clamped[3] = rawBits4 < 0

	sb.Eq8Total = sb.Eps[0] + sb.Eps[1] + sb.Eps[2] + sb.Eps[3]
	if sb.Eq8Total <= 0 {
		sb.Eq8Total = math.SmallestNonzeroFloat64
	}
	if sb.Eq8Total > 1 {
		sb.Eq8Total = 1
	}
	sb.Eq8TotalBits = -math.Log2(sb.Eq8Total)

	for i := 0; i < 4; i++ {
		kappa := o.Kappa[i]
		sb.GrindingBits[i] = float64(kappa)
		sb.Grinding[i] = math.Pow(2, -float64(kappa))
		nativeBits := sb.Bits[i] + float64(kappa)
		sb.NativeAlgebraicBits[i] = nativeBits
		sb.NativeAlgebraicTerms[i] = probabilityFromLog2(-nativeBits)
		queryBits := sb.QueryCapBits[i+1]
		if sb.AggregateQueryBudget {
			queryBits = sb.AggregateQueryCapBits
		}
		sb.TheoremTerms[i], sb.TheoremBits[i] = theoremTermLog2Cap(queryBits, sb.Eps[i], kappa)
		sb.AlgebraicTerms[i] = sb.TheoremTerms[i]
		sb.AlgebraicBits[i] = sb.TheoremBits[i]
		if sb.AggregateQueryBudget {
			if sb.AlgebraicTerms[i] > sb.AlgebraicTotal {
				sb.AlgebraicTotal = sb.AlgebraicTerms[i]
			}
		} else {
			sb.AlgebraicTotal += sb.AlgebraicTerms[i]
		}
	}
	if sb.AlgebraicTotal <= 0 {
		sb.AlgebraicTotalBits = math.Inf(1)
	} else {
		if sb.AlgebraicTotal > 1 {
			sb.AlgebraicTotal = 1
		}
		sb.AlgebraicTotalBits = -math.Log2(sb.AlgebraicTotal)
	}

	if sb.AggregateQueryBudget {
		sb.Collision = probabilityFromLog2(2*sb.AggregateQueryCapBits - float64(collisionSpaceBits))
	} else {
		sb.Collision = collisionErrorLog(sb.QueryCapBits, collisionSpaceBits)
	}
	if sb.Collision > 0 {
		sb.CollisionBits = -math.Log2(sb.Collision)
	} else {
		sb.CollisionBits = math.Inf(1)
	}

	sb.Total = sb.Collision
	if sb.AggregateQueryBudget {
		sb.Total += sb.AlgebraicTotal
	} else {
		for _, term := range sb.TheoremTerms {
			sb.Total += term
		}
	}
	if sb.Total <= 0 {
		sb.Total = math.SmallestNonzeroFloat64
	}
	if sb.Total > 1 {
		sb.Total = 1
	}
	sb.TotalBits = -math.Log2(sb.Total)
	sb.OneProofTotal = sb.Total
	sb.OneProofTotalBits = sb.TotalBits
	if sb.WorkFactorMode {
		sb.WorkFactorComponents[0] = float64(sb.CollisionSpaceBits) / 2
		for i := range sb.NativeAlgebraicBits {
			sb.WorkFactorComponents[i+1] = sb.NativeAlgebraicBits[i]
		}
		sb.WorkFactorComponents[5] = float64(sb.DECSTapeBits)
		sb.WorkFactorBits = sb.WorkFactorComponents[0]
		for _, bits := range sb.WorkFactorComponents[1:] {
			if bits < sb.WorkFactorBits {
				sb.WorkFactorBits = bits
			}
		}
	}

	rowsBlock := ceilDiv(witnessRows, ncolsLVCS)
	sb.NRows = rowsBlock * (sWitness + o.Theta)
	if o.Theta > 1 {
		// The small-field matrix commits:
		// - rowsBlock witness blocks of size (s + theta),
		// - rho masks, each chunked according to the transcript's mask encoding,
		// - ell' coefficient matrices of size rowsBlock*theta for K-point replay.
		// retained keeps its fixed floor(dQ/L)+1 geometry. Retained uses the
		// corrected Eq. (2) geometry ceil(dQ/L)+1.
		maskChunks := smallFieldMaskChunkCount(dQ, ncolsLVCS)
		sb.NRows += maskChunks * o.Theta * rhoEff
		sb.M = rowsBlock * o.Theta * ellPrime
	} else {
		sb.M = rowsBlock * ellPrime
	}
	return sb, nil
}

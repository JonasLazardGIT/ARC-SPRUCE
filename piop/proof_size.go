package piop

import (
	"fmt"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	"github.com/tuneinsight/lattigo/v4/ring"
)

func buildKPointCoeffMatrix(
	r *ring.Ring, K *kf.Field, omega []uint64, rows [][]uint64, e kf.Elem, omegaS1 kf.Elem, muDenomInv kf.Elem,
	replayWitnessRows, maskRowOffset, maskRowCount int,
) [][]uint64 {
	if K == nil {
		panic("buildKPointCoeffMatrix: nil field")
	}
	q := r.Modulus[0]
	s := len(omega)
	theta := K.Theta
	layerSize := s + theta
	if layerSize == 0 {
		return nil
	}
	totalRows := len(rows)
	witnessRowCount := replayWitnessRows
	if witnessRowCount <= 0 {
		witnessRowCount = totalRows
		if maskRowCount > 0 {
			witnessRowCount = maskRowOffset
		}
	}
	if maskRowCount > 0 {
		if maskRowOffset < 0 || maskRowOffset > totalRows {
			panic(fmt.Sprintf("buildKPointCoeffMatrix: mask offset %d out of bounds (total=%d)", maskRowOffset, totalRows))
		}
		if maskRowOffset+maskRowCount != totalRows {
			panic(fmt.Sprintf("buildKPointCoeffMatrix: mask segment [%d,%d) inconsistent with total rows %d", maskRowOffset, maskRowOffset+maskRowCount, totalRows))
		}
		if witnessRowCount > maskRowOffset {
			panic(fmt.Sprintf("buildKPointCoeffMatrix: replay witness rows %d exceed witness segment %d", witnessRowCount, maskRowOffset))
		}
	}
	if witnessRowCount < 0 || witnessRowCount > totalRows {
		panic(fmt.Sprintf("buildKPointCoeffMatrix: invalid replay witness row count %d (total=%d)", witnessRowCount, totalRows))
	}
	if witnessRowCount%layerSize != 0 {
		panic(fmt.Sprintf("buildKPointCoeffMatrix: inconsistent row count %d (layer size %d)", witnessRowCount, layerSize))
	}
	layerCount := witnessRowCount / layerSize

	lagNum := make([][]uint64, s)
	lagDenInv := make([]uint64, s)
	for k := 0; k < s; k++ {
		lagNum[k] = lagrangeBasisNumerator(omega, k, q)
		den := uint64(1)
		for j := 0; j < s; j++ {
			if j == k {
				continue
			}
			den = modMul(den, modSub(omega[k]%q, omega[j]%q, q), q)
		}
		lagDenInv[k] = modInv(den, q)
	}

	lambdas := make([]kf.Elem, s)
	lambdaAtOmegaS1 := make([]kf.Elem, s)
	for k := 0; k < s; k++ {
		numK := K.EvalFPolyAtK(lagNum[k], e)
		lambdas[k] = K.Mul(numK, K.EmbedF(lagDenInv[k]))
		numOmegaS1 := K.EvalFPolyAtK(lagNum[k], omegaS1)
		lambdaAtOmegaS1[k] = K.Mul(numOmegaS1, K.EmbedF(lagDenInv[k]))
	}

	prod := K.One()
	for _, w := range omega {
		diff := K.Sub(e, K.EmbedF(w%q))
		prod = K.Mul(prod, diff)
	}
	mu := K.Mul(prod, muDenomInv)
	Mmu := K.MulMatrix(mu)

	coeffs := make([][]uint64, layerCount*theta)
	for layer := 0; layer < layerCount; layer++ {
		base := layer * layerSize
		for k := 0; k < s; k++ {
			coeffK := K.Sub(lambdas[k], K.Mul(mu, lambdaAtOmegaS1[k]))
			for coord := 0; coord < theta; coord++ {
				rowIdx := layer*theta + coord
				if coeffs[rowIdx] == nil {
					coeffs[rowIdx] = make([]uint64, totalRows)
				}
				coeffs[rowIdx][base+k] = coeffK.Limb[coord] % q
			}
		}
		for coord := 0; coord < theta; coord++ {
			for rowIdx := 0; rowIdx < theta; rowIdx++ {
				coeffs[layer*theta+coord][base+s+rowIdx] = Mmu[coord][rowIdx] % q
			}
		}
	}

	return coeffs
}

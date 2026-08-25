package piop

import (
	"fmt"
	"io"

	kf "arc-spruce.invalid/artifact/internal/kfield"
	lvcs "arc-spruce.invalid/artifact/lvcs"

	"github.com/tuneinsight/lattigo/v4/ring"
)

type smallFieldParams struct {
	K       *kf.Field
	Chi     []uint64
	OmegaS1 kf.Elem
	MuInv   kf.Elem
	Rows    [][]uint64
}

func buildSmallFieldWitnessRowsFromLiteralInputsRandomized(
	ringQ *ring.Ring,
	omega []uint64,
	ncols int,
	K *kf.Field,
	omegaS1 kf.Elem,
	logicalRows []lvcs.RowInput,
	random io.Reader,
) ([][]uint64, error) {
	return buildSmallFieldWitnessRowsFromLiteralInputsCore(ringQ, omega, ncols, K, omegaS1, logicalRows, random, true)
}

func buildSmallFieldWitnessRowsFromLiteralInputsCore(
	ringQ *ring.Ring,
	omega []uint64,
	ncols int,
	K *kf.Field,
	omegaS1 kf.Elem,
	logicalRows []lvcs.RowInput,
	random io.Reader,
	randomizeExtra bool,
) ([][]uint64, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if K == nil {
		return nil, fmt.Errorf("nil K field")
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega")
	}
	if ncols <= 0 {
		return nil, fmt.Errorf("invalid ncols=%d", ncols)
	}
	s := len(omega)
	if ncols < s {
		return nil, fmt.Errorf("invalid lvcs ncols=%d (must be >= witness ncols=%d)", ncols, s)
	}
	if len(logicalRows) == 0 {
		return nil, fmt.Errorf("empty logical row set")
	}
	q := ringQ.Modulus[0]
	theta := K.Theta
	blocks := ceilDiv(len(logicalRows), ncols)
	if blocks <= 0 {
		blocks = 1
	}

	random = proofEntropy(random)
	// SmallWood Appendix C samples an independent K-valued rho for every
	// logical witness row at the extra support point. In particular, this value
	// must not be the deterministic evaluation of a lower-degree F polynomial.
	yVals := make([]kf.Elem, len(logicalRows))
	for i, row := range logicalRows {
		if len(row.Head) != s {
			return nil, fmt.Errorf("logical row %d head width=%d want %d", i, len(row.Head), s)
		}
		if randomizeExtra {
			elem, err := K.RandomElement(random)
			if err != nil {
				return nil, fmt.Errorf("logical row %d omegaS1 sample: %w", i, err)
			}
			yVals[i] = elem
			continue
		}
		switch {
		case len(row.PolyCoeffs) > 0:
			yVals[i] = K.EvalFPolyAtK(trimCoeffsCopy(row.PolyCoeffs, q), omegaS1)
		case row.Poly != nil:
			yVals[i] = K.EvalFPolyAtK(trimCoeffsCopy(row.Poly.Coeffs[0], q), omegaS1)
		default:
			elem, err := K.RandomElement(random)
			if err != nil {
				return nil, fmt.Errorf("logical row %d omegaS1 sample: %w", i, err)
			}
			yVals[i] = elem
		}
	}

	totalRows := blocks * (s + theta)
	rows := make([][]uint64, totalRows)
	for block := 0; block < blocks; block++ {
		baseRow := block * (s + theta)
		for j := 0; j < s; j++ {
			out := make([]uint64, ncols)
			for t := 0; t < ncols; t++ {
				idx := block*ncols + t
				if idx < len(logicalRows) {
					out[t] = logicalRows[idx].Head[j] % q
				}
			}
			rows[baseRow+j] = out
		}
		for coord := 0; coord < theta; coord++ {
			out := make([]uint64, ncols)
			for t := 0; t < ncols; t++ {
				idx := block*ncols + t
				if idx < len(yVals) {
					out[t] = yVals[idx].Limb[coord] % q
				}
			}
			rows[baseRow+s+coord] = out
		}
	}
	return rows, nil
}

// deriveSmallFieldParamsNoRows loads the manifest-pinned public field profile.
// Neither Chi nor the extra support point is sampled by the prover or carried
// in the proof.
func deriveSmallFieldParamsNoRows(ringQ *ring.Ring, omega []uint64, theta int) (smallFieldParams, error) {
	var out smallFieldParams
	if ringQ == nil {
		return out, fmt.Errorf("nil ring")
	}
	profile, ok := kf.LookupSmallWoodFieldProfile(ringQ.Modulus[0], theta)
	if !ok {
		return out, fmt.Errorf("no maintained SmallWood retained field profile for q=%d theta=%d", ringQ.Modulus[0], theta)
	}
	K, omegaExtra, err := profile.Validate(omega)
	if err != nil {
		return out, err
	}
	muInv, err := smallFieldMuDenomInv(K, omega, omegaExtra)
	if err != nil {
		return out, err
	}
	return smallFieldParams{
		K:       K,
		Chi:     append([]uint64(nil), profile.Chi...),
		OmegaS1: omegaExtra,
		MuInv:   muInv,
	}, nil
}

func smallFieldProfileTranscriptBytes(q uint64, theta int) ([]byte, error) {
	profile, ok := kf.LookupSmallWoodFieldProfile(q, theta)
	if !ok {
		return nil, fmt.Errorf("no maintained SmallWood retained field profile for q=%d theta=%d", q, theta)
	}
	return profile.CanonicalBytes(), nil
}

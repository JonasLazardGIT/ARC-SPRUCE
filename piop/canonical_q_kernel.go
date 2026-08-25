package piop

import (
	"errors"
	"fmt"
)

// canonicalQKernelCompactFromFull omits only the constant coefficient of
// each split-coordinate Q polynomial.  The omitted value is uniquely fixed by
//
//	sum_{omega in Omega} Q(omega) = 0,
//
// so it is reconstructed from q_1,...,q_d alone.  In particular, compact Q
// binds every free coordinate before Fiat--Shamir samples e; no coefficient is
// recovered from the later Eq. (4) target.
func canonicalQKernelCompactFromFull(full [][]uint64, omega []uint64, q uint64) ([][]uint64, error) {
	if len(full) == 0 || len(full[0]) < 2 {
		return nil, errors.New("PIOP: canonical Q kernel: empty full polynomial")
	}
	degree := len(full[0]) - 1
	weights, err := canonicalQConstantWeights(omega, degree, q)
	if err != nil {
		return nil, err
	}
	return canonicalQKernelCompactWithWeights(full, weights, q)
}

// canonicalQKernelCompactWithWeights is the prepared form of
// canonicalQKernelCompactFromFull. The weights depend only on the public
// support, degree, and modulus, so callers with trusted geometry can reuse
// them across every proof without recomputing power sums or an inverse once
// per split coordinate.
func canonicalQKernelCompactWithWeights(full [][]uint64, weights []uint64, q uint64) ([][]uint64, error) {
	if len(full) == 0 || len(weights) == 0 {
		return nil, errors.New("PIOP: canonical Q kernel: empty full polynomial or weights")
	}
	degree := len(weights)
	compact := make([][]uint64, len(full))
	for coord, row := range full {
		if len(row) != degree+1 {
			return nil, fmt.Errorf("PIOP: canonical Q kernel: ragged full row %d", coord)
		}
		for j, value := range row {
			if value >= q {
				return nil, fmt.Errorf("PIOP: canonical Q kernel: noncanonical full coefficient (%d,%d)", coord, j)
			}
		}
		constant, err := canonicalQConstantFromWeights(row[1:], weights, q)
		if err != nil {
			return nil, err
		}
		if row[0] != constant {
			return nil, fmt.Errorf("PIOP: canonical Q kernel: row %d violates sum-over-Omega identity", coord)
		}
		compact[coord] = append([]uint64(nil), row[1:]...)
	}
	return compact, nil
}

func canonicalQKernelTranscriptFromFull(full [][]uint64, omega []uint64, q uint64) ([]byte, error) {
	compact, err := canonicalQKernelCompactFromFull(full, omega, q)
	if err != nil {
		return nil, err
	}
	return canonicalQKernelTranscriptBytes(compact, omega, q)
}

// canonicalQKernelReconstruct restores q_0 from the support-sum identity.
// It deliberately has no evaluation point or Eq. (4) target argument: the
// full Q polynomial is fixed before round 3 derives e.
// canonicalQKernelReconstructWithWeights is the prepared reconstruction
// path. It deliberately accepts only the fixed public weight vector, not an
// evaluation point or Eq. (4) target.
func canonicalQKernelReconstructWithWeights(compact [][]uint64, weights []uint64, q uint64) ([][]uint64, error) {
	if len(compact) == 0 || len(weights) == 0 || q <= 2 {
		return nil, errors.New("PIOP: canonical Q kernel: invalid prepared reconstruction context")
	}
	degree := len(weights)
	full := make([][]uint64, len(compact))
	for coord, tail := range compact {
		if len(tail) != degree {
			return nil, fmt.Errorf("PIOP: canonical Q kernel: compact row %d width=%d want=%d", coord, len(tail), degree)
		}
		constant, err := canonicalQConstantFromWeights(tail, weights, q)
		if err != nil {
			return nil, fmt.Errorf("PIOP: canonical Q kernel: reconstruct row %d: %w", coord, err)
		}
		full[coord] = make([]uint64, degree+1)
		full[coord][0] = constant
		copy(full[coord][1:], tail)
	}
	return full, nil
}

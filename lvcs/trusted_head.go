package lvcs

import (
	"fmt"

	swdomain "arc-spruce.invalid/artifact/internal/domain"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// directHeadProvenance is deliberately unexported and binds a checked head to
// its canonical polynomial and exact prepared-domain layout. Only
// AuthenticateDirectRowHead can construct it.
type directHeadProvenance struct {
	binding swdomain.Binding
	head    []uint64
	coeffs  []uint64
}

// AuthenticateDirectRowHead checks a direct-polynomial row at every Omega
// point and returns an owned RowInput carrying opaque provenance. A subsequent
// prepared-domain commit may skip only that same repeated evaluation. Mutation
// of the returned row invalidates the provenance and restores the full check.
func AuthenticateDirectRowHead(ringQ *ring.Ring, prepared *swdomain.Prepared, input RowInput) (RowInput, error) {
	q, binding, coefficients, err := directRowAuthenticationInputs(ringQ, prepared, input.Poly, input.PolyCoeffs)
	if err != nil {
		return RowInput{}, err
	}
	if len(input.Head) != binding.OmegaSize {
		return RowInput{}, fmt.Errorf("lvcs: direct-row head length=%d want=%d", len(input.Head), binding.OmegaSize)
	}
	canonicalHead := make([]uint64, len(input.Head))
	for pointIndex, claimed := range input.Head {
		if claimed >= q {
			return RowInput{}, fmt.Errorf("lvcs: direct-row head[%d]=%d is not canonical (q=%d)", pointIndex, claimed, q)
		}
		want := evalPolyCoeffs(coefficients, prepared.At(pointIndex), q)
		if claimed != want {
			return RowInput{}, fmt.Errorf("lvcs: direct-row head[%d]=%d want=%d", pointIndex, claimed, want)
		}
		canonicalHead[pointIndex] = claimed
	}
	return rowInputWithDirectHeadProvenance(input.Poly, input.PolyCoeffs, input.tail, binding, canonicalHead, coefficients), nil
}

func directRowAuthenticationInputs(ringQ *ring.Ring, prepared *swdomain.Prepared, poly *ring.Poly, polyCoeffs []uint64) (uint64, swdomain.Binding, []uint64, error) {
	if ringQ == nil || len(ringQ.Modulus) != 1 {
		return 0, swdomain.Binding{}, nil, fmt.Errorf("lvcs: direct-row authentication requires a single-modulus ring")
	}
	if prepared == nil {
		return 0, swdomain.Binding{}, nil, fmt.Errorf("lvcs: direct-row authentication requires a prepared domain")
	}
	binding := prepared.Binding()
	q := ringQ.Modulus[0]
	if binding.Q != q {
		return 0, swdomain.Binding{}, nil, fmt.Errorf("lvcs: prepared-domain modulus=%d want=%d", binding.Q, q)
	}
	if poly == nil && len(polyCoeffs) == 0 {
		return 0, swdomain.Binding{}, nil, fmt.Errorf("lvcs: direct-row authentication requires a polynomial")
	}
	if len(polyCoeffs) > 0 {
		return q, binding, trimCoeffsMod(polyCoeffs, q), nil
	}
	return q, binding, trimCoeffsMod(poly.Coeffs[0], q), nil
}

func rowInputWithDirectHeadProvenance(poly *ring.Poly, polyCoeffs, tail []uint64, binding swdomain.Binding, head, normalizedCoefficients []uint64) RowInput {
	return RowInput{
		Head:       append([]uint64(nil), head...),
		Poly:       poly,
		PolyCoeffs: append([]uint64(nil), polyCoeffs...),
		tail:       append([]uint64(nil), tail...),
		headProvenance: &directHeadProvenance{
			binding: binding,
			head:    append([]uint64(nil), head...),
			coeffs:  append([]uint64(nil), normalizedCoefficients...),
		},
	}
}

func directHeadProvenanceMatches(input RowInput, normalizedCoefficients []uint64, prepared *swdomain.Prepared, ncols int) bool {
	provenance := input.headProvenance
	if provenance == nil || prepared == nil || ncols <= 0 {
		return false
	}
	binding := prepared.Binding()
	if provenance.binding != binding || binding.OmegaSize != ncols {
		return false
	}
	if !equalUint64Slices(input.Head, provenance.head) || !equalUint64Slices(normalizedCoefficients, provenance.coeffs) {
		return false
	}
	return true
}

func equalUint64Slices(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

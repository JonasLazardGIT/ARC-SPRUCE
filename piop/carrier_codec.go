package piop

import (
	"fmt"
)

const (
	ternaryCarrierBound     int64 = 1
	ternaryCarrierPackWidth int   = 2
	ternaryCarrierAlphabet  int   = 9
)

func carrierBase(bound int64) (int64, error) {
	if bound < 0 {
		return 0, fmt.Errorf("invalid carrier bound %d", bound)
	}
	base := 2*bound + 1
	if base <= 0 {
		return 0, fmt.Errorf("invalid carrier base for bound %d", bound)
	}
	return base, nil
}

func packedMuCarrierAlphabetSize(bound int64, packWidth int) (int64, error) {
	base, err := carrierBase(bound)
	if err != nil {
		return 0, err
	}
	if packWidth <= 0 {
		return 0, fmt.Errorf("invalid packed mu width %d", packWidth)
	}
	size := int64(1)
	for i := 0; i < packWidth; i++ {
		if base != 0 && size > (int64(^uint64(0)>>1))/base {
			return 0, fmt.Errorf("packed mu alphabet overflows for base=%d width=%d", base, packWidth)
		}
		size *= base
	}
	if size <= 0 {
		return 0, fmt.Errorf("invalid packed mu alphabet size for base=%d width=%d", base, packWidth)
	}
	return size, nil
}

func encodePackedMuCarrier(vals []int64, bound int64) (uint64, error) {
	base, err := carrierBase(bound)
	if err != nil {
		return 0, err
	}
	if len(vals) <= 0 {
		return 0, fmt.Errorf("empty packed mu tuple")
	}
	code := int64(0)
	scale := int64(1)
	for lane, v := range vals {
		digit := v + bound
		if digit < 0 || digit >= base {
			return 0, fmt.Errorf("packed mu lane %d value=%d outside [-%d,%d]", lane, v, bound, bound)
		}
		code += digit * scale
		scale *= base
	}
	return uint64(code), nil
}

func decodePackedMuCarrierLane(code uint64, bound int64, packWidth, lane int) (int64, error) {
	base, err := carrierBase(bound)
	if err != nil {
		return 0, err
	}
	size, err := packedMuCarrierAlphabetSize(bound, packWidth)
	if err != nil {
		return 0, err
	}
	if int64(code) < 0 || int64(code) >= size {
		return 0, fmt.Errorf("packed mu code %d outside [0,%d)", code, size)
	}
	if lane < 0 || lane >= packWidth {
		return 0, fmt.Errorf("packed mu lane=%d outside [0,%d)", lane, packWidth)
	}
	v := int64(code)
	for i := 0; i < lane; i++ {
		v /= base
	}
	return (v % base) - bound, nil
}

func buildPackedMuCarrierDecodePolys(bound int64, packWidth int, q uint64) ([][]uint64, error) {
	size, err := packedMuCarrierAlphabetSize(bound, packWidth)
	if err != nil {
		return nil, err
	}
	const maxPackedMuAlphabetSize = 1 << 20
	if size > maxPackedMuAlphabetSize {
		return nil, fmt.Errorf("packed mu alphabet size %d exceeds limit %d", size, maxPackedMuAlphabetSize)
	}
	xs := make([]uint64, size)
	ys := make([][]uint64, packWidth)
	for lane := range ys {
		ys[lane] = make([]uint64, size)
	}
	for code := int64(0); code < size; code++ {
		xs[code] = uint64(code) % q
		for lane := 0; lane < packWidth; lane++ {
			v, err := decodePackedMuCarrierLane(uint64(code), bound, packWidth, lane)
			if err != nil {
				return nil, err
			}
			ys[lane][code] = liftToField(q, v)
		}
	}
	out := make([][]uint64, packWidth)
	for lane := range out {
		out[lane] = interpolate(xs, ys[lane], q)
	}
	return out, nil
}

func buildPackedMuCarrierMembershipPoly(bound int64, packWidth int, q uint64) ([]uint64, error) {
	size, err := packedMuCarrierAlphabetSize(bound, packWidth)
	if err != nil {
		return nil, err
	}
	coeffs := make([]uint64, size+1)
	coeffs[0] = 1
	for a := int64(0); a < size; a++ {
		av := uint64(a) % q
		for k := a + 1; k >= 1; k-- {
			coeffs[k] = modSubReduced(coeffs[k-1], modMulReduced(av, coeffs[k], q), q)
		}
		coeffs[0] = modSubReduced(0, modMulReduced(av, coeffs[0], q), q)
	}
	return trimPoly(coeffs, q), nil
}

package piop

import "fmt"

// encodeTernaryCarrier is the two-lane test reference for the maintained
// IntGenISIS carrier relation. For a,b in {-1,0,1}, it implements
//
//	Enc(a,b) = (a+1) + 3(b+1).
func encodeTernaryCarrier(a, b int64) (uint64, error) {
	return encodePackedMuCarrier([]int64{a, b}, ternaryCarrierBound)
}

func decodeTernaryCarrier(code uint64) (int64, int64, error) {
	a, err := decodePackedMuCarrierLane(code, ternaryCarrierBound, ternaryCarrierPackWidth, 0)
	if err != nil {
		return 0, 0, err
	}
	b, err := decodePackedMuCarrierLane(code, ternaryCarrierBound, ternaryCarrierPackWidth, 1)
	if err != nil {
		return 0, 0, err
	}
	return a, b, nil
}

func buildTernaryCarrierDecodePolys(q uint64) ([][]uint64, error) {
	decode, err := buildPackedMuCarrierDecodePolys(ternaryCarrierBound, ternaryCarrierPackWidth, q)
	if err != nil {
		return nil, err
	}
	if len(decode) != ternaryCarrierPackWidth {
		return nil, fmt.Errorf("ternary decode lanes=%d want %d", len(decode), ternaryCarrierPackWidth)
	}
	for lane := range decode {
		if degreeOfPoly(decode[lane], q) > ternaryCarrierAlphabet-1 {
			return nil, fmt.Errorf("ternary decode lane %d degree=%d exceeds %d", lane, degreeOfPoly(decode[lane], q), ternaryCarrierAlphabet-1)
		}
	}
	return decode, nil
}

func buildTernaryCarrierMembershipPoly(q uint64) ([]uint64, error) {
	member, err := buildPackedMuCarrierMembershipPoly(ternaryCarrierBound, ternaryCarrierPackWidth, q)
	if err != nil {
		return nil, err
	}
	if degreeOfPoly(member, q) != ternaryCarrierAlphabet {
		return nil, fmt.Errorf("ternary membership degree=%d want %d", degreeOfPoly(member, q), ternaryCarrierAlphabet)
	}
	return member, nil
}

func degreeOfPoly(coeffs []uint64, q uint64) int {
	for i := len(coeffs) - 1; i >= 0; i-- {
		if q == 0 {
			if coeffs[i] != 0 {
				return i
			}
			continue
		}
		if coeffs[i]%q != 0 {
			return i
		}
	}
	return -1
}

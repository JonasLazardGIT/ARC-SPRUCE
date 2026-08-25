package piop

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v4/ring"
)

func rowHeadOnOmega(ringQ *ring.Ring, omega []uint64, row *ring.Poly, width int) ([]uint64, error) {
	if ringQ == nil || row == nil || len(omega) == 0 || width <= 0 || len(omega) < width {
		return nil, fmt.Errorf("invalid row-head evaluation inputs")
	}
	q := ringQ.Modulus[0]
	coeff := trimPoly(append([]uint64(nil), row.Coeffs[0]...), q)
	head := make([]uint64, width)
	for i := range head {
		head[i] = evalPoly(coeff, omega[i]%q, q)
	}
	return head, nil
}

func powMod(base, exponent, modulus uint64) uint64 {
	if modulus == 0 {
		return 0
	}
	result := uint64(1)
	for exponent > 0 {
		if exponent&1 == 1 {
			result = modMul(result, base, modulus)
		}
		base = modMul(base, base, modulus)
		exponent >>= 1
	}
	return result
}

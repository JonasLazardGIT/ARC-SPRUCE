package ntru

import (
	"fmt"
)

// PublicKeyH computes h = g * f^{-1} (mod q) in R_q.
// f and g are ModQPoly in coefficient domain.
func PublicKeyH(f, g ModQPoly, par Params) (ModQPoly, error) {
	fInv, ok := invertModQ(f, par)
	if !ok {
		return ModQPoly{}, fmt.Errorf("PublicKeyH: f is not invertible in R_q")
	}
	h, err := ConvolveModQ(g, fInv, par)
	if err != nil {
		return ModQPoly{}, fmt.Errorf("PublicKeyH: convolution failed: %w", err)
	}
	return h, nil
}

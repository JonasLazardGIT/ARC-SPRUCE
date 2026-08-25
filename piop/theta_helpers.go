package piop

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v4/ring"
)

// coeffFromNTTPoly returns the coefficient vector of a polynomial given in NTT form.
func coeffFromNTTPoly(ringQ *ring.Ring, pNTT *ring.Poly) ([]uint64, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if pNTT == nil {
		return nil, nil
	}
	q := ringQ.Modulus[0]
	tmp := ringQ.NewPoly()
	ringQ.InvNTT(pNTT, tmp)
	out := append([]uint64(nil), tmp.Coeffs[0]...)
	for i := range out {
		out[i] %= q
	}
	return out, nil
}

// thetaPolyFromNTT interpolates a public Θ polynomial from its values on Ω.
func thetaPolyFromNTT(ringQ *ring.Ring, pNTT *ring.Poly, omega []uint64) (*ring.Poly, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if pNTT == nil {
		return nil, nil
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega")
	}
	if len(omega) > int(ringQ.N) {
		return nil, fmt.Errorf("|Ω|=%d exceeds ring dimension %d", len(omega), ringQ.N)
	}
	q := ringQ.Modulus[0]
	ncols := len(omega)
	head := append([]uint64(nil), pNTT.Coeffs[0][:ncols]...)
	for i := range head {
		head[i] %= q
	}
	coeffs := interpolate(omega, head, q)
	out := ringQ.NewPoly()
	copy(out.Coeffs[0], coeffs)
	ringQ.NTT(out, out)
	return out, nil
}

// thetaCoeffFromNTTBlock interpolates the block-th public Θ polynomial and
// returns its coefficient representation directly.
func thetaCoeffFromNTTBlock(ringQ *ring.Ring, pNTT *ring.Poly, omega []uint64, block, blocks int) ([]uint64, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if pNTT == nil {
		return nil, nil
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega")
	}
	if blocks <= 0 {
		return nil, fmt.Errorf("invalid blocks=%d", blocks)
	}
	if block < 0 || block >= blocks {
		return nil, fmt.Errorf("invalid block index %d (blocks=%d)", block, blocks)
	}
	ncols := len(omega)
	start := block * ncols
	end := start + ncols
	if len(pNTT.Coeffs) == 0 || len(pNTT.Coeffs[0]) < end {
		return nil, fmt.Errorf("public poly too short for block slice [%d,%d)", start, end)
	}
	q := ringQ.Modulus[0]
	head := append([]uint64(nil), pNTT.Coeffs[0][start:end]...)
	for i := range head {
		head[i] %= q
	}
	return trimPoly(interpolate(omega, head, q), q), nil
}

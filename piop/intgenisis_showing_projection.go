package piop

import (
	"fmt"
)

func intGenISISX1HatRow(l *intGenISISShowingRowLayout, block int) (int, error) {
	if l == nil {
		return -1, fmt.Errorf("missing IntGenISIS showing layout")
	}
	if block < 0 || block >= l.ViewRowsPerPoly {
		return -1, fmt.Errorf("IntGenISIS x1 hat block=%d outside rows/poly=%d", block, l.ViewRowsPerPoly)
	}
	if l.X1HatStart < 0 || l.X1HatCount != l.X1Count*l.ViewRowsPerPoly {
		return -1, fmt.Errorf("IntGenISIS x1 hat rows unavailable start=%d count=%d", l.X1HatStart, l.X1HatCount)
	}
	return l.X1HatStart + block, nil
}

func evalCoeffOnOmega(coeff, omega []uint64, q uint64) []uint64 {
	out := make([]uint64, len(omega))
	for i := range omega {
		out[i] = evalPoly(coeff, omega[i]%q, q) % q
	}
	return out
}

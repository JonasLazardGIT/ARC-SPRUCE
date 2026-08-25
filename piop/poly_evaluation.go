package piop

// evalPoly evaluates a base-field polynomial in coefficient order with
// Horner's rule.
func evalPoly(coeffs []uint64, x, q uint64) uint64 {
	if len(coeffs) == 0 {
		return 0
	}
	result := coeffs[len(coeffs)-1] % q
	for i := len(coeffs) - 2; i >= 0; i-- {
		result = modMul(result, x, q)
		result = modAdd(result, coeffs[i]%q, q)
	}
	return result
}

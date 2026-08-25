package piop

func addScaledInto(dst, src []uint64, scale, q uint64) {
	if scale >= q {
		scale %= q
	}
	if scale == 0 {
		return
	}
	limit := len(src)
	if len(dst) < limit {
		limit = len(dst)
	}
	for i := 0; i < limit; i++ {
		v := src[i]
		if v >= q {
			v %= q
		}
		if v == 0 {
			continue
		}
		dst[i] = modAddReduced(dst[i], modMulReduced(v, scale, q), q)
	}
}

// trimPoly removes trailing zero coefficients (mod q) while keeping at least one term.
func trimPoly(coeffs []uint64, q uint64) []uint64 {
	n := len(coeffs)
	for n > 1 {
		if coeffs[n-1]%q != 0 {
			break
		}
		n--
	}
	return coeffs[:n]
}

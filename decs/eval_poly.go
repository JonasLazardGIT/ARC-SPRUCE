package decs

import "arc-spruce.invalid/artifact/internal/modarith"

func mulMod64Reduced(a, b, modulus uint64) uint64 {
	return modarith.MulReduced(a, b, modulus)
}

func addMod64Reduced(a, b, modulus uint64) uint64 {
	return modarith.AddReduced(a, b, modulus)
}

type modReducer64 struct {
	modarith.Reducer64
	mod uint64
}

func newModReducer64(modulus uint64) modReducer64 {
	return modReducer64{Reducer64: modarith.NewReducer64(modulus), mod: modulus}
}

func (r modReducer64) mulReduced(a, b uint64) uint64 {
	return r.MulReduced(a, b)
}

func (r modReducer64) reduceUint64(value uint64) uint64 {
	return r.Reduce(value)
}

func mulMod64(a, b, modulus uint64) uint64 {
	return modarith.Mul(a, b, modulus)
}

func addMod64(a, b, modulus uint64) uint64 {
	return modarith.Add(a, b, modulus)
}

func evalPoly(coefficients []uint64, x, modulus uint64) uint64 {
	if len(coefficients) == 0 {
		return 0
	}
	if x >= modulus {
		x %= modulus
	}
	result := coefficients[len(coefficients)-1]
	if result >= modulus {
		result %= modulus
	}
	for index := len(coefficients) - 2; index >= 0; index-- {
		result = modarith.MulReduced(result, x, modulus)
		coefficient := coefficients[index]
		if coefficient >= modulus {
			coefficient %= modulus
		}
		result = modarith.AddReduced(result, coefficient, modulus)
	}
	return result
}

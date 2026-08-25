// Package modarith provides the shared 64-bit modular arithmetic used by the
// DECS and LVCS layers. Callers must supply a modulus greater than one.
package modarith

import "math/bits"

// Reducer64 is a Barrett-style single-multiply reducer. Moduli that fit in 32
// bits use a division-free reciprocal path; wider moduli use exact 128-bit
// division.
type Reducer64 struct {
	modulus    uint64
	reciprocal uint64
	fast       bool
}

// NewReducer64 prepares a reducer for modulus.
func NewReducer64(modulus uint64) Reducer64 {
	reducer := Reducer64{modulus: modulus}
	if modulus > 1 && modulus <= uint64(^uint32(0)) {
		reducer.reciprocal, _ = bits.Div64(1, 0, modulus)
		reducer.fast = true
	}
	return reducer
}

// Reduce returns value modulo the reducer's modulus.
func (r Reducer64) Reduce(value uint64) uint64 {
	if value < r.modulus {
		return value
	}
	if r.fast {
		quotient, _ := bits.Mul64(value, r.reciprocal)
		remainder := value - quotient*r.modulus
		for remainder >= r.modulus {
			remainder -= r.modulus
		}
		return remainder
	}
	return value % r.modulus
}

// MaxLazyAccumulationTerms reports how many products of reduced values can be
// added to an already reduced accumulator without overflowing uint64.
func (r Reducer64) MaxLazyAccumulationTerms() uint64 {
	if !r.fast || r.modulus <= 1 {
		return 0
	}
	maxProduct := (r.modulus - 1) * (r.modulus - 1)
	return (^uint64(0) - (r.modulus - 1)) / maxProduct
}

// MulReduced returns a*b modulo the reducer's modulus. a and b must already be
// reduced.
func (r Reducer64) MulReduced(a, b uint64) uint64 {
	if r.fast {
		return r.Reduce(a * b)
	}
	return MulReduced(a, b, r.modulus)
}

// MulReduced returns a*b modulo modulus. a and b must already be reduced.
func MulReduced(a, b, modulus uint64) uint64 {
	high, low := bits.Mul64(a, b)
	_, remainder := bits.Div64(high, low, modulus)
	return remainder
}

// AddReduced returns a+b modulo modulus. a and b must already be reduced.
func AddReduced(a, b, modulus uint64) uint64 {
	sum, carry := bits.Add64(a, b, 0)
	if carry == 1 || sum >= modulus {
		sum -= modulus
	}
	return sum
}

// Mul returns a*b modulo modulus.
func Mul(a, b, modulus uint64) uint64 {
	if a >= modulus {
		a %= modulus
	}
	if b >= modulus {
		b %= modulus
	}
	return MulReduced(a, b, modulus)
}

// Add returns a+b modulo modulus.
func Add(a, b, modulus uint64) uint64 {
	if a >= modulus {
		a %= modulus
	}
	if b >= modulus {
		b %= modulus
	}
	return AddReduced(a, b, modulus)
}

// MulAdd returns sum+a*b modulo modulus.
func MulAdd(sum, a, b, modulus uint64) uint64 {
	product := Mul(a, b, modulus)
	if sum >= modulus {
		sum %= modulus
	}
	return AddReduced(sum, product, modulus)
}

package kfield

import (
	"fmt"
	"io"
	"math/bits"
)

func (f *Field) addReduced(a, b uint64) uint64 {
	if f.fastMod {
		s := a + b
		if s >= f.Q {
			s -= f.Q
		}
		return s
	}
	return modAdd(a, b, f.Q)
}

func (f *Field) subReduced(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return a + f.Q - b
}

func (f *Field) mulReduced(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if f.fastMod && hi == 0 {
		qhat, _ := bits.Mul64(lo, f.recip)
		rem := lo - qhat*f.Q
		for rem >= f.Q {
			rem -= f.Q
		}
		return rem
	}
	_, rem := bits.Div64(hi, lo, f.Q)
	return rem
}

// randUint64ModExact samples uniformly from [0, modulus) using rejection
// sampling. The threshold is 2^64 mod modulus, computed with uint64 wraparound;
// accepting values in [threshold, 2^64) leaves an interval whose size is an
// exact multiple of modulus.
func randUint64ModExact(r io.Reader, modulus uint64) (uint64, error) {
	if modulus == 0 {
		return 0, fmt.Errorf("kfield: sample modulo zero")
	}
	threshold := (-modulus) % modulus
	for {
		var buf [8]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		v := uint64(buf[0]) | uint64(buf[1])<<8 | uint64(buf[2])<<16 | uint64(buf[3])<<24 |
			uint64(buf[4])<<32 | uint64(buf[5])<<40 | uint64(buf[6])<<48 | uint64(buf[7])<<56
		if v < threshold {
			continue
		}
		return v % modulus, nil
	}
}

func modAdd(a, b, q uint64) uint64 {
	a %= q
	b %= q
	sum := a + b
	if sum >= q || sum < a {
		sum -= q
	}
	return sum
}

func modSub(a, b, q uint64) uint64 {
	a %= q
	b %= q
	if a >= b {
		return a - b
	}
	return a + q - b
}

func modMul(a, b, q uint64) uint64 {
	a %= q
	b %= q
	hi, lo := bits.Mul64(a, b)
	_, rem := bits.Div64(hi, lo, q)
	return rem
}

func modPow(a, e, q uint64) uint64 {
	if q == 1 {
		return 0
	}
	result := uint64(1 % q)
	base := a % q
	exp := e
	for exp > 0 {
		if exp&1 == 1 {
			result = modMul(result, base, q)
		}
		exp >>= 1
		if exp > 0 {
			base = modMul(base, base, q)
		}
	}
	return result
}

func modInv(a, q uint64) uint64 {
	if a%q == 0 {
		panic("kfield: inverse of zero")
	}
	return modPow(a, q-2, q)
}

// ---------------- Polynomial helpers ----------------

type poly []uint64

func polyTrim(p poly, q uint64) poly {
	if len(p) == 0 {
		return poly{0}
	}
	idx := len(p) - 1
	for idx > 0 {
		if p[idx]%q != 0 {
			break
		}
		idx--
	}
	out := make(poly, idx+1)
	for i := 0; i <= idx; i++ {
		out[i] = p[i] % q
	}
	return out
}

func polySub(a, b poly, q uint64) poly {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	out := make(poly, n)
	for i := 0; i < n; i++ {
		var ai, bi uint64
		if i < len(a) {
			ai = a[i]
		}
		if i < len(b) {
			bi = b[i]
		}
		out[i] = modSub(ai, bi, q)
	}
	return polyTrim(out, q)
}

func polyMul(a, b poly, q uint64) poly {
	if len(a) == 0 || len(b) == 0 {
		return poly{0}
	}
	out := make(poly, len(a)+len(b)-1)
	for i := 0; i < len(a); i++ {
		if a[i]%q == 0 {
			continue
		}
		for j := 0; j < len(b); j++ {
			if b[j]%q == 0 {
				continue
			}
			out[i+j] = modAdd(out[i+j], modMul(a[i], b[j], q), q)
		}
	}
	return polyTrim(out, q)
}

func polyRemainder(a, b poly, q uint64) poly {
	A := polyTrim(a, q)
	B := polyTrim(b, q)
	if len(B) == 1 && B[0] == 0 {
		panic("kfield: divide by zero polynomial")
	}
	if len(A) < len(B) {
		return A
	}
	rem := make(poly, len(A))
	copy(rem, A)
	invLead := modInv(B[len(B)-1], q)
	for i := len(A) - 1; i >= len(B)-1; i-- {
		coeff := rem[i]
		if coeff != 0 {
			coeff = modMul(coeff, invLead, q)
			for j := 0; j < len(B); j++ {
				remIdx := i - j
				rem[remIdx] = modSub(rem[remIdx], modMul(coeff, B[len(B)-1-j], q), q)
			}
		}
		if i == len(B)-1 {
			break
		}
	}
	return polyTrim(rem[:len(B)-1], q)
}

func polyMod(a, b poly, q uint64) poly {
	return polyRemainder(a, b, q)
}

func polyGCD(a, b poly, q uint64) poly {
	A := polyTrim(a, q)
	B := polyTrim(b, q)
	zero := func(p poly) bool { return len(p) == 1 && p[0] == 0 }
	for !zero(B) {
		r := polyRemainder(A, B, q)
		A, B = B, r
	}
	lead := A[len(A)-1]
	inv := modInv(lead, q)
	for i := range A {
		A[i] = modMul(A[i], inv, q)
	}
	return A
}

func polyPowMod(base poly, exp uint64, modulus poly, q uint64) poly {
	result := poly{1}
	b := polyTrim(base, q)
	m := polyTrim(modulus, q)
	e := exp
	for e > 0 {
		if e&1 == 1 {
			result = polyMod(polyMul(result, b, q), m, q)
		}
		e >>= 1
		if e > 0 {
			b = polyMod(polyMul(b, b, q), m, q)
		}
	}
	return polyTrim(result, q)
}

func frobPow(polyX poly, q uint64, modulus poly) poly {
	return polyPowMod(polyX, q, modulus, q)
}

// isIrreducible implements the Ben-Or/Frobenius irreducibility test for prime fields.
func isIrreducible(q uint64, f poly) bool {
	f = polyTrim(f, q)
	if len(f) <= 1 {
		return false
	}
	n := len(f) - 1
	x := poly{0, 1}
	xp := poly{0, 1}
	for i := 1; i <= n/2; i++ {
		xp = frobPow(xp, q, f)
		g := polyGCD(polySub(xp, x, q), f, q)
		if len(g) > 1 {
			return false
		}
	}
	xp = poly{0, 1}
	for i := 0; i < n; i++ {
		xp = frobPow(xp, q, f)
	}
	diff := polyTrim(polySub(xp, x, q), q)
	return len(diff) == 1 && diff[0] == 0
}

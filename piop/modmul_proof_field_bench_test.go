package piop

import (
	"math/bits"
	"testing"
)

var proofFieldModMulBenchSink uint64
var proofFieldModMulBenchModulus = proofBaseFieldModulus

func modMulProofFieldReference(a, b, q uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, rem := bits.Div64(hi, lo, q)
	return rem
}

func modMulProofFieldDispatchReference(a, b, q uint64) uint64 {
	if a >= q {
		a %= q
	}
	if b >= q {
		b %= q
	}
	return modMulProofFieldReference(a, b, q)
}

func TestModMulProofFieldReducedDifferential(t *testing.T) {
	quotient, _ := bits.Div64(1, 0, proofBaseFieldModulus)
	if quotient != proofBaseFieldReciprocal {
		t.Fatalf("reciprocal=%d want floor(2^64/q)=%d", proofBaseFieldReciprocal, quotient)
	}

	boundary := []uint64{0, 1, 2, proofBaseFieldModulus/2 - 1, proofBaseFieldModulus / 2, proofBaseFieldModulus - 2, proofBaseFieldModulus - 1}
	for _, a := range boundary {
		for _, b := range boundary {
			got := modMulProofFieldReduced(a, b)
			want := modMulProofFieldReference(a, b, proofBaseFieldModulus)
			if got != want {
				t.Fatalf("boundary %d*%d: got %d want %d", a, b, got, want)
			}
		}
	}

	// Deterministically cover one million pairs across the complete canonical
	// operand range and full-width inputs through the public modMul helper.
	x := uint64(0x9e3779b97f4a7c15)
	for i := 0; i < 1<<20; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		aFull := x
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		bFull := x
		a := aFull % proofBaseFieldModulus
		b := bFull % proofBaseFieldModulus
		want := modMulProofFieldReference(a, b, proofBaseFieldModulus)
		if got := modMulProofFieldReduced(a, b); got != want {
			t.Fatalf("canonical sample %d: %d*%d got %d want %d", i, a, b, got, want)
		}
		if got := modMul(aFull, bFull, proofBaseFieldModulus); got != want {
			t.Fatalf("full-width sample %d: got %d want %d", i, got, want)
		}
	}
}

func benchmarkProofFieldModMul(b *testing.B, multiply func(uint64, uint64) uint64) {
	const values = 1024
	var as, bs [values]uint64
	x := uint64(0x9e3779b97f4a7c15)
	for i := range as {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		as[i] = x % proofBaseFieldModulus
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		bs[i] = x % proofBaseFieldModulus
	}
	b.ReportAllocs()
	b.ResetTimer()
	acc := uint64(0)
	for i := 0; i < b.N; i++ {
		j := i & (values - 1)
		acc ^= multiply(as[j], bs[j])
	}
	proofFieldModMulBenchSink = acc
}

func BenchmarkProofFieldModMulReference(b *testing.B) {
	q := proofFieldModMulBenchModulus
	benchmarkProofFieldModMul(b, func(a, c uint64) uint64 {
		return modMulProofFieldReference(a, c, q)
	})
}

func BenchmarkProofFieldModMulReciprocal(b *testing.B) {
	benchmarkProofFieldModMul(b, modMulProofFieldReduced)
}

func BenchmarkProofFieldModMulDispatchReference(b *testing.B) {
	q := proofFieldModMulBenchModulus
	benchmarkProofFieldModMul(b, func(a, c uint64) uint64 {
		return modMulProofFieldDispatchReference(a, c, q)
	})
}

func BenchmarkProofFieldModMulDispatchReciprocal(b *testing.B) {
	q := proofFieldModMulBenchModulus
	benchmarkProofFieldModMul(b, func(a, c uint64) uint64 {
		return modMul(a, c, q)
	})
}

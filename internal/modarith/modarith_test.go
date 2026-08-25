package modarith

import (
	"math/big"
	"math/bits"
	"testing"
)

func TestOperationsMatchBigInt(t *testing.T) {
	moduli := []uint64{3, 12289, 4294967291, 4294967311, 2305843009213693951}
	values := []uint64{0, 1, 2, 12288, 1 << 31, 1 << 63, ^uint64(0)}
	for _, modulus := range moduli {
		reducer := NewReducer64(modulus)
		for _, a := range values {
			if got, want := reducer.Reduce(a), a%modulus; got != want {
				t.Fatalf("Reduce(%d) mod %d=%d want=%d", a, modulus, got, want)
			}
			for _, b := range values {
				if got, want := Mul(a, b, modulus), bigMulMod(a, b, modulus); got != want {
					t.Fatalf("Mul(%d,%d) mod %d=%d want=%d", a, b, modulus, got, want)
				}
				if got, want := Add(a, b, modulus), bigAddMod(a, b, modulus); got != want {
					t.Fatalf("Add(%d,%d) mod %d=%d want=%d", a, b, modulus, got, want)
				}
				if got, want := MulAdd(a, b, ^b, modulus), bigMulAddMod(a, b, ^b, modulus); got != want {
					t.Fatalf("MulAdd mismatch mod %d: got=%d want=%d", modulus, got, want)
				}
			}
		}
	}
}

func TestReducerMatchesExactDivision(t *testing.T) {
	moduli := []uint64{2, 17, 65537, 1017857, uint64(^uint32(0)), uint64(^uint32(0)) + 16}
	values := []uint64{0, 1, 2, 16, 1 << 20, 1 << 32, 1 << 48, ^uint64(0)}
	for _, modulus := range moduli {
		reducer := NewReducer64(modulus)
		for _, value := range values {
			if got, want := reducer.Reduce(value), value%modulus; got != want {
				t.Fatalf("Reduce mod=%d value=%d got=%d want=%d", modulus, value, got, want)
			}
		}
		factors := []uint64{0, 1, 2, modulus / 2, modulus - 2, modulus - 1}
		for _, left := range factors {
			for _, right := range factors {
				high, low := bits.Mul64(left, right)
				_, want := bits.Div64(high, low, modulus)
				if got := reducer.MulReduced(left, right); got != want {
					t.Fatalf("MulReduced mod=%d left=%d right=%d got=%d want=%d", modulus, left, right, got, want)
				}
			}
		}
	}
}

func TestReducerLazyAccumulationBound(t *testing.T) {
	maximum := new(big.Int).SetUint64(^uint64(0))
	for _, modulus := range []uint64{2, 17, 65537, 1017857, uint64(^uint32(0))} {
		limit := NewReducer64(modulus).MaxLazyAccumulationTerms()
		if limit == 0 {
			t.Fatalf("modulus=%d unexpectedly has no lazy accumulation capacity", modulus)
		}
		product := new(big.Int).SetUint64((modulus - 1) * (modulus - 1))
		carried := new(big.Int).SetUint64(modulus - 1)
		atLimit := new(big.Int).Mul(new(big.Int).SetUint64(limit), product)
		atLimit.Add(atLimit, carried)
		if atLimit.Cmp(maximum) > 0 {
			t.Fatalf("modulus=%d limit=%d overflows", modulus, limit)
		}
		overLimit := new(big.Int).Add(new(big.Int).Set(atLimit), product)
		if overLimit.Cmp(maximum) <= 0 {
			t.Fatalf("modulus=%d limit=%d is not maximal", modulus, limit)
		}
	}
	if got := NewReducer64(uint64(^uint32(0)) + 16).MaxLazyAccumulationTerms(); got != 0 {
		t.Fatalf("wide modulus returned lazy limit %d", got)
	}
}

func bigMulMod(a, b, modulus uint64) uint64 {
	product := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
	return product.Mod(product, new(big.Int).SetUint64(modulus)).Uint64()
}

func bigAddMod(a, b, modulus uint64) uint64 {
	sum := new(big.Int).Add(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
	return sum.Mod(sum, new(big.Int).SetUint64(modulus)).Uint64()
}

func bigMulAddMod(sum, a, b, modulus uint64) uint64 {
	value := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
	value.Add(value, new(big.Int).SetUint64(sum))
	return value.Mod(value, new(big.Int).SetUint64(modulus)).Uint64()
}

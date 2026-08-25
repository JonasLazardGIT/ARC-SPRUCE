package kfield

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"testing"
	"testing/iotest"
)

const testQ = 1017857 // the maintained ~20-bit prover modulus

// refMul independently computes a*b in F_q[X]/(chi) via big.Int, as a check on
// the lazy small-field multiply.
func refMul(q uint64, chi, a, b []uint64) []uint64 {
	theta := len(chi) - 1
	Q := new(big.Int).SetUint64(q)
	res := make([]*big.Int, 2*theta-1)
	for i := range res {
		res[i] = new(big.Int)
	}
	for i := 0; i < theta; i++ {
		ai := new(big.Int).SetUint64(a[i] % q)
		for j := 0; j < theta; j++ {
			t := new(big.Int).Mul(ai, new(big.Int).SetUint64(b[j]%q))
			res[i+j].Add(res[i+j], t)
		}
	}
	// reduce modulo the monic chi: x^theta == -(sum_{j<theta} chi[j] x^j)
	for k := 2*theta - 2; k >= theta; k-- {
		c := new(big.Int).Mod(res[k], Q)
		if c.Sign() == 0 {
			continue
		}
		m := k - theta
		for j := 0; j < theta; j++ {
			t := new(big.Int).Mul(c, new(big.Int).SetUint64(chi[j]%q))
			res[m+j].Sub(res[m+j], t)
		}
		res[k].SetInt64(0)
	}
	out := make([]uint64, theta)
	for i := 0; i < theta; i++ {
		out[i] = new(big.Int).Mod(res[i], Q).Uint64()
	}
	return out
}

func randLimbs(rng *rand.Rand, theta int, q uint64) []uint64 {
	l := make([]uint64, theta)
	for i := range l {
		l[i] = rng.Uint64() % q
	}
	return l
}

func TestMulMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(20260713))
	for _, theta := range []int{2, 3, 5, 7, 16, 24} {
		chi, err := findIrreducibleForTest(theta, rng)
		if err != nil {
			t.Fatalf("theta=%d findIrreducibleForTest: %v", theta, err)
		}
		f, err := New(testQ, theta, chi)
		if err != nil {
			t.Fatalf("theta=%d New: %v", theta, err)
		}
		for iter := 0; iter < 200; iter++ {
			a := Elem{Limb: randLimbs(rng, theta, testQ)}
			b := Elem{Limb: randLimbs(rng, theta, testQ)}
			got := f.Mul(a, b)
			want := refMul(testQ, chi, a.Limb, b.Limb)
			for i := 0; i < theta; i++ {
				if got.Limb[i] != want[i] {
					t.Fatalf("theta=%d iter=%d limb %d: got %d want %d", theta, iter, i, got.Limb[i], want[i])
				}
			}
		}
	}
}

func genericMulIntoForTest(field *Field, dst *Elem, a, b Elem) {
	field.ensureElem(dst)
	if field.Theta <= stackMulDeg {
		var tmp [2 * stackMulDeg]uint64
		field.mulIntoTmp(dst.Limb, tmp[:2*field.Theta], a, b)
		return
	}
	tmp := make([]uint64, 2*field.Theta)
	field.mulIntoTmp(dst.Limb, tmp, a, b)
}

func TestSpecializedMulIntoMatchesGenericReferenceAndAliases(t *testing.T) {
	rng := rand.New(rand.NewSource(2026080702))
	for _, theta := range []int{6, 7, 10, 13} {
		profile, ok := LookupSmallWoodFieldProfile(testQ, theta)
		if !ok {
			t.Fatalf("missing maintained theta=%d profile", theta)
		}
		field, err := newUncheckedForTest(profile.Q, profile.Theta, profile.Chi)
		if err != nil {
			t.Fatal(err)
		}
		if !field.lazyMul {
			t.Fatalf("theta=%d maintained profile did not enable lazy multiplication", theta)
		}
		for iteration := 0; iteration < 400; iteration++ {
			a := Elem{Limb: randLimbs(rng, theta, field.Q)}
			b := Elem{Limb: randLimbs(rng, theta, field.Q)}
			if iteration%11 == 0 {
				a.Limb[iteration%theta] += uint64(iteration%5+1) * field.Q
				b.Limb[(iteration*3)%theta] += uint64(iteration%7+1) * field.Q
			}
			got := Elem{Limb: make([]uint64, theta)}
			field.MulInto(&got, a, b)
			generic := Elem{Limb: make([]uint64, theta)}
			genericMulIntoForTest(field, &generic, a, b)
			want := Elem{Limb: refMul(field.Q, field.Chi, a.Limb, b.Limb)}
			if !equalElemMod(field, got, generic) || !equalElemMod(field, got, want) {
				t.Fatalf("theta=%d iteration=%d specialized=%v generic=%v reference=%v", theta, iteration, got.Limb, generic.Limb, want.Limb)
			}

			aliasA := Elem{Limb: append([]uint64(nil), a.Limb...)}
			field.MulInto(&aliasA, aliasA, b)
			if !equalElemMod(field, aliasA, want) {
				t.Fatalf("theta=%d iteration=%d dst/a alias mismatch", theta, iteration)
			}
			aliasB := Elem{Limb: append([]uint64(nil), b.Limb...)}
			field.MulInto(&aliasB, a, aliasB)
			if !equalElemMod(field, aliasB, want) {
				t.Fatalf("theta=%d iteration=%d dst/b alias mismatch", theta, iteration)
			}
			if iteration%17 == 0 {
				aliasBoth := Elem{Limb: append([]uint64(nil), a.Limb...)}
				wantSquare := Elem{Limb: refMul(field.Q, field.Chi, a.Limb, a.Limb)}
				field.MulInto(&aliasBoth, aliasBoth, aliasBoth)
				if !equalElemMod(field, aliasBoth, wantSquare) {
					t.Fatalf("theta=%d iteration=%d dst/a/b alias mismatch", theta, iteration)
				}
			}

			accStart := Elem{Limb: randLimbs(rng, theta, field.Q)}
			wantSub := field.Sub(accStart, generic)
			gotSub := Elem{Limb: append([]uint64(nil), accStart.Limb...)}
			field.SubMulInto(&gotSub, a, b)
			if !equalElemMod(field, gotSub, wantSub) {
				t.Fatalf("theta=%d iteration=%d SubMulInto mismatch", theta, iteration)
			}
		}
	}
}

func TestSquareIntoMatchesMulAndReference(t *testing.T) {
	rng := rand.New(rand.NewSource(20260807))
	for _, theta := range []int{2, 5, 7, 10, 13, 16, 24} {
		chi, err := findIrreducibleForTest(theta, rng)
		if err != nil {
			t.Fatalf("theta=%d findIrreducibleForTest: %v", theta, err)
		}
		field, err := New(testQ, theta, chi)
		if err != nil {
			t.Fatalf("theta=%d New: %v", theta, err)
		}
		for iter := 0; iter < 200; iter++ {
			limbs := randLimbs(rng, theta, testQ)
			if iter%7 == 0 {
				limbs[iter%theta] += 3 * testQ // exercise normalization
			}
			a := Elem{Limb: limbs}
			got := Elem{Limb: make([]uint64, theta)}
			field.SquareInto(&got, a)
			wantMul := field.Mul(a, a)
			wantRef := refMul(testQ, chi, a.Limb, a.Limb)
			if !equalElemMod(field, got, wantMul) || !equalElemMod(field, got, Elem{Limb: wantRef}) {
				t.Fatalf("theta=%d iter=%d square=%v mul=%v ref=%v", theta, iter, got.Limb, wantMul.Limb, wantRef)
			}
			alias := Elem{Limb: append([]uint64(nil), a.Limb...)}
			field.SquareInto(&alias, alias)
			if !equalElemMod(field, alias, got) {
				t.Fatalf("theta=%d iter=%d alias square=%v want=%v", theta, iter, alias.Limb, got.Limb)
			}
		}
	}
}

func TestNewUncheckedMatchesNew(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, theta := range []int{2, 7, 16} {
		chi, err := findIrreducibleForTest(theta, rng)
		if err != nil {
			t.Fatalf("findIrreducibleForTest: %v", err)
		}
		checked, err := New(testQ, theta, chi)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		unchecked, err := newUncheckedForTest(testQ, theta, chi)
		if err != nil {
			t.Fatalf("newUncheckedForTest: %v", err)
		}
		for iter := 0; iter < 100; iter++ {
			a := Elem{Limb: randLimbs(rng, theta, testQ)}
			b := Elem{Limb: randLimbs(rng, theta, testQ)}
			g1 := checked.Mul(a, b)
			g2 := unchecked.Mul(a, b)
			for i := 0; i < theta; i++ {
				if g1.Limb[i] != g2.Limb[i] {
					t.Fatalf("theta=%d checked/unchecked mismatch limb %d: %d vs %d", theta, i, g1.Limb[i], g2.Limb[i])
				}
			}
		}
	}
}

// TestInverseRoundTrip exercises Mul + Inv (a * a^-1 == 1).
func TestInverseRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	for _, theta := range []int{2, 5, 16} {
		chi, err := findIrreducibleForTest(theta, rng)
		if err != nil {
			t.Fatalf("findIrreducibleForTest: %v", err)
		}
		f, err := New(testQ, theta, chi)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		one := f.One()
		for iter := 0; iter < 20; iter++ {
			a := Elem{Limb: randLimbs(rng, theta, testQ)}
			if f.IsZero(a) {
				continue
			}
			inv := f.Inv(a)
			prod := f.Mul(a, inv)
			for i := 0; i < theta; i++ {
				if prod.Limb[i] != one.Limb[i] {
					t.Fatalf("theta=%d a*a^-1 != 1 at limb %d: %d", theta, i, prod.Limb[i])
				}
			}
		}
	}
}

func TestMulNormalizesInputLimbs(t *testing.T) {
	rng := rand.New(rand.NewSource(1234))
	chi, err := findIrreducibleForTest(5, rng)
	if err != nil {
		t.Fatalf("findIrreducibleForTest: %v", err)
	}
	f, err := New(testQ, 5, chi)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	a := Elem{Limb: []uint64{testQ + 1, 2*testQ + 3, 4, 5, 3*testQ + 6}}
	b := Elem{Limb: []uint64{2*testQ + 7, 8, testQ + 9, 10, 11}}
	got := f.Mul(a, b)
	want := refMul(testQ, chi, a.Limb, b.Limb)
	for i := range want {
		if got.Limb[i] != want[i] {
			t.Fatalf("limb %d: got %d want %d", i, got.Limb[i], want[i])
		}
	}
}

func TestMulUsesReducedFallbackOutsideLazyBound(t *testing.T) {
	for _, q := range []uint64{uint64(^uint32(0)), uint64(^uint32(0)) + 16} {
		chi := []uint64{1, 1, 1}
		f, err := newUncheckedForTest(q, 2, chi)
		if err != nil {
			t.Fatalf("q=%d newUncheckedForTest: %v", q, err)
		}
		if f.lazyMul {
			t.Fatalf("q=%d unexpectedly selected lazy multiplication", q)
		}
		a := Elem{Limb: []uint64{q - 1, q - 2}}
		b := Elem{Limb: []uint64{q - 3, q - 4}}
		got := f.Mul(a, b)
		want := refMul(q, chi, a.Limb, b.Limb)
		for i := range want {
			if got.Limb[i] != want[i] {
				t.Fatalf("q=%d limb=%d got=%d want=%d", q, i, got.Limb[i], want[i])
			}
		}
	}
}

func TestMulHeapScratchMatchesReference(t *testing.T) {
	const theta = stackMulDeg + 1
	chi := make([]uint64, theta+1)
	for i := 0; i < theta; i++ {
		chi[i] = uint64(i + 1)
	}
	chi[theta] = 1
	f, err := newUncheckedForTest(testQ, theta, chi)
	if err != nil {
		t.Fatalf("newUncheckedForTest: %v", err)
	}
	if !f.lazyMul {
		t.Fatal("maintained modulus unexpectedly disabled lazy multiplication")
	}
	rng := rand.New(rand.NewSource(5678))
	a := Elem{Limb: randLimbs(rng, theta, testQ)}
	b := Elem{Limb: randLimbs(rng, theta, testQ)}
	got := f.Mul(a, b)
	want := refMul(testQ, chi, a.Limb, b.Limb)
	for i := range want {
		if got.Limb[i] != want[i] {
			t.Fatalf("limb=%d got=%d want=%d", i, got.Limb[i], want[i])
		}
	}
}

func TestNewUncheckedTrustBoundary(t *testing.T) {
	reducible := []uint64{0, 0, 1}
	if _, err := New(testQ, 2, reducible); err == nil {
		t.Fatal("New accepted a reducible polynomial")
	}
	if _, err := newUncheckedForTest(testQ, 2, reducible); err != nil {
		t.Fatalf("newUncheckedForTest rejected structurally valid trusted input: %v", err)
	}
}

func TestRandomElementRejectsBiasedUint64Prefix(t *testing.T) {
	const q = uint64(10)
	f, err := newUncheckedForTest(q, 2, []uint64{1, 0, 1})
	if err != nil {
		t.Fatalf("newUncheckedForTest: %v", err)
	}

	// 2^64 mod 10 = 6. Values below 6 must be rejected; 27 and 8 are
	// the first accepted draws for the two limbs.
	var encoded bytes.Buffer
	for _, v := range []uint64{0, 5, 27, 8} {
		if err := binary.Write(&encoded, binary.LittleEndian, v); err != nil {
			t.Fatalf("encode draw: %v", err)
		}
	}
	got, err := f.RandomElement(&encoded)
	if err != nil {
		t.Fatalf("RandomElement: %v", err)
	}
	if len(got.Limb) != 2 || got.Limb[0] != 7 || got.Limb[1] != 8 {
		t.Fatalf("RandomElement limbs=%v want [7 8]", got.Limb)
	}
	if encoded.Len() != 0 {
		t.Fatalf("RandomElement left %d unread bytes", encoded.Len())
	}
}

func TestRandomElementPropagatesReaderErrorAfterRejection(t *testing.T) {
	const q = uint64(10)
	f, err := newUncheckedForTest(q, 1, []uint64{1, 1})
	if err != nil {
		t.Fatalf("newUncheckedForTest: %v", err)
	}

	var rejected [8]byte
	binary.LittleEndian.PutUint64(rejected[:], 5) // below 2^64 mod 10
	wantErr := errors.New("entropy unavailable")
	reader := io.MultiReader(bytes.NewReader(rejected[:]), iotest.ErrReader(wantErr))
	if _, err := f.RandomElement(reader); !errors.Is(err, wantErr) {
		t.Fatalf("RandomElement error=%v want wrapped %v", err, wantErr)
	}
}

func testUncheckedField(t testing.TB, theta int) *Field {
	t.Helper()
	chi := make([]uint64, theta+1)
	chi[0] = 1
	chi[theta] = 1
	f, err := newUncheckedForTest(testQ, theta, chi)
	if err != nil {
		t.Fatalf("newUncheckedForTest(theta=%d): %v", theta, err)
	}
	return f
}

func equalElemMod(f *Field, a, b Elem) bool {
	if len(a.Limb) != f.Theta || len(b.Limb) != f.Theta {
		return false
	}
	for i := 0; i < f.Theta; i++ {
		if a.Limb[i]%f.Q != b.Limb[i]%f.Q {
			return false
		}
	}
	return true
}

func refLinearCombinationBase(q uint64, theta int, values []Elem, scalars []uint64) Elem {
	modulus := new(big.Int).SetUint64(q)
	out := Elem{Limb: make([]uint64, theta)}
	for limb := 0; limb < theta; limb++ {
		acc := new(big.Int)
		for i := range values {
			value := new(big.Int).SetUint64(values[i].Limb[limb])
			scalar := new(big.Int).SetUint64(scalars[i])
			acc.Add(acc, new(big.Int).Mul(value, scalar))
		}
		out.Limb[limb] = acc.Mod(acc, modulus).Uint64()
	}
	return out
}

func TestIdentityAndBaseFieldIntoPrimitives(t *testing.T) {
	for _, theta := range []int{7, 13, 33} {
		t.Run(fmt.Sprintf("theta%d", theta), func(t *testing.T) {
			f := testUncheckedField(t, theta)
			srcCoords := make([]uint64, theta)
			for i := range srcCoords {
				srcCoords[i] = testQ*uint64(i+1) + uint64(3*i+2)
			}
			src := Elem{Limb: srcCoords}

			var zero, one, embedded, set, scaled Elem
			f.ZeroInto(&zero)
			f.OneInto(&one)
			f.EmbedFInto(&embedded, testQ+41)
			f.SetInto(&set, src)
			f.ScaleBaseInto(&scaled, src, testQ+17)
			if !equalElemMod(f, zero, f.Zero()) {
				t.Fatal("ZeroInto differs from Zero")
			}
			if !equalElemMod(f, one, f.One()) {
				t.Fatal("OneInto differs from One")
			}
			if !equalElemMod(f, embedded, f.EmbedF(testQ+41)) {
				t.Fatal("EmbedFInto differs from EmbedF")
			}
			if !equalElemMod(f, set, f.Normalize(src)) {
				t.Fatal("SetInto differs from Normalize")
			}
			wantScaled := f.Mul(f.EmbedF(17), f.Normalize(src))
			if !equalElemMod(f, scaled, wantScaled) {
				t.Fatal("ScaleBaseInto differs from embedded multiplication")
			}
		})
	}
}

func TestIntoPrimitivesAreSafeForOverlappingViews(t *testing.T) {
	f := testUncheckedField(t, 7)

	setBacking := []uint64{2, 3, 5, 7, 11, 13, 17, 19}
	setSrc := Elem{Limb: setBacking[:7]}
	wantSet := f.Normalize(setSrc)
	setDst := Elem{Limb: setBacking[1:8]}
	f.SetInto(&setDst, setSrc)
	if !equalElemMod(f, setDst, wantSet) {
		t.Fatalf("overlapping SetInto=%v want %v", setDst.Limb, wantSet.Limb)
	}

	scaleBacking := []uint64{23, 29, 31, 37, 41, 43, 47, 53}
	scaleSrc := Elem{Limb: scaleBacking[:7]}
	wantScale := f.Mul(f.EmbedF(59), f.Normalize(scaleSrc))
	scaleDst := Elem{Limb: scaleBacking[1:8]}
	f.ScaleBaseInto(&scaleDst, scaleSrc, 59)
	if !equalElemMod(f, scaleDst, wantScale) {
		t.Fatalf("overlapping ScaleBaseInto=%v want %v", scaleDst.Limb, wantScale.Limb)
	}
}

func TestEvalFPolyAtKIntoMatchesWrapperAndAliasesPoint(t *testing.T) {
	for _, theta := range []int{7, 13, 33} {
		t.Run(fmt.Sprintf("theta%d", theta), func(t *testing.T) {
			f := testUncheckedField(t, theta)
			coords := make([]uint64, theta)
			for i := range coords {
				coords[i] = uint64(2*i + 1)
			}
			coeff := []uint64{testQ + 3, 5, 7, testQ*2 + 11, 13}
			point := f.Phi(coords)
			want := f.EvalFPolyAtK(coeff, point)

			got := Elem{Limb: make([]uint64, theta)}
			f.EvalFPolyAtKInto(&got, coeff, point)
			if !equalElemMod(f, got, want) {
				t.Fatalf("EvalFPolyAtKInto=%v want %v", got.Limb, want.Limb)
			}

			aliased := f.Phi(coords)
			f.EvalFPolyAtKInto(&aliased, coeff, aliased)
			if !equalElemMod(f, aliased, want) {
				t.Fatalf("aliased EvalFPolyAtKInto=%v want %v", aliased.Limb, want.Limb)
			}

			backing := append(append([]uint64(nil), coords...), 0)
			overlapPoint := Elem{Limb: backing[:theta]}
			overlapDst := Elem{Limb: backing[1 : theta+1]}
			f.EvalFPolyAtKInto(&overlapDst, coeff, overlapPoint)
			if !equalElemMod(f, overlapDst, want) {
				t.Fatalf("overlapping EvalFPolyAtKInto=%v want %v", overlapDst.Limb, want.Limb)
			}
		})
	}
}

func TestLinearCombinationBaseIntoMatchesRepeatedAddMul(t *testing.T) {
	chi, err := findIrreducibleForTest(7, rand.New(rand.NewSource(20260806)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := New(testQ, 7, chi)
	if err != nil {
		t.Fatal(err)
	}
	values := make([]Elem, 37)
	scalars := make([]uint64, len(values))
	for i := range values {
		values[i] = f.Zero()
		scalars[i] = uint64(17*i*i + 9)
		for limb := range values[i].Limb {
			values[i].Limb[limb] = uint64((i+3)*(limb+5)*7919) % f.Q
		}
	}
	want := f.Zero()
	for i := range values {
		f.AddMulBaseInto(&want, values[i], scalars[i])
	}
	got := f.Zero()
	f.LinearCombinationBaseInto(&got, values, scalars)
	if !equalElemMod(f, got, want) {
		t.Fatalf("linear combination=%v want %v", got.Limb, want.Limb)
	}

	alias := Elem{Limb: append([]uint64(nil), values[0].Limb...)}
	aliasValues := append([]Elem(nil), values...)
	aliasValues[0] = alias
	wantAlias := f.Zero()
	for i := range aliasValues {
		f.AddMulBaseInto(&wantAlias, aliasValues[i], scalars[i])
	}
	f.LinearCombinationBaseInto(&alias, aliasValues, scalars)
	if !equalElemMod(f, alias, wantAlias) {
		t.Fatalf("aliased linear combination=%v want %v", alias.Limb, wantAlias.Limb)
	}
}

func TestLinearCombinationBaseIntoDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(20260807))
	for _, theta := range []int{5, 7, 10, 13, 16} {
		field := testUncheckedField(t, theta)
		for _, terms := range []int{0, 1, 18, 32, 257} {
			values := make([]Elem, terms)
			scalars := make([]uint64, terms)
			for i := range values {
				values[i] = Elem{Limb: randLimbs(rng, theta, field.Q)}
				scalars[i] = rng.Uint64() % field.Q
			}
			want := refLinearCombinationBase(field.Q, theta, values, scalars)

			fast := Elem{Limb: make([]uint64, theta)}
			if !field.LinearCombinationBaseReducedInto(&fast, values, scalars) {
				t.Fatalf("theta=%d terms=%d canonical fast path rejected", theta, terms)
			}
			if !equalElemMod(field, fast, want) {
				t.Fatalf("theta=%d terms=%d fast=%v want=%v", theta, terms, fast.Limb, want.Limb)
			}

			got := Elem{Limb: make([]uint64, theta)}
			field.LinearCombinationBaseInto(&got, values, scalars)
			if !equalElemMod(field, got, want) {
				t.Fatalf("theta=%d terms=%d automatic=%v want=%v", theta, terms, got.Limb, want.Limb)
			}
		}
	}
}

func TestLinearCombinationBaseReducedIntoRejectsNoncanonicalWithoutMutation(t *testing.T) {
	field := testUncheckedField(t, 7)
	values := []Elem{
		{Limb: []uint64{1, 2, 3, 4, 5, 6, 7}},
		{Limb: []uint64{8, 9, 10, 11, 12, 13, 14}},
	}
	scalars := []uint64{17, 19}

	for _, mutate := range []struct {
		name string
		fn   func([]Elem, []uint64)
	}{
		{
			name: "value",
			fn: func(v []Elem, _ []uint64) {
				v[1].Limb[4] = field.Q + 23
			},
		},
		{
			name: "scalar",
			fn: func(_ []Elem, s []uint64) {
				s[0] = field.Q + 29
			},
		},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			caseValues := make([]Elem, len(values))
			for i := range values {
				caseValues[i] = Elem{Limb: append([]uint64(nil), values[i].Limb...)}
			}
			caseScalars := append([]uint64(nil), scalars...)
			mutate.fn(caseValues, caseScalars)

			dst := Elem{Limb: []uint64{31, 37, 41, 43, 47, 53, 59}}
			before := append([]uint64(nil), dst.Limb...)
			if field.LinearCombinationBaseReducedInto(&dst, caseValues, caseScalars) {
				t.Fatal("reduced path accepted a noncanonical input")
			}
			for i := range before {
				if dst.Limb[i] != before[i] {
					t.Fatalf("destination changed at limb %d: got %d want %d", i, dst.Limb[i], before[i])
				}
			}

			want := refLinearCombinationBase(field.Q, field.Theta, caseValues, caseScalars)
			field.LinearCombinationBaseInto(&dst, caseValues, caseScalars)
			if !equalElemMod(field, dst, want) {
				t.Fatalf("fallback=%v want=%v", dst.Limb, want.Limb)
			}
		})
	}
}

func TestLinearCombinationBaseAccumulatorBound(t *testing.T) {
	maxUint64 := new(big.Int).SetUint64(^uint64(0))
	for _, q := range []uint64{0, 1, 2, testQ, uint64(^uint32(0)), uint64(^uint32(0)) + 1, ^uint64(0)} {
		got := lazyLinearCombinationMaxTerms(q)
		var want uint64
		switch q {
		case 0:
			want = 0
		case 1:
			want = ^uint64(0)
		default:
			qm1 := new(big.Int).SetUint64(q - 1)
			denominator := new(big.Int).Mul(qm1, qm1)
			want = new(big.Int).Quo(maxUint64, denominator).Uint64()
		}
		if got != want {
			t.Fatalf("q=%d max terms=%d want %d", q, got, want)
		}
	}

	// Close to 2^32, only one worst-case product fits. Two terms must reject
	// the lazy path and the generic fallback must remain exact.
	q := uint64(^uint32(0))
	field, err := newUncheckedForTest(q, 2, []uint64{1, 1, 1})
	if err != nil {
		t.Fatal(err)
	}
	values := []Elem{
		{Limb: []uint64{q - 1, q - 2}},
		{Limb: []uint64{q - 3, q - 4}},
	}
	scalars := []uint64{q - 5, q - 6}
	dst := Elem{Limb: []uint64{7, 11}}
	if field.LinearCombinationBaseReducedInto(&dst, values, scalars) {
		t.Fatal("reduced path accepted a batch beyond its accumulator bound")
	}
	want := refLinearCombinationBase(q, field.Theta, values, scalars)
	field.LinearCombinationBaseInto(&dst, values, scalars)
	if !equalElemMod(field, dst, want) {
		t.Fatalf("bounded fallback=%v want=%v", dst.Limb, want.Limb)
	}
}

func TestMaintainedIntoPrimitivesDoNotAllocate(t *testing.T) {
	for _, theta := range []int{7, 13} {
		t.Run(fmt.Sprintf("theta%d", theta), func(t *testing.T) {
			f := testUncheckedField(t, theta)
			src := Elem{Limb: make([]uint64, theta)}
			dst := Elem{Limb: make([]uint64, theta)}
			values := make([]Elem, 18)
			scalars := make([]uint64, len(values))
			for i := range values {
				values[i] = Elem{Limb: make([]uint64, theta)}
				scalars[i] = uint64(23 + i)
			}
			for i := range src.Limb {
				src.Limb[i] = uint64(i + 1)
			}
			coeff := []uint64{3, 5, 7, 11, 13}
			allocs := testing.AllocsPerRun(1000, func() {
				f.ZeroInto(&dst)
				f.OneInto(&dst)
				f.SetInto(&dst, src)
				f.EmbedFInto(&dst, 17)
				f.ScaleBaseInto(&dst, src, 19)
				f.EvalFPolyAtKInto(&dst, coeff, src)
				f.SquareInto(&dst, src)
				f.LinearCombinationBaseInto(&dst, values, scalars)
				if !f.LinearCombinationBaseReducedInto(&dst, values, scalars) {
					panic("canonical reduced linear combination rejected")
				}
			})
			if allocs != 0 {
				t.Fatalf("Into primitives allocate %.2f objects/run", allocs)
			}
		})
	}
}

func BenchmarkMul(b *testing.B) {
	for _, theta := range []int{7, 16} {
		b.Run(fmt.Sprintf("theta%d", theta), func(b *testing.B) {
			rng := rand.New(rand.NewSource(int64(theta)))
			chi, err := findIrreducibleForTest(theta, rng)
			if err != nil {
				b.Fatalf("findIrreducibleForTest: %v", err)
			}
			field, err := New(testQ, theta, chi)
			if err != nil {
				b.Fatalf("New: %v", err)
			}
			a := Elem{Limb: randLimbs(rng, theta, testQ)}
			c := Elem{Limb: randLimbs(rng, theta, testQ)}
			out := field.Zero()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				field.MulInto(&out, a, c)
			}
		})
	}
}

var benchmarkMulIntoSink Elem

func BenchmarkSpecializedMulInto(b *testing.B) {
	for _, theta := range []int{7, 10, 13, 16} {
		b.Run(fmt.Sprintf("theta%d", theta), func(b *testing.B) {
			field := testUncheckedField(b, theta)
			rng := rand.New(rand.NewSource(int64(1907 + theta)))
			a := Elem{Limb: randLimbs(rng, theta, field.Q)}
			c := Elem{Limb: randLimbs(rng, theta, field.Q)}
			out := Elem{Limb: make([]uint64, theta)}
			b.Run("generic", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					genericMulIntoForTest(field, &out, a, c)
				}
				benchmarkMulIntoSink = out
			})
			b.Run("specialized", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					field.MulInto(&out, a, c)
				}
				benchmarkMulIntoSink = out
			})
		})
	}
}

func BenchmarkSquareInto(b *testing.B) {
	for _, theta := range []int{7, 10, 13, 16} {
		b.Run(fmt.Sprintf("theta%d", theta), func(b *testing.B) {
			field := testUncheckedField(b, theta)
			a := Elem{Limb: make([]uint64, theta)}
			for i := range a.Limb {
				a.Limb[i] = uint64((i + 3) * 7919 % int(field.Q))
			}
			out := Elem{Limb: make([]uint64, theta)}
			b.Run("square", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					field.SquareInto(&out, a)
				}
			})
			b.Run("mul-self", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					field.MulInto(&out, a, a)
				}
			})
		})
	}
}

var benchmarkLinearCombination Elem

func benchmarkLinearCombinationBaseModulo(field *Field, dst *Elem, values []Elem, scalars []uint64) {
	for limb := 0; limb < field.Theta; limb++ {
		acc := uint64(0)
		for i := range values {
			acc += (values[i].Limb[limb] % field.Q) * (scalars[i] % field.Q)
		}
		dst.Limb[limb] = field.reduce(acc)
	}
}

func BenchmarkLinearCombinationBaseInto(b *testing.B) {
	for _, theta := range []int{7, 10, 13} {
		for _, terms := range []int{18, 32} {
			b.Run(fmt.Sprintf("theta%d/terms%d", theta, terms), func(b *testing.B) {
				field := testUncheckedField(b, theta)
				values := make([]Elem, terms)
				scalars := make([]uint64, terms)
				for i := range values {
					values[i] = Elem{Limb: make([]uint64, theta)}
					scalars[i] = uint64(7919*(i+1)) % field.Q
					for limb := range values[i].Limb {
						values[i].Limb[limb] = uint64((i+3)*(limb+5)*3571) % field.Q
					}
				}
				out := Elem{Limb: make([]uint64, theta)}
				b.Run("checked-fast", func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						field.LinearCombinationBaseInto(&out, values, scalars)
					}
				})
				b.Run("per-term-modulo", func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						benchmarkLinearCombinationBaseModulo(field, &out, values, scalars)
					}
				})
				benchmarkLinearCombination = out
			})
		}
	}
}

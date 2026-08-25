package piop

import "testing"

func TestTernaryCarrierExhaustiveEncodingAndDecoding(t *testing.T) {
	seen := make(map[uint64]bool, ternaryCarrierAlphabet)
	for b := int64(-1); b <= 1; b++ {
		for a := int64(-1); a <= 1; a++ {
			code, err := encodeTernaryCarrier(a, b)
			if err != nil {
				t.Fatalf("encode (%d,%d): %v", a, b, err)
			}
			want := uint64((a + 1) + 3*(b+1))
			if code != want {
				t.Fatalf("Enc(%d,%d)=%d want %d", a, b, code, want)
			}
			if seen[code] {
				t.Fatalf("duplicate code %d", code)
			}
			seen[code] = true
			gotA, gotB, err := decodeTernaryCarrier(code)
			if err != nil {
				t.Fatalf("decode %d: %v", code, err)
			}
			if gotA != a || gotB != b {
				t.Fatalf("decode %d=(%d,%d) want (%d,%d)", code, gotA, gotB, a, b)
			}
		}
	}
	if len(seen) != ternaryCarrierAlphabet {
		t.Fatalf("codes=%d want %d", len(seen), ternaryCarrierAlphabet)
	}
	for _, bad := range []uint64{9, 10, 255, 1017856} {
		if _, _, err := decodeTernaryCarrier(bad); err == nil {
			t.Fatalf("invalid carrier %d accepted", bad)
		}
	}
	for _, pair := range [][2]int64{{-2, 0}, {2, 0}, {0, -2}, {0, 2}} {
		if _, err := encodeTernaryCarrier(pair[0], pair[1]); err == nil {
			t.Fatalf("invalid pair %v accepted", pair)
		}
	}
}

func TestTernaryCarrierPolynomials(t *testing.T) {
	const q = uint64(1017857)
	decode, err := buildTernaryCarrierDecodePolys(q)
	if err != nil {
		t.Fatalf("decode polys: %v", err)
	}
	member, err := buildTernaryCarrierMembershipPoly(q)
	if err != nil {
		t.Fatalf("membership poly: %v", err)
	}
	if got := degreeOfPoly(member, q); got != 9 {
		t.Fatalf("membership degree=%d want 9", got)
	}
	for lane := range decode {
		if got := degreeOfPoly(decode[lane], q); got > 8 {
			t.Fatalf("decode lane %d degree=%d want <=8", lane, got)
		}
	}
	for code := uint64(0); code < 9; code++ {
		if got := evalPoly(member, code, q); got != 0 {
			t.Fatalf("member(%d)=%d want 0", code, got)
		}
		a, b, _ := decodeTernaryCarrier(code)
		if got := evalPoly(decode[0], code, q); got != liftToField(q, a) {
			t.Fatalf("decode0(%d)=%d want %d", code, got, liftToField(q, a))
		}
		if got := evalPoly(decode[1], code, q); got != liftToField(q, b) {
			t.Fatalf("decode1(%d)=%d want %d", code, got, liftToField(q, b))
		}
	}
	for _, bad := range []uint64{9, 10, 11, 101} {
		if got := evalPoly(member, bad, q); got == 0 {
			t.Fatalf("invalid carrier %d passed membership", bad)
		}
	}
	// A one-unit carrier mutation either changes at least one decoded lane or
	// leaves the valid alphabet, so it cannot preserve both authenticated
	// source lanes.
	for code := uint64(0); code < 9; code++ {
		for _, mutated := range []uint64{(code + 1) % 9, (code + 8) % 9} {
			a0, b0, _ := decodeTernaryCarrier(code)
			a1, b1, _ := decodeTernaryCarrier(mutated)
			if a0 == a1 && b0 == b1 {
				t.Fatalf("carrier tamper %d->%d preserved both lanes", code, mutated)
			}
		}
	}
}

func TestPackedMuCarrierEncodeDecodeRoundTrip(t *testing.T) {
	bound := int64(1)
	for _, packWidth := range []int{2, 4} {
		size, err := packedMuCarrierAlphabetSize(bound, packWidth)
		if err != nil {
			t.Fatalf("packed mu alphabet size width=%d: %v", packWidth, err)
		}
		for code := int64(0); code < size; code++ {
			vals := make([]int64, packWidth)
			for lane := 0; lane < packWidth; lane++ {
				got, err := decodePackedMuCarrierLane(uint64(code), bound, packWidth, lane)
				if err != nil {
					t.Fatalf("decode packed mu width=%d lane=%d code=%d: %v", packWidth, lane, code, err)
				}
				vals[lane] = got
			}
			encoded, err := encodePackedMuCarrier(vals, bound)
			if err != nil {
				t.Fatalf("encode packed mu width=%d vals=%v: %v", packWidth, vals, err)
			}
			if encoded != uint64(code) {
				t.Fatalf("packed mu round-trip width=%d got code=%d want %d vals=%v", packWidth, encoded, code, vals)
			}
		}
	}
}

func TestPackedMuCarrierDecodePolys(t *testing.T) {
	bound := int64(1)
	q := uint64(12289)
	for _, packWidth := range []int{2, 4} {
		decode, err := buildPackedMuCarrierDecodePolys(bound, packWidth, q)
		if err != nil {
			t.Fatalf("packed mu decode polys width=%d: %v", packWidth, err)
		}
		if len(decode) != packWidth {
			t.Fatalf("decode polys=%d want %d", len(decode), packWidth)
		}
		size, err := packedMuCarrierAlphabetSize(bound, packWidth)
		if err != nil {
			t.Fatalf("packed mu alphabet size width=%d: %v", packWidth, err)
		}
		for code := int64(0); code < size; code++ {
			for lane := 0; lane < packWidth; lane++ {
				got := evalPoly(decode[lane], uint64(code)%q, q) % q
				wantSigned, err := decodePackedMuCarrierLane(uint64(code), bound, packWidth, lane)
				if err != nil {
					t.Fatalf("decode packed mu width=%d code=%d lane=%d: %v", packWidth, code, lane, err)
				}
				want := liftToField(q, wantSigned) % q
				if got != want {
					t.Fatalf("decode poly mismatch width=%d code=%d lane=%d got=%d want=%d", packWidth, code, lane, got, want)
				}
			}
		}
	}
}

func TestPackedMuCarrierMembershipPoly(t *testing.T) {
	bound := int64(1)
	q := uint64(12289)
	for _, packWidth := range []int{2, 4} {
		p, err := buildPackedMuCarrierMembershipPoly(bound, packWidth, q)
		if err != nil {
			t.Fatalf("packed mu membership poly width=%d: %v", packWidth, err)
		}
		size, err := packedMuCarrierAlphabetSize(bound, packWidth)
		if err != nil {
			t.Fatalf("packed mu alphabet size width=%d: %v", packWidth, err)
		}
		for code := int64(0); code < size; code++ {
			if got := evalPoly(p, uint64(code)%q, q) % q; got != 0 {
				t.Fatalf("membership nonzero width=%d code=%d: %d", packWidth, code, got)
			}
		}
		if got := evalPoly(p, uint64(size)%q, q) % q; got == 0 {
			t.Fatalf("membership unexpectedly zero width=%d for out-of-set code=%d", packWidth, size)
		}
	}
}

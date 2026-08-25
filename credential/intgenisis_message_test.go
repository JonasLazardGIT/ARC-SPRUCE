package credential

import (
	"math/big"
	"math/rand"
	"slices"
	"testing"
)

func TestSemanticMessageAllTernaryLayoutIsBijection(t *testing.T) {
	profile := ternary1024IntGenISISProfile()
	layout, err := DefaultSemanticMessageLayout(profile, IntGenISISPRFPoseidonKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	if layout.MSEDomain != IntGenISISDomainTernary || layout.KeyDomain != IntGenISISDomainTernary || layout.Bound != 1 {
		t.Fatalf("layout domains/bound=%q/%q/%d", layout.MSEDomain, layout.KeyDomain, layout.Bound)
	}
	if len(layout.Attribute) != IntGenISISPayloadLen || len(layout.Key) != IntGenISISPRFKeyTritLen {
		t.Fatalf("layout slots payload/key=%d/%d", len(layout.Attribute), len(layout.Key))
	}
	covered := make(map[MessageSlot]string, profile.N)
	for label, slots := range map[string][]MessageSlot{"payload": layout.Attribute, "key": layout.Key} {
		for _, slot := range slots {
			if prior, ok := covered[slot]; ok {
				t.Fatalf("slot %+v belongs to both %s and %s", slot, prior, label)
			}
			covered[slot] = label
		}
	}
	if len(covered) != profile.N {
		t.Fatalf("layout covers %d coordinates want %d", len(covered), profile.N)
	}
	for i := 0; i < IntGenISISPRFCarrierDigitLen; i++ {
		low, high := layout.Key[2*i], layout.Key[2*i+1]
		if i < 32 {
			if low != (MessageSlot{Poly: 0, Coeff: 896 + i}) || high != (MessageSlot{Poly: 0, Coeff: 928 + i}) {
				t.Fatalf("key pair %d slots=%+v/%+v", i, low, high)
			}
		} else {
			lane := i - 32
			if low != (MessageSlot{Poly: 0, Coeff: 960 + lane}) || high != (MessageSlot{Poly: 0, Coeff: 992 + lane}) {
				t.Fatalf("key pair %d slots=%+v/%+v", i, low, high)
			}
		}
	}
}

func TestSemanticMessageAllTernaryRoundTrip(t *testing.T) {
	layout, err := DefaultSemanticMessageLayout(ternary1024IntGenISISProfile(), IntGenISISPRFPoseidonKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]int64, IntGenISISPayloadLen)
	for i := range payload {
		payload[i] = int64(i%3 - 1)
	}
	key := makePRFKeyTritsForTest()
	msg, err := EncodeSemanticMessage(layout, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	for i, slot := range layout.Attribute {
		if msg.M[slot.Poly][slot.Coeff] != payload[i] || msg.MAttr[slot.Poly][slot.Coeff] != payload[i] {
			t.Fatalf("payload[%d] did not embed at %+v", i, slot)
		}
	}
	for i, slot := range layout.Key {
		if msg.M[slot.Poly][slot.Coeff] != key[i] || msg.K[slot.Poly][slot.Coeff] != key[i] {
			t.Fatalf("key[%d] did not embed at %+v", i, slot)
		}
	}
	decoded, err := decodeSemanticMessage(layout, msg.M)
	if err != nil {
		t.Fatal(err)
	}
	if !equalRows(decoded.M, msg.M) || !equalRows(decoded.MAttr, msg.MAttr) || !equalRows(decoded.K, msg.K) {
		t.Fatal("semantic message embedding/projection did not round-trip")
	}
	gotKey, err := prfKeyTritsFromSemanticMessage(layout, decoded.M)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotKey, key) {
		t.Fatal("PRF key trits did not round-trip")
	}
}

func TestPRFKeyTritPairAndPack9Equivalence(t *testing.T) {
	ternarySpace := new(big.Int).Exp(big.NewInt(3), big.NewInt(IntGenISISPRFKeyTritLen), nil)
	packedSpace := new(big.Int).Exp(big.NewInt(9), big.NewInt(IntGenISISPRFCarrierDigitLen), nil)
	if ternarySpace.Cmp(packedSpace) != 0 {
		t.Fatalf("3^%d != 9^%d", IntGenISISPRFKeyTritLen, IntGenISISPRFCarrierDigitLen)
	}
	seen := make(map[int64][2]int64, 9)
	for high := int64(-1); high <= 1; high++ {
		for low := int64(-1); low <= 1; low++ {
			digit := (low + 1) + 3*(high+1)
			if digit < 0 || digit > 8 {
				t.Fatalf("pair (%d,%d) encoded outside base 9: %d", low, high, digit)
			}
			if prior, duplicate := seen[digit]; duplicate {
				t.Fatalf("pairs %v and (%d,%d) collide at %d", prior, low, high, digit)
			}
			seen[digit] = [2]int64{low, high}
		}
	}
	if len(seen) != 9 {
		t.Fatalf("pair encoding reached %d digits want 9", len(seen))
	}

	for shift := 0; shift < 17; shift++ {
		trits := make([]int64, IntGenISISPRFKeyTritLen)
		for i := range trits {
			trits[i] = int64((i+shift)%3 - 1)
		}
		got, err := packPRFKeyTrits(trits)
		if err != nil {
			t.Fatal(err)
		}
		want := referencePack9FromTritPairs(trits)
		if !slices.Equal(got, want) {
			t.Fatalf("shift %d packed key=%v want %v", shift, got, want)
		}
	}
	random := rand.New(rand.NewSource(0x928096))
	for sample := 0; sample < 64; sample++ {
		trits := make([]int64, IntGenISISPRFKeyTritLen)
		for i := range trits {
			trits[i] = int64(random.Intn(3) - 1)
		}
		got, err := packPRFKeyTrits(trits)
		if err != nil {
			t.Fatal(err)
		}
		if want := referencePack9FromTritPairs(trits); !slices.Equal(got, want) {
			t.Fatalf("random sample %d packed key=%v want %v", sample, got, want)
		}
	}
	maximum := make([]int64, IntGenISISPRFKeyTritLen)
	for i := range maximum {
		maximum[i] = 1
	}
	packed, err := packPRFKeyTrits(maximum)
	if err != nil {
		t.Fatal(err)
	}
	for lane, value := range packed {
		if value != 531440 || value >= IntGenISISSharedModulusQ {
			t.Fatalf("packed maximum lane %d=%d want 531440 below q", lane, value)
		}
	}
}

func TestSemanticMessageRejectsNonTernaryAndSplitMutations(t *testing.T) {
	layout, err := DefaultSemanticMessageLayout(ternary1024IntGenISISProfile(), IntGenISISPRFPoseidonKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	payload := ZeroSemanticAttributes(layout)
	key := makePRFKeyTritsForTest()
	for i := range payload {
		for _, invalid := range []int64{-2, 2} {
			payload[i] = invalid
			if _, err := EncodeSemanticMessage(layout, payload, key); err == nil {
				t.Fatalf("accepted payload[%d]=%d", i, invalid)
			}
		}
		payload[i] = 0
	}
	for i, original := range key {
		for _, invalid := range []int64{-2, 2} {
			key[i] = invalid
			if _, err := EncodeSemanticMessage(layout, payload, key); err == nil {
				t.Fatalf("accepted PRF key trit[%d]=%d", i, invalid)
			}
		}
		key[i] = original
	}
	msg, err := EncodeSemanticMessage(layout, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	msg.MAttr[0][layout.Key[0].Coeff] = 1
	if err := ValidateSemanticMessage(layout, msg); err == nil {
		t.Fatal("accepted payload component in key coordinate")
	}
	msg, err = EncodeSemanticMessage(layout, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	msg.M[0][layout.Key[0].Coeff] = 2
	if err := ValidateSemanticMessage(layout, msg); err == nil {
		t.Fatal("accepted nonternary physical message coefficient")
	}
	if _, err := EncodeSemanticMessage(layout, make([]int64, IntGenISISPayloadLen-1), key); err == nil {
		t.Fatal("accepted short payload")
	}
	if _, err := EncodeSemanticMessage(layout, payload, make([]int64, IntGenISISPRFKeyTritLen-1)); err == nil {
		t.Fatal("accepted short key")
	}
}

func makePRFKeyTritsForTest() []int64 {
	key := make([]int64, IntGenISISPRFKeyTritLen)
	for i := range key {
		key[i] = int64(i%3 - 1)
	}
	return key
}

func referencePack9FromTritPairs(trits []int64) []int64 {
	out := make([]int64, IntGenISISPRFPoseidonKeyLen)
	for lane := range out {
		pow := int64(1)
		for digit := 0; digit < IntGenISISPRFCarrierDigitsPerLane; digit++ {
			pair := lane*IntGenISISPRFCarrierDigitsPerLane + digit
			base9 := (trits[2*pair] + 1) + 3*(trits[2*pair+1]+1)
			centeredDigit := base9 - 4
			out[lane] += (centeredDigit + 4) * pow
			pow *= 9
		}
	}
	return out
}

func equalRows(a, b [][]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !slices.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

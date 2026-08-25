package prf

import (
	"reflect"
	"testing"
)

// A minimal sanity test with tiny parameters (not from the paper).
func TestPRFSanity(t *testing.T) {
	p := &Params{
		Q:        101,
		D:        5,
		LenKey:   2,
		LenNonce: 1,
		LenTag:   1,
		RF:       4,
		RP:       1,
		ME: [][]uint64{
			{1, 2, 3},
			{4, 5, 6},
			{7, 8, 10},
		},
		MI: [][]uint64{
			{2, 1, 0},
			{0, 3, 1},
			{1, 0, 2},
		},
		CExt: [][]uint64{
			{1, 1, 1},
			{2, 2, 2},
			{3, 3, 3},
			{4, 4, 4},
		},
		CInt: []uint64{5},
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	key := []Elem{1, 2}
	nonce := []Elem{3}
	gotTag, err := tag(key, nonce, p)
	if err != nil {
		t.Fatalf("tag: %v", err)
	}
	if len(gotTag) != 1 {
		t.Fatalf("tag length = %d want 1", len(gotTag))
	}
	// Deterministic check on fixed params.
	const expected = Elem(42)
	if gotTag[0] != expected {
		t.Fatalf("tag[0]=%d want %d", gotTag[0], expected)
	}
}

func TestShippedCubicPRFDeterministicTag(t *testing.T) {
	p, _, err := LoadEmbeddedParams(EmbeddedProfileTag10)
	if err != nil {
		t.Fatalf("load params: %v", err)
	}
	if p.Q != 1017857 {
		t.Fatalf("q=%d want 1017857", p.Q)
	}
	if p.D != 3 {
		t.Fatalf("d=%d want 3", p.D)
	}
	key := make([]Elem, p.LenKey)
	nonce := make([]Elem, p.LenNonce)
	for i := range key {
		key[i] = Elem(i + 1)
	}
	for i := range nonce {
		nonce[i] = Elem(100 + i)
	}
	computedTag, err := tag(key, nonce, p)
	if err != nil {
		t.Fatalf("tag: %v", err)
	}
	want, err := tag(key, nonce, p)
	if err != nil {
		t.Fatalf("repeat tag: %v", err)
	}
	for i := range want {
		if computedTag[i] != want[i] {
			t.Fatalf("tag[%d]=%d want %d", i, computedTag[i], want[i])
		}
	}
}

func TestTag10ParamsFileLoadsAndCrossesKeyNonceBoundary(t *testing.T) {
	tag10, err := loadEmbeddedParamsForTest("prf_params_tag10.json")
	if err != nil {
		t.Fatalf("load tag10 params: %v", err)
	}
	if tag10.LenTag != 10 || tag10.LenKey != 8 {
		t.Fatalf("tag10 key/tag shape=(%d,%d)", tag10.LenKey, tag10.LenTag)
	}
	if tag10.LenKey != 8 || tag10.LenNonce != 12 || tag10.RF <= 0 || tag10.RP <= 0 {
		t.Fatalf("invalid tag10 relation shape: %+v", tag10)
	}
	if tag10.SecPermBits == 0 {
		t.Fatalf("tag10 permutation-security metadata=%f", tag10.SecPermBits)
	}
	key := make([]Elem, tag10.LenKey)
	nonce := make([]Elem, tag10.LenNonce)
	for i := range key {
		key[i] = Elem(i + 1)
	}
	for i := range nonce {
		nonce[i] = Elem(100 + i)
	}
	tag, err := tag(key, nonce, tag10)
	if err != nil {
		t.Fatalf("tag10: %v", err)
	}
	if len(tag) != 10 {
		t.Fatalf("tag10 output length=%d want 10", len(tag))
	}
	if tag[8] == 0 || tag[9] == 0 {
		t.Fatalf("tag10 nonce-feed-forward coordinates were zero: %v", tag[8:])
	}
}

func TestTag13ParamsFileLoadsAndProducesWiderTag(t *testing.T) {
	base, err := loadEmbeddedParamsForTest("prf_params_tag10.json")
	if err != nil {
		t.Fatalf("load tag10 params: %v", err)
	}
	tag13, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		t.Fatalf("load tag13 params: %v", err)
	}
	if tag13.LenTag != 13 {
		t.Fatalf("tag13 LenTag=%d want 13", tag13.LenTag)
	}
	tag13Shape := *tag13
	tag13Shape.LenTag = base.LenTag
	if !reflect.DeepEqual(*base, tag13Shape) {
		t.Fatalf("tag13 changed non-tag shape: tag10=%+v tag13=%+v", base, tag13)
	}
	key := make([]Elem, tag13.LenKey)
	nonce := make([]Elem, tag13.LenNonce)
	for i := range key {
		key[i] = Elem(i + 1)
	}
	for i := range nonce {
		nonce[i] = Elem(100 + i)
	}
	wider, err := tag(key, nonce, tag13)
	if err != nil {
		t.Fatalf("tag13: %v", err)
	}
	prefix, err := tag(key, nonce, base)
	if err != nil {
		t.Fatalf("tag10: %v", err)
	}
	if len(wider) != 13 {
		t.Fatalf("tag13 output length=%d want 13", len(wider))
	}
	for i := range prefix {
		if wider[i] != prefix[i] {
			t.Fatalf("tag13 output differs from the shared permutation at %d", i)
		}
	}
}

func TestLoadEmbeddedTag10ParamsKeepsDigest(t *testing.T) {
	params, _, err := LoadEmbeddedParams(EmbeddedProfileTag10)
	if err != nil {
		t.Fatalf("load embedded tag10 params: %v", err)
	}
	if params.LenTag != 10 {
		t.Fatalf("LenTag=%d want 10", params.LenTag)
	}
	digest, err := EmbeddedParamsFileDigest(EmbeddedProfileTag10)
	if err != nil {
		t.Fatal(err)
	}
	if digest != "93c97ee27c14f468250c3d249d8c98733ed1dee3aceeaffdfdafce5b220b8e48" {
		t.Fatalf("tag10 parameter digest=%s", digest)
	}
}

func TestLoadEmbeddedTag13ParamsKeepsDigest(t *testing.T) {
	params, _, err := LoadEmbeddedParams(EmbeddedProfileTag13)
	if err != nil {
		t.Fatalf("load embedded tag13 params: %v", err)
	}
	if params.LenTag != 13 {
		t.Fatalf("LenTag=%d want 13", params.LenTag)
	}
	digest, err := EmbeddedParamsFileDigest(EmbeddedProfileTag13)
	if err != nil {
		t.Fatal(err)
	}
	if digest != "94462038554d296342ed088fcbbecd03165a8f1705fdf64346551a4eabe6b5dd" {
		t.Fatalf("tag13 parameter digest=%s", digest)
	}
}

func TestEmbeddedPRFLoaderRejectsUnknownProfiles(t *testing.T) {
	for _, profile := range []EmbeddedProfileID{"invalid", "poseidon2-t20-tag11"} {
		if _, _, err := LoadEmbeddedParams(profile); err == nil {
			t.Fatalf("unsupported PRF parameter profile %q accepted", profile)
		}
	}
}

func TestRetainedProfileTagWidthsAndTruncationBoundary(t *testing.T) {
	for _, tc := range []struct {
		profile EmbeddedProfileID
		want    int
	}{
		{EmbeddedProfileTag10, RetainedTagElements96},
		{EmbeddedProfileTag13, RetainedTagElements128},
	} {
		got, ok := EmbeddedProfileTagElements(tc.profile)
		if !ok || got != tc.want || !IsRetainedTagElementCount(got) {
			t.Fatalf("profile %q tag width=(%d,%v), want (%d,true)", tc.profile, got, ok, tc.want)
		}
	}
	if IsRetainedTagElementCount(9) || IsRetainedTagElementCount(12) || IsRetainedTagElementCount(14) {
		t.Fatal("unretained tag width accepted")
	}

	params, _, err := LoadEmbeddedParams(EmbeddedProfileTag13)
	if err != nil {
		t.Fatal(err)
	}
	tooWide := *params
	tooWide.LenTag = 14
	if err := tooWide.Validate(); err == nil {
		t.Fatal("tag-14 accepted despite the retained truncation bound")
	}
	missingEstimate := *params
	missingEstimate.SecPermBits = -1
	if err := missingEstimate.Validate(); err == nil {
		t.Fatal("negative permutation-security metadata accepted")
	}
}

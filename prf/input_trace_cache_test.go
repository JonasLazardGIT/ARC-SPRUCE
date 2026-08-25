package prf

import (
	"reflect"
	"sync"
	"testing"
)

func TestInputTraceParamsDigestBindsCompleteProfile(t *testing.T) {
	params, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		t.Fatal(err)
	}
	base := inputTraceParamsDigestValidated(params)
	tests := []struct {
		name   string
		mutate func(*Params)
	}{
		{"q", func(p *Params) { p.Q++ }},
		{"degree", func(p *Params) { p.D++ }},
		{"key_width", func(p *Params) { p.LenKey++ }},
		{"nonce_width", func(p *Params) { p.LenNonce++ }},
		{"tag_width", func(p *Params) { p.LenTag++ }},
		{"full_rounds", func(p *Params) { p.RF += 2 }},
		{"partial_rounds", func(p *Params) { p.RP++ }},
		{"permutation_security", func(p *Params) { p.SecPermBits += 0.125 }},
		{"truncation_security", func(p *Params) { p.SecTruncBound += 0.125 }},
		{"external_matrix", func(p *Params) { p.ME[0][0]++ }},
		{"internal_matrix", func(p *Params) { p.MI[0][0]++ }},
		{"external_constant", func(p *Params) { p.CExt[0][0]++ }},
		{"internal_constant", func(p *Params) { p.CInt[0]++ }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mutated := cloneInputTraceParams(params)
			tc.mutate(mutated)
			if got := inputTraceParamsDigestValidated(mutated); got == base {
				t.Fatal("parameter mutation did not change complete digest")
			}
		})
	}
}

func TestBuildInputTraceIRCachedMatchesUncachedAndCannotBePoisoned(t *testing.T) {
	resetInputTraceIRCacheForTest()
	params, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := buildInputTraceIRUncached(cloneInputTraceParams(params))
	if err != nil {
		t.Fatal(err)
	}
	first, err := BuildInputTraceIR(params)
	if err != nil {
		t.Fatal(err)
	}
	assertInputTraceCacheSize(t, 1)
	if !reflect.DeepEqual(first, want) {
		t.Fatal("cached and uncached input-trace IR differ")
	}

	first.Q++
	first.Schedule[0].Lane++
	first.Constraints[0].Label = "poisoned"
	first.Constraints[0].Terms[0].Coeff = 0
	first.Constraints = first.Constraints[:1]

	second, err := BuildInputTraceIR(params)
	if err != nil {
		t.Fatal(err)
	}
	assertInputTraceCacheSize(t, 1)
	if !reflect.DeepEqual(second, want) {
		t.Fatal("caller mutation poisoned cached input-trace IR")
	}
	if second == first || &second.Schedule[0] == &first.Schedule[0] || &second.Constraints[0].Terms[0] == &first.Constraints[0].Terms[0] {
		t.Fatal("BuildInputTraceIR exposed cache-owned or caller-owned mutable storage")
	}
}

func TestBuildInputTraceIRSuppressesConcurrentDuplicateBuilds(t *testing.T) {
	resetInputTraceIRCacheForTest()
	params, err := loadEmbeddedParamsForTest("prf_params_tag10.json")
	if err != nil {
		t.Fatal(err)
	}
	const callers = 24
	results := make([]*InputTraceIR, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = BuildInputTraceIR(params)
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	assertInputTraceCacheSize(t, 1)
	for i := 1; i < len(results); i++ {
		if !reflect.DeepEqual(results[0], results[i]) {
			t.Fatalf("caller %d received a different IR", i)
		}
		if results[0] == results[i] || &results[0].Constraints[0].Terms[0] == &results[i].Constraints[0].Terms[0] {
			t.Fatalf("callers 0/%d share mutable returned storage", i)
		}
	}
}

func TestBuildInputTraceIRCacheAcceptsOnlyTwoRetainedProfiles(t *testing.T) {
	resetInputTraceIRCacheForTest()
	for _, file := range []string{"prf_params_tag10.json", "prf_params_tag13.json"} {
		params, err := loadEmbeddedParamsForTest(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildInputTraceIR(params); err != nil {
			t.Fatalf("build retained profile %s: %v", file, err)
		}
	}
	assertInputTraceCacheSize(t, 2)

	unretained, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		t.Fatal(err)
	}
	unretained.SecPermBits += 0.125
	if _, err := BuildInputTraceIR(unretained); err == nil {
		t.Fatal("cached an unretained PRF parameter identity")
	}
	assertInputTraceCacheSize(t, 2)
}

func resetInputTraceIRCacheForTest() {
	inputTraceIRCache.Lock()
	defer inputTraceIRCache.Unlock()
	inputTraceIRCache.entries = make(map[[32]byte]*inputTraceIRCacheEntry, 2)
}

func assertInputTraceCacheSize(t testing.TB, want int) {
	t.Helper()
	inputTraceIRCache.Lock()
	defer inputTraceIRCache.Unlock()
	if got := len(inputTraceIRCache.entries); got != want {
		t.Fatalf("input-trace cache entries=%d want %d", got, want)
	}
}

func BenchmarkBuildInputTraceIRCached(b *testing.B) {
	params, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		b.Fatal(err)
	}
	if _, err := BuildInputTraceIR(params); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := BuildInputTraceIR(params); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildInputTraceIRUncached(b *testing.B) {
	params, err := loadEmbeddedParamsForTest("prf_params_tag13.json")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := buildInputTraceIRUncached(params); err != nil {
			b.Fatal(err)
		}
	}
}

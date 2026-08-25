package piop

import (
	"reflect"
	"sync"
	"testing"

	"arc-spruce.invalid/artifact/internal/boundedcache"
	"arc-spruce.invalid/artifact/prf"
)

func TestPreparePRFInputTraceStaticSuppressesConcurrentBuilds(t *testing.T) {
	resetPRFInputTraceStaticCacheForTest()
	_, omega, _ := inputTraceTestRingAndDomain(t)
	params, _, err := prf.LoadEmbeddedParams(prf.EmbeddedProfileTag13)
	if err != nil {
		t.Fatal(err)
	}
	const callers = 24
	results := make([]*prfInputTraceStatic, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = preparePRFInputTraceStatic(params, omega)
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	for i := 1; i < len(results); i++ {
		if results[i] != results[0] {
			t.Fatalf("caller %d did not receive the immutable shared static relation", i)
		}
	}
	wantIR, err := prf.BuildInputTraceIR(params)
	if err != nil {
		t.Fatal(err)
	}
	wantConstraints, err := inputTraceConstraintsWithoutOmittedFinals(wantIR)
	if err != nil {
		t.Fatal(err)
	}
	wantLagrange, err := buildLagrangeBasisCoeffs(omega, params.Q)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(results[0].IR, wantIR) || !reflect.DeepEqual(results[0].Constraints, wantConstraints) || !reflect.DeepEqual(results[0].Lagrange, wantLagrange) {
		t.Fatal("cached PRF relation static data differs from independently reconstructed data")
	}
}

func TestPreparePRFInputTraceStaticKeyBindsOmegaAndRejectsUnreviewedParams(t *testing.T) {
	resetPRFInputTraceStaticCacheForTest()
	_, omega, _ := inputTraceTestRingAndDomain(t)
	params, _, err := prf.LoadEmbeddedParams(prf.EmbeddedProfileTag10)
	if err != nil {
		t.Fatal(err)
	}
	base, err := preparePRFInputTraceStatic(params, omega)
	if err != nil {
		t.Fatal(err)
	}

	changedOmega := append([]uint64(nil), omega...)
	changedOmega[0] = uint64(len(changedOmega) + 17)
	byOmega, err := preparePRFInputTraceStatic(params, changedOmega)
	if err != nil {
		t.Fatal(err)
	}
	if byOmega == base {
		t.Fatal("omega mutation reused the wrong static relation")
	}

	changedParams := *params
	changedParams.SecTruncBound += 0.5
	if _, err := preparePRFInputTraceStatic(&changedParams, omega); err == nil {
		t.Fatal("unreviewed parameter mutation entered the retained static cache")
	}
}

func resetPRFInputTraceStaticCacheForTest() {
	prfInputTraceStaticCache = boundedcache.New[prfInputTraceStaticKey, *prfInputTraceStaticEntry](prfInputTraceStaticCacheCapacity)
}

func BenchmarkPreparePRFInputTraceStaticCached(b *testing.B) {
	omega := make([]uint64, prfInputTracePackWidth)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	params, _, err := prf.LoadEmbeddedParams(prf.EmbeddedProfileTag13)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := preparePRFInputTraceStatic(params, omega); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := preparePRFInputTraceStatic(params, omega); err != nil {
			b.Fatal(err)
		}
	}
}

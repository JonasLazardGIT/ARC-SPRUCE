package domain

import (
	"crypto/sha3"
	"encoding/binary"
	"io"
	"reflect"
	"sync"
	"testing"

	"arc-spruce.invalid/artifact/internal/protocolid"
	xsha3 "golang.org/x/crypto/sha3"
)

func sampleUniformModDirectForTest(xof io.Reader, q uint64) (uint64, error) {
	max := ^uint64(0)
	limit := max - (max % q)
	var buf [8]byte
	for {
		if _, err := xof.Read(buf[:]); err != nil {
			return 0, err
		}
		x := binary.LittleEndian.Uint64(buf[:])
		if x < limit {
			return x % q, nil
		}
	}
}

func domainTestIdentity() protocolid.Binding {
	return protocolid.Binding{
		ProfileID:      "wf128-balanced",
		ManifestDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Phase:          protocolid.PhaseShowing,
		Relation:       protocolid.RelationIntGenISIS,
		Layout:         protocolid.LayoutIntGenISISSemanticMessage,
	}
}

func referenceSampleForTest(t *testing.T, binding Binding, identity protocolid.Binding, prefix []uint64, seed []byte) []uint64 {
	t.Helper()
	// Keep the x/crypto implementation and eight-byte reads as an independent
	// differential oracle for the concrete, buffered standard-library path.
	xof := xsha3.NewShake256()
	frame, err := protocolid.Frame(protocolid.ComponentEvaluation, protocolid.PurposeParameters, identity)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = xof.Write(frame)
	if prefix == nil {
		_, _ = xof.Write([]byte{samplingModeComplete})
	} else {
		_, _ = xof.Write([]byte{samplingModePrefixed})
	}
	var buf [8]byte
	for _, value := range []uint64{
		binding.Q,
		uint64(binding.NLeaves),
		uint64(binding.OmegaSize),
		uint64(binding.Ell),
	} {
		binary.BigEndian.PutUint64(buf[:], value)
		_, _ = xof.Write(buf[:])
	}
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(prefix)))
	_, _ = xof.Write(count[:])
	seen := make(map[uint64]struct{}, binding.NLeaves)
	points := make([]uint64, 0, binding.NLeaves)
	for _, value := range prefix {
		value %= binding.Q
		if _, exists := seen[value]; exists {
			t.Fatalf("reference prefix duplicate %d", value)
		}
		seen[value] = struct{}{}
		points = append(points, value)
		binary.BigEndian.PutUint64(buf[:], value)
		_, _ = xof.Write(buf[:])
	}
	binary.BigEndian.PutUint32(count[:], uint32(len(seed)))
	_, _ = xof.Write(count[:])
	_, _ = xof.Write(seed)
	for len(points) < binding.NLeaves {
		value, err := sampleUniformModDirectForTest(xof, binding.Q)
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		points = append(points, value)
	}
	return points
}

func TestBufferedShakeReaderMatchesDirectStream(t *testing.T) {
	// q just above 2^63 rejects nearly half of all uint64 words. Comparing a
	// long stream therefore exercises both refills and rejection boundaries.
	const q = uint64(1)<<63 + 1
	bufferedXOF := sha3.NewSHAKE256()
	directXOF := xsha3.NewShake256()
	_, _ = bufferedXOF.Write([]byte("SPRUCE/domain/buffered-exact-stream/test"))
	_, _ = directXOF.Write([]byte("SPRUCE/domain/buffered-exact-stream/test"))
	stream := newBufferedShakeReader(bufferedXOF)
	for i := 0; i < 2048; i++ {
		got, err := sampleUniformMod(stream, q)
		if err != nil {
			t.Fatalf("buffered sample %d: %v", i, err)
		}
		want, err := sampleUniformModDirectForTest(directXOF, q)
		if err != nil {
			t.Fatalf("direct sample %d: %v", i, err)
		}
		if got != want {
			t.Fatalf("sample %d=%d want %d", i, got, want)
		}
	}
}

func TestBufferedShakeReaderSteadyStateAllocations(t *testing.T) {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("SPRUCE/domain/buffered-allocation/test"))
	stream := newBufferedShakeReader(xof)
	allocs := testing.AllocsPerRun(100, func() {
		for i := 0; i < 1024; i++ {
			if _, err := sampleUniformMod(stream, 1017857); err != nil {
				panic(err)
			}
		}
	})
	if allocs != 0 {
		t.Fatalf("buffered sampler allocations/run=%g want 0", allocs)
	}
}

func BenchmarkSampleUniformModBuffered(b *testing.B) {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("SPRUCE/domain/buffered-benchmark"))
	stream := newBufferedShakeReader(xof)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sampleUniformMod(stream, 1017857); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPreparedSamplingMatchesReferenceOrder(t *testing.T) {
	identity := domainTestIdentity()
	cases := []struct {
		binding Binding
		seed    []byte
	}{
		{Binding{Q: 257, NLeaves: 64, OmegaSize: 8, Ell: 3}, nil},
		{Binding{Q: 1038337, NLeaves: 1024, OmegaSize: 32, Ell: 13}, []byte("domain-vector-a")},
		{Binding{Q: 1017857, NLeaves: 4096, OmegaSize: 43, Ell: 18}, []byte("domain-vector-b")},
	}
	for _, testCase := range cases {
		prepared, err := SamplePrepared(testCase.binding, identity, testCase.seed)
		if err != nil {
			t.Fatal(err)
		}
		want := referenceSampleForTest(t, testCase.binding, identity, nil, testCase.seed)
		if got := prepared.CopyPoints(); !reflect.DeepEqual(got, want) {
			t.Fatalf("sample order changed for %+v", testCase.binding)
		}
	}
}

func TestPreparedPrefixedSamplingMatchesReferenceOrder(t *testing.T) {
	binding := Binding{Q: 1038337, NLeaves: 512, OmegaSize: 8, Ell: 4}
	identity := domainTestIdentity()
	prefix := []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	seed := []byte("prefixed-domain-vector")
	prepared, err := SamplePreparedWithPrefix(binding, identity, prefix, seed)
	if err != nil {
		t.Fatal(err)
	}
	want := referenceSampleForTest(t, binding, identity, prefix, seed)
	if got := prepared.CopyPoints(); !reflect.DeepEqual(got, want) {
		t.Fatal("prefixed sampling order changed")
	}
}

func TestPreparedOwnsAllExposedPointStorage(t *testing.T) {
	binding := Binding{Q: 257, NLeaves: 8, OmegaSize: 2, Ell: 1}
	identity := domainTestIdentity()
	prepared, err := SamplePrepared(binding, identity, []byte("ownership-test"))
	if err != nil {
		t.Fatal(err)
	}
	want := prepared.At(0)
	copyPoints := prepared.CopyPoints()
	copyPoints[0] = (want + 1) % binding.Q
	if prepared.At(0) != want {
		t.Fatal("prepared domain exposes mutable backing storage")
	}
	copyRange := prepared.CopyRange(0, 1)
	copyRange[0] = (want + 2) % binding.Q
	if prepared.At(0) != want {
		t.Fatal("prepared domain exposes mutable backing storage through CopyRange")
	}
	if err := prepared.ValidateBinding(binding); err != nil {
		t.Fatal(err)
	}
	if err := prepared.ValidateIdentity(identity); err != nil {
		t.Fatal(err)
	}
	wrong := binding
	wrong.Ell++
	if err := prepared.ValidateBinding(wrong); err == nil {
		t.Fatal("accepted mismatched binding")
	}
	wrongIdentity := identity
	wrongIdentity.ProfileID = "wf128-speed"
	if err := prepared.ValidateIdentity(wrongIdentity); err == nil {
		t.Fatal("accepted mismatched protocol identity")
	}
}

func TestPreparedRejectsInvalidBindingsAndPrefixes(t *testing.T) {
	identity := domainTestIdentity()
	invalidBindings := []Binding{
		{Q: 0, NLeaves: 10, OmegaSize: 2, Ell: 1},
		{Q: 17, NLeaves: 0, OmegaSize: 2, Ell: 1},
		{Q: 17, NLeaves: 10, OmegaSize: 0, Ell: 1},
		{Q: 17, NLeaves: 10, OmegaSize: 2, Ell: -1},
		{Q: 17, NLeaves: 10, OmegaSize: 9, Ell: 1},
		{Q: 17, NLeaves: 17, OmegaSize: 2, Ell: 1},
	}
	for _, binding := range invalidBindings {
		if _, err := SamplePrepared(binding, identity, nil); err == nil {
			t.Fatalf("accepted invalid binding %+v", binding)
		}
	}
	binding := Binding{Q: 17, NLeaves: 10, OmegaSize: 2, Ell: 1}
	if _, err := SamplePreparedWithPrefix(binding, identity, []uint64{1, 2}, nil); err == nil {
		t.Fatal("accepted short prefix")
	}
	if _, err := SamplePreparedWithPrefix(binding, identity, []uint64{1, 1, 2}, nil); err == nil {
		t.Fatal("accepted duplicate prefix")
	}
	if _, err := SamplePreparedWithPrefix(binding, identity, []uint64{1, 2, binding.Q}, nil); err == nil {
		t.Fatal("accepted noncanonical prefix point")
	}
	rounded := identity
	rounded.HasRound = true
	if _, err := SamplePrepared(binding, rounded, nil); err == nil {
		t.Fatal("accepted a round-specific evaluation-domain identity")
	}
}

func TestDistinctSetSelectionAndDifferential(t *testing.T) {
	bitsetQ := uint64(maxDistinctBitsetBytes) * 8
	if _, ok := newDistinctSet(bitsetQ, 1).(bitDistinctSet); !ok {
		t.Fatal("8 MiB boundary did not select bitset")
	}
	if _, ok := newDistinctSet(bitsetQ+1, 1).(mapDistinctSet); !ok {
		t.Fatal("value above 8 MiB boundary did not select map")
	}
	bitset := newDistinctSet(257, 8)
	mapSet := mapDistinctSet{}
	sequence := []uint64{0, 1, 256, 1, 128, 0, 255}
	for _, value := range sequence {
		if got, want := bitset.add(value), mapSet.add(value); got != want {
			t.Fatalf("membership result differs for %d: bitset=%v map=%v", value, got, want)
		}
	}
}

func TestPreparedConcurrentReads(t *testing.T) {
	binding := Binding{Q: 1038337, NLeaves: 1024, OmegaSize: 32, Ell: 13}
	prepared, err := SamplePrepared(binding, domainTestIdentity(), []byte("race-vector"))
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wait.Add(1)
		go func(offset int) {
			defer wait.Done()
			for i := 0; i < prepared.Len(); i++ {
				_ = prepared.At((i + offset) % prepared.Len())
			}
			_ = prepared.CopyRange(0, binding.OmegaSize+binding.Ell)
		}(worker)
	}
	wait.Wait()
}

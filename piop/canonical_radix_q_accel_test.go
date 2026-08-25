package piop

import (
	"bytes"
	"math/big"
	"reflect"
	"sync"
	"testing"

	"arc-spruce.invalid/artifact/credential"
)

func referencePackCanonicalRadixQ(matrix [][]uint64, q uint64) ([]byte, error) {
	rows, cols := len(matrix), len(matrix[0])
	count, err := checkedCanonicalElementCount(rows, cols)
	if err != nil {
		return nil, err
	}
	width, err := canonicalRadixQElementsByteLen(count, q)
	if err != nil {
		return nil, err
	}
	flat := make([]uint64, 0, count)
	for _, row := range matrix {
		flat = append(flat, row...)
	}
	out := make([]byte, 0, width)
	qBig := new(big.Int).SetUint64(q)
	for offset := 0; offset < len(flat); {
		group := len(flat) - offset
		if group > canonicalRadixQGroupElements {
			group = canonicalRadixQGroupElements
		}
		groupWidth, _, err := canonicalRadixQGroupParams(group, q)
		if err != nil {
			return nil, err
		}
		code := new(big.Int)
		var digit big.Int
		for i := offset + group - 1; i >= offset; i-- {
			code.Mul(code, qBig)
			digit.SetUint64(flat[i])
			code.Add(code, &digit)
		}
		start := len(out)
		out = append(out, make([]byte, groupWidth)...)
		code.FillBytes(out[start:])
		offset += group
	}
	return out, nil
}

func TestCanonicalRadixQChunkedCodecMatchesReference(t *testing.T) {
	for _, q := range []uint64{3, 257, credential.IntGenISISSharedModulusQ, 1<<32 + 15} {
		for _, count := range []int{1, 2, 3, 4, 7, 1023, 1041} {
			matrix := make([][]uint64, 1)
			matrix[0] = make([]uint64, count)
			for i := range matrix[0] {
				matrix[0][i] = (uint64(i)*0x9e3779b97f4a7c15 + uint64(count)) % q
			}
			want, err := referencePackCanonicalRadixQ(matrix, q)
			if err != nil {
				t.Fatalf("q=%d count=%d reference: %v", q, count, err)
			}
			got, err := packCanonicalFqMatrixRadixQ(matrix, q)
			if err != nil {
				t.Fatalf("q=%d count=%d accelerated: %v", q, count, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("q=%d count=%d changed canonical bytes", q, count)
			}
			roundTrip, err := unpackCanonicalFqMatrixRadixQ(got, 1, count, q)
			if err != nil || !reflect.DeepEqual(roundTrip, matrix) {
				t.Fatalf("q=%d count=%d round trip mismatch: err=%v", q, count, err)
			}
		}
	}
}

func TestCanonicalRadixQPlanCacheIsImmutableAndConcurrent(t *testing.T) {
	const q = credential.IntGenISISSharedModulusQ
	_, exposed, err := canonicalRadixQGroupParams(1024, q)
	if err != nil {
		t.Fatal(err)
	}
	exposed.SetUint64(1)
	_, fresh, err := canonicalRadixQGroupParams(1024, q)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Cmp(big.NewInt(1)) == 0 {
		t.Fatal("caller mutation poisoned cached radix-q group plan")
	}

	matrix := [][]uint64{make([]uint64, 1041)}
	for i := range matrix[0] {
		matrix[0][i] = uint64(i*7919) % q
	}
	want, err := packCanonicalFqMatrixRadixQ(matrix, q)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iteration := 0; iteration < 20; iteration++ {
				got, packErr := packCanonicalFqMatrixRadixQ(matrix, q)
				if packErr != nil || !bytes.Equal(got, want) {
					t.Errorf("concurrent pack changed bytes: err=%v", packErr)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestCanonicalQPreparedWeightsMatchReference(t *testing.T) {
	const q = credential.IntGenISISSharedModulusQ
	omega := make([]uint64, 32)
	for i := range omega {
		omega[i] = uint64(i + 1)
	}
	for _, degree := range []int{1, 7, 64, 570} {
		weights, err := canonicalQConstantWeights(omega, degree, q)
		if err != nil {
			t.Fatal(err)
		}
		tail := make([]uint64, degree)
		for i := range tail {
			tail[i] = uint64(i*31337+degree) % q
		}
		powerSums := maskSamplerS(omega, degree, q)
		var weighted uint64
		for i, value := range tail {
			weighted = modAdd(weighted, modMul(value, powerSums[i+1], q), q)
		}
		want := modSub(0, modMul(weighted, modInv(powerSums[0], q), q), q)
		got, err := canonicalQConstantFromWeights(tail, weights, q)
		if err != nil || got != want {
			t.Fatalf("degree=%d prepared constant=%d want=%d err=%v", degree, got, want, err)
		}
	}
}

func TestCanonical20BitStreamingCodecMatchesBitReference(t *testing.T) {
	const q = credential.IntGenISISSharedModulusQ
	matrix := make([][]uint64, 7)
	for i := range matrix {
		matrix[i] = make([]uint64, 43)
		for j := range matrix[i] {
			matrix[i][j] = uint64(i*43+j*17) % q
		}
	}
	got, err := packCanonicalFqMatrix20(matrix, q)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, canonicalPackedByteLen(7*43, canonicalFqBitWidth))
	bitPos := 0
	for _, row := range matrix {
		for _, value := range row {
			canonicalPackUint(want, bitPos, canonicalFqBitWidth, value)
			bitPos += canonicalFqBitWidth
		}
	}
	if !bytes.Equal(got, want) {
		t.Fatal("streaming 20-bit packer changed canonical bytes")
	}
	decoded, err := unpackCanonicalFqMatrix20(got, len(matrix), len(matrix[0]), q)
	if err != nil || !reflect.DeepEqual(decoded, matrix) {
		t.Fatalf("streaming 20-bit round trip mismatch: err=%v", err)
	}
	for i, row := range decoded {
		if cap(row) != len(row) {
			t.Fatalf("20-bit decoded row %d cap=%d want len=%d", i, cap(row), len(row))
		}
	}
}

func TestCanonicalRadixQDecodedRowsHaveBoundedCapacity(t *testing.T) {
	const q = credential.IntGenISISSharedModulusQ
	matrix := [][]uint64{{1, 2, 3}, {4, 5, 6}}
	wire, err := packCanonicalFqMatrixRadixQ(matrix, q)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := unpackCanonicalFqMatrixRadixQ(wire, 2, 3, q)
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range decoded {
		if cap(row) != len(row) {
			t.Fatalf("radix-q decoded row %d cap=%d want len=%d", i, cap(row), len(row))
		}
	}
}
